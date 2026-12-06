# 7. Integrating an application: C++, other languages, and the health handshake

> **Translated page.** The authoritative text is the Chinese
> [`docs/user-manual/07-integration.md`](../user-manual/07-integration.md), mirrored at commit
> `4ddff82` (blob `986c65d5289decfaa021ad43319c347fbb0979d1`); the only change to the Chinese page
> after that anchor is its own pointer line back here. Only prose is translated; code, CLI
> flags, and error wording are protocol surface and stay verbatim. If the Chinese page has moved past
> that anchor, treat this page as stale and read the Chinese one.

## 7.1 Minimal C++ integration

`run_update_flow` wraps *check → ask → download/stage → install/skip/later*:

```cpp
#include "relayup/ui.h"

auto flow = relayup::run_update_flow(manager, "1.0.0", 1,
                                     relayup::console_update_prompt);
if (!flow) {
    // flow.error(): distinguish retryable / needs user action / cancelled
} else if (flow.value().outcome == relayup::UpdateFlowOutcome::Staged) {
    auto receipt = manager.apply_and_relaunch(flow.value().staged.value());
    if (receipt)
        std::exit(0); // the updater owns the install; the business process must exit
}
```

If you own the worker thread:

```cpp
std::stop_source stop;
std::thread worker([&] {
    relayup::UpdateManager manager(options, provider, verifier);
    auto checked = manager.check("1.0.0", 1, stop.get_token());
    if (!checked || !checked.value().available)
        return;

    auto staged = manager.download_and_stage(
        checked.value().info, stop.get_token(),
        [&](std::uint64_t done, std::uint64_t total) {
            // post progress into the UI event queue
        });
    if (!staged)
        return;

    auto receipt = manager.apply_and_relaunch(staged.value());
    if (receipt)
        std::exit(0);
});
```

`UpdateManager` is a synchronous API: do not touch the UI from the worker thread, and on shutdown
cancel first, then join.

This manual verified `relayup_integration` in staging-only mode:

![integration staging actual output](../user-manual/images/05-integration.png)

Full replacement, relaunch, and the health handshake are executed by `tests/e2e/run_local_update.sh` on
real macOS hardware; the same script also covers explicit-failure rollback and the health-timeout path
(`rollback_pending` → `--recover-pending`). The interactive example remains staging-only.

## 7.2 Other languages (C ABI)

Host languages other than C++ integrate through the stable C ABI in `include/relayup/ffi.h` and do not
rewrite any update logic. The current C ABI version is 5.

Steps:

1. Zero-initialize `relayup_options` and `relayup_provider_options`, then fill in `abi_version`,
   `struct_size`, and the business fields (`product`, `work_root`, `install_root`, `updater_exe`,
   `relaunch_exe`, …).
2. Call `relayup_manager_create` (or `relayup_manager_create_with_keys` during a rotation) with Base64
   public keys.
3. Call `relayup_manager_check` → `relayup_manager_download_and_stage` →
   `relayup_manager_apply_and_relaunch` in order. After the last call succeeds, the host must exit
   promptly and let the updater own the install.
4. The updated build calls `relayup_report_update_ready` once it is genuinely usable; on a definite
   failure it calls `relayup_report_update_failure` and exits before serving traffic.

Conventions:

- Strings are UTF-8 and NUL-terminated, borrowed only for the duration of the call; returned `char *`
  is released with `relayup_error_free` / `relayup_check_result_free`.
- `relayup_manager` is not thread-safe; only `relayup_manager_cancel` may be called from another thread.
- The progress callback `relayup_progress_fn` fires on the download thread: do not block in it and do
  not destroy the manager from it.

Rust users: relayup-rs is a separately maintained Rust implementation, not a binding over this C ABI.
Field-evolution rules, error codes, memory ownership, and the callback threading model for this
repository's C ABI are in [`docs/abi-contract.md`](../abi-contract.md) (Chinese).

## 7.3 The health handshake: the part you must implement

After replacing files and launching the new program, the updater waits for authenticated IPC:

- The new program calls `report_update_ready(build)` once its UI / main loop is genuinely usable, then
  waits for the ack.
- On a definite failure it calls `report_update_failure(build, reason)` and exits before serving traffic.
- A malformed handshake, an early exit, EOF, or a timeout all lead to rollback.

The handshake validates a nonce, `update_id`, build, PID, and launch identity. Never substitute "the
process started" for "the application is usable".

## 7.4 Updater self-update

The updater can update itself first: its manifest uses the same format and its artifact is the new
`relayup_app`. Callers pass `--updater-manifest` plus the current updater version/build; the old
updater copies the new binary into `work/relayup-<version>/`, and after a successful handoff the new
updater continues with the same journal.

If `--public-key` is missing or verification fails, the old updater skips self-update and updates the
main program with its own logic. The full sequence and failure matrix are in §6 of the authoritative
Chinese [README.zh-CN.md](../../README.zh-CN.md). Self-update was not executed on real hardware for
this manual.

## 7.5 Crash recovery and the bootstrapper

`relayup_boot` is the stable bootstrapper: it supervises the worker, handles the timeout, and performs
fallback recovery:

```bash
relayup_boot --recover-pending \
  --product myapp \
  --install-root /Applications/MyApp.app \
  --relaunch-exe Contents/MacOS/MyApp \
  --work "$HOME/Library/Application Support/MyApp/relayup"
```

`--work` must match the `work_root` the main program actually uses. If omitted, boot does not scan the
application's work directory; it falls back to `<parent of install-root>/.relayup-recovery` and
usually cannot find the original transaction.

Pending-transaction cleanup and `--recover-pending` were executed on real macOS hardware by the
health-timeout recovery case in `tests/e2e`. Recovery across a reboot still needs a drill on the target
platform. Before production integration, rehearse "replacement fails → rollback" and recovery after the
process is `kill -9`'d.

## 7.6 Integration checklist

- [ ] The updater lives outside the install directory and can still run after the main program exits
- [ ] The main program exits immediately after `apply_and_relaunch()` succeeds
- [ ] The new version calls `report_update_ready` once started, and `report_update_failure` on failure
- [ ] The install root is an absolute path whose parent is writable, or a privileged helper is wired in
- [ ] The client public key matches the release side and does not come from the manifest
- [ ] Rollback, network loss, a full disk, and file locks are tested on the target platform
- [ ] Desktop applications keep update logic on a background thread; the UI thread only consumes events

## 7.7 Preserving host data inside the install root

A whole-tree swap replaces the install root with the package contents, so local configuration,
databases, and plugins inside that root would be lost. From 0.5.0 you can register those paths in a
preservation list, and they still hold the old content after the swap. Normal integration uses
`UpdateOptions::preserved_paths` (in the C ABI: the trailing fields of `relayup_options`). When invoking
the updater by hand:

```bash
relayup_app --apply "$work/journal-<update_id>.json" \
  --product myapp --install-root /Applications/MyApp.app \
  --payload "$work/stage-1.1.0" --relaunch-exe Contents/MacOS/MyApp \
  --preserve data/app.db --preserve settings/config.ini
```

- Both `relayup_app` and `relayup_boot` accept a repeatable `--preserve <relative>`; on the C++ side it
  is `ApplyPolicy::preserved_paths`, on the C ABI side the trailing `preserved_paths` / `preserved_len`
  of `relayup_options` (the ABI level is still 5).
- Entries must be **canonical safe relative paths inside the install root**: absolute paths, drive
  letters/UNC, `..`, `.`, trailing separators, and symlinks/reparse points anywhere on the parent chain
  are all rejected.
- Whole-tree swaps only. A single-file artifact (`install_mode=file`) has no place for "old content
  after the swap", so a preservation list on such a manifest fails at stage time rather than being
  silently ignored.
- When a package entry has the same path as a preserved one, the package entry lands first and the old
  content then overwrites it: the old content wins.
- In service mode, the set you may request is capped by the protected `HelperConfig.preserved_paths`,
  not by the request or the journal; out-of-cap entries are rejected when the transaction opens. The
  install script declares the cap with `--preserve <relative>` (`-Preserve` on Windows, repeatable). To
  change the cap on a deployed machine, edit the protected configuration by hand and restart the helper.
- Deleting the originals happens after the transaction reaches `committed`, so rollback stays a pure
  tree rename with no reverse transport step.

Field semantics, the two-stage transport, and the crash recovery matrix are in
[`docs/v4-protocol.md`](../v4-protocol.md) §3–§4 (Chinese).
