# relayup — a process-isolated C++23 update framework (C++ API + stable C ABI)

relayup is an updater framework built on **process isolation, a durable on-disk transaction, and a
recoverable health handshake**. The host application only does *check → download/unpack → verify →
write a schema 4 journal → launch the updater → exit*. A separate updater process owns everything
that can go wrong: materializing the payload on the target volume, swapping it in with same-volume
renames, the ready/failure handshake, and either committing or rolling back recoverably.

> **Documentation policy.** [`README.zh-CN.md`](README.zh-CN.md) is the **authoritative Chinese
> source**; this file is a condensed English front door. Where the two differ, the Chinese text wins
> and the English one is considered out of date. Three manual chapters are also translated into
> English under [`docs/en/`](docs/en/01-quick-start.md) (quick start, core concepts, integration).
> Everything else — `docs/CODE_WIKI.md`, the `docs/win-*.md` forensic records, the remaining
> user-manual chapters, and historical `docs/release-notes/` — is currently Chinese only.

> **当前版本 0.5.2** · journal schema 4 · helper protocol 4 · health protocol 2 · C ABI 5 · RLDP2
> v1/v2/v3 journals and helper requests, RLDP1 patches and legacy health files are all rejected
> with no compatibility layer: [`docs/v4-protocol.md`](docs/v4-protocol.md),
> [`docs/v3-protocol.md`](docs/v3-protocol.md).

<!-- The literal token `当前版本 X.Y.Z` above is an anchor scanned by
     scripts/preflight-release.sh (hard release gate) and rewritten by scripts/bump-version.sh.
     Removing it makes release preflight fail. Do not add a second English version string beside it:
     bump-version.sh only rewrites the Chinese token, so an English copy would silently go stale. -->

---

## 1. Design goals

- Never overwrite a running executable or `.app`: all replacement happens inside the updater process.
- Do not expose "launch updater, wait, exit" to application code — one terminal-style entry point.
- Every failure is a return value (`Result<T>` over `std::expected`); nothing crosses the API as an exception.
- The updater re-verifies everything itself. It does not trust paths, hashes, or command lines handed to it by the main program.
- The updater can update itself: the new updater is swapped in first, then performs the application update, with no double execution.

**Non-goal (later versions):** GUI session injection. A Linux systemd service runs as root and
restarts the process after dropping privileges, but never injects `DISPLAY`/`WAYLAND_DISPLAY` into a
desktop session; the Windows service and macOS LaunchAgent behave the same way. Hosts wire that up.

**Language and platforms:** C++23 only (no C++20 fallback path). macOS, Windows, Linux; CMake fails
loudly elsewhere. Transport: `NSURLSession` (macOS), `WinHTTP` (Windows), `libcurl` (Linux), always
with OS certificate validation. HTTPS only by default — plain `http://` requires an explicit
`allow_insecure_localhost` and a loopback host, for tests only.

---

## 2. Quick start

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Linux needs a C++23 compiler and `libcurl` headers (`sudo apt-get install libcurl4-openssl-dev`).
Ubuntu 22.04's default GCC 11 lacks `std::expected`, so install `g++-12` and pass
`-DCMAKE_CXX_COMPILER=g++-12`; Debian 13's GCC 14 works as-is.

Publish a signed feed and run one end-to-end update locally:

```bash
./build/relayup_sign keygen --out release-key           # secret stays on the release machine

# Write an unsigned manifest payload, then seal it into the unified envelope.
# The signature covers the payload's exact original bytes: do not touch a space after writing it.
./build/relayup_sign seal --key release-key.secret \
  --input feed/manifest.payload.json --output feed/manifest.json

./build/relayup_demo --source /path/to/feed --install /path/to/install \
  --work /path/to/work --updater ./build/relayup_app \
  --current-version 1.0.33 --current-build 30 --relaunch MyApp --apply
```

A manifest payload looks like this (drop `--apply` to only check and stage):

```json
{
  "version": "1.1.0",
  "build": 31,
  "channel": "stable",
  "rollout": 100,
  "minimum_os": "12.0",
  "architectures": ["arm64", "x86_64"],
  "release_notes": "Fixes a crash, faster startup",
  "artifact": {
    "url": "payload",
    "size": 0,
    "sha256": "<tree hash of the payload>",
    "mirrors": ["https://cdn2.example.com/app/payload"]
  }
}
```

If `artifact.archive` is `true`, the signed manifest must also declare an exact `expanded_size`.

---

## 3. Verification status

Legend: **Verified** = reproducible evidence exists (CI run, `ctest`, an E2E script, or a real-machine
record). **Verified, single round** = it passed once on real hardware but is not part of the default
CI gate. **Not verified** = no evidence; the gap is named. **Not supported** = deliberately out of scope.

| Capability | Status | Evidence / gap |
| --- | --- | --- |
| Build + `ctest`: macOS arm64, Ubuntu 22.04 (GCC 12.3), Debian 13 (GCC 14.2), Windows 11 (MSVC 2022) | Verified | Local builds plus `ci.yml` on three platforms |
| Real-process update E2E (commit, early-exit rollback, explicit failure rollback, health timeout → recover) | Verified | `ci.yml` Real-process E2E, three platforms |
| Real HTTPS feed E2E (multi-CDN list, OSS-backed download) | Verified | `ci.yml`, same-repo PR / push with OSS credentials |
| Envelope signing, key rotation, downgrade guard, rollout bucketing, RLDP2 delta | Verified | `ctest` core/http/apply domains, shared vectors with relayup-rs |
| `relayup_boot` pending recovery | Verified | CI health-timeout cases on three platforms; macOS real machine |
| Updater self-update (ack / abort / lock handoff) | Verified | CI real-process E2E on three platforms; **no real-hardware sample**, and the "old side killed after ack" window has no injection |
| macOS Developer ID signing + notarization + stapling | Verified | Real releases since v0.3.5; hard gate in `scripts/preflight-release.sh` |
| macOS LaunchDaemon + XPC helper: install, commit, health-failure rollback, early-exit rollback, uninstall | Verified | Real machine, `docs/user-manual/06-helper.md` |
| Windows service + named pipe real replacement (both outcomes, no UAC prompt) | Verified | Real machine, `run_windows_service_pipe.ps1` |
| Windows pre-relaunch token privilege acquisition, and fail-closed when a right is missing | Verified | Real machine, with a same-config counter-proof |
| Windows transaction ACL finalization (in-root `Users:(I)(RX)`, revocation negative, cross-volume inheritance replay) | Verified | Real machine, `docs/win-transaction-file-acl.md` |
| Windows file-lock retry and true cross-volume swap | Verified | Real machine, self-built VHD |
| Windows UAC one-shot elevation | Verified, single round | Both root causes fixed in v0.4.2 (`TOKEN_ADJUST_SESSIONID` in the duplicate mask; restricted ACL on the swapped-in entity). One human round on 2026-12-05 produced `UAC_ONCE_OK`; validating it requires a person at the display, since the consent prompt auto-cancels after 120 s |
| `preserved_paths`: host data inside the install root survives a whole-tree swap | Verified, partial | Protocol surface plus a Windows real-machine round (including the re-carry branch and its negative). The macOS/Linux **all-platform** claim is deliberately not made yet |
| Privileged helper install/uninstall on Linux (systemd) | Verified | Debian 13 real machine + CI smoke; reference implementation only, see below |
| Native WebView installer host | Partial | A real WKWebView host sample with six mutation anchors lives in [`examples/macos-webview-host/`](examples/macos-webview-host/README.md) (macOS only, not a CI gate). **WebView2 unverified**; no rollback-side relaunch; no accessibility run |
| Multi-CDN failover and resumable download over a real network | Not verified | Fake-transport unit tests only (`test_http.cpp`); no real-network drill |
| Uninstall post-check and data purge switch | Partial | Windows: two real-machine rounds green. macOS/Linux: root-level rounds still missing |
| Real desktop session, Authenticode with a real certificate, antivirus file locks, system service failure matrix | Not verified | Requires the target environment; see §9 |
| Windows Authenticode revocation checking | Not supported | Product ruling: `WTD_REVOKE_NONE`. Do not read this as verified revocation handling — `docs/abi-contract.md` §2.1 |
| Windows Inno Setup installer | Not supported | zip only. Candidate to restore once a real code-signing certificate lands |
| Linux deb / AppImage / system-level install | Not supported | The Linux service account and drop-privilege trust model is undecided. **Linux commits to user-level installs only** |
| macOS Intel / per-arch artifacts | Not supported today | Packaging builds for the build host's arch (arm64). Per-arch (not universal) is a ruled, unimplemented item |
| HTTP/2 tuning | Not supported | Proxy configuration and SPKI pinning are implemented; HTTP/2 tuning is not |

---

## 4. Core API

```cpp
relayup::UpdateOptions options;
options.product       = "myapp";
options.work_root     = "/path/to/cache";
options.install_root  = "/Applications/MyApp.app";
options.updater_exe   = "/path/to/relayup_app";   // must live outside the install root
options.relaunch_exe  = "Contents/MacOS/MyApp";   // path relative to the install root
options.health_timeout = std::chrono::seconds{30};
options.channel       = "stable";                 // empty accepts any channel
options.manifest_public_key = kPublicKeyBase64;   // compiled into the client, never read from the manifest
// During rotation, pass several keys; "!id=base64" marks one as revoked:
// options.manifest_public_keys = {kKey2025Spec, kKey2026Spec};
options.require_platform_signature = true;        // updater verifies codesign / Authenticode after swap-in; set false on Linux
options.require_notarization       = true;        // macOS only: payload CDHash must appear in the notarization record
options.require_signing_identity   = true;        // new bundle must match the previous signing identity

relayup::UpdateManager manager(options,
    std::make_unique<relayup::FileSystemProvider>(feed_dir), verifier);

auto checked = manager.check("1.0.33", 30);                 // std::stop_token overload available
if (checked && checked.value().available) {
    auto staged = manager.download_and_stage(checked.value().info);
    if (staged) {
        auto receipt = manager.apply_and_relaunch(staged.value());
        if (receipt)
            std::exit(0);   // the updater owns the install now; the process must exit immediately
    }
}
```

Rules that matter in practice:

- A successful `apply_and_relaunch()` only means the updater started. The new build must call
  `report_update_ready(build)` **after** the UI/event loop is genuinely usable, or
  `report_update_failure(build, reason)`. A mismatched nonce/update_id/build/PID, an early exit,
  EOF, or a timeout all trigger rollback.
- `check()` enforces anti-downgrade from `work_root/update-state.json`; a manifest build lower than
  the highest seen build returns `DowngradeRejected`. The updater and helper separately refuse to
  install below the committed build recorded in `work_root/applied-build.json`.
- Channels and rollout are silent no-ops: a mismatched `channel`, or a `rollout` bucket miss on
  `sha256(device_id|version|build)`, returns `UpToDate` rather than an error.
- Deltas: `artifact.delta` / `artifact.deltas` declare `base_build`, per-file entries (whole-file
  replacement, or an RLDP2 patch with `base_sha256`/`result_sha256`), and `deletes`. The result must
  still match `artifact.sha256`, which is always the **target** tree hash.
- Payloads and install roots may live on different filesystems: the payload is materialized into a
  transaction `new` on the install volume and re-hashed there, so every later swap and rollback is a
  same-volume rename.
- `preserved_paths` (`ApplyPolicy`, CLI `--preserve`, or the `HelperConfig` ceiling in service mode)
  declares relative paths inside the install root that must survive a whole-tree swap. Tree swaps
  only; a single-file artifact carrying the field fails at stage time.
- The `update_id` derives from the product, the signed manifest's raw bytes, and the signature. The
  handoff file is `work_root/journal-<update_id>.json`, and the signature over those raw bytes — not
  the journal itself — is what authorizes the updater.

**Other integration surfaces.** `run_update_flow()` (§ minimal UI), `AutoCheckScheduler`,
`InstallerUi` + `InstallerFlow` for WebView hosts, and `HttpProvider` (multi-CDN, resume, retry,
private-source headers) are all documented in
[`README.zh-CN.md` §5](README.zh-CN.md). A runnable background-thread + event-queue host is
[`app/integration_main.cpp`](app/integration_main.cpp). Embedding via CMake is
`add_subdirectory(third_party/relayup)` + `target_link_libraries(MyApp PRIVATE relayup_core)`.

---

## 5. How an update is applied

| Role | Responsibility | Constraint |
| --- | --- | --- |
| Host app + `UpdateManager` | Fetch manifest, verify signature, download, validate, write journal, launch updater | Never touches files that are currently running |
| Updater `relayup_app` | Waits for the host PID, re-verifies, backs up, swaps, health check, rollback, relaunch | Separate executable, **outside** the install root |
| Manifest / artifact | Version, build, URLs, size, SHA-256, signature | Public key is compiled in, never fetched from the manifest |

```
host app                                boot / updater
  check()
  download_and_stage()
  write journal-<update_id>.json
  apply_and_relaunch() ── spawn ───────►  re-verify update_id and the signed manifest
  exit(0)                                 wait for the host PID to exit
                                          materialize payload onto the install volume, re-hash
                                          install → old ; new → install   (same-volume renames)
                                          start the new build, record PID / launch identity
                                          wait for authenticated IPC ready / failure
                                          ready   → health_passed → committed
                                          failure → rollback_pending → restore old → rolled_back
```

Self-update uses three files under the work root — the staged new updater, an `.ack` proving it
started, and an `.abort` when the old updater gives up the handoff. Ack-before-lock is what breaks the
deadlock (the new updater needs the lock the old one holds), and `--no-self-update` prevents A→B→C
recursion. For long-lived products, put a near-static **bootstrapper** in front of the worker:
`relayup_boot` supervises the updater, owns the total timeout, and can finish the transaction
in-process if the worker dies. See [`README.zh-CN.md` §6](README.zh-CN.md).

---

## 6. Security model

- Ed25519 signature over the **raw bytes** of the envelope payload; the updater, the helper, and the
  self-update path each verify independently with a trusted `--public-key` (repeatable, revocable by
  `key_id`). Missing key, wrong schema, or failed verification means refusal, not fallback.
- `ApplyPolicy` requires an absolute install root that is not a filesystem root, a writable parent, a
  safe relative relaunch path, and rejects symlink / reparse-point tricks. Privileged mode additionally
  validates `HelperConfig`, directory ownership and mode bits, and fails closed.
- Privileged helper protocols (macOS XPC, Windows named pipe, Linux Unix socket with `SO_PEERCRED`)
  accept only update entities and payload references — never an arbitrary executable path — and copy
  the payload into a privileged transaction directory before validating it.
- Archives unpack in-process through vendored libarchive 3.7.7 + zlib 1.3.1 with hard limits on path
  escape, entry/file/total bytes, compression ratio, file types and hard links; `expanded_size` must
  match the real output. Manifest and JSON nesting sizes are capped before verification.
- POSIX preserves symlinks whose target is a safe relative path inside the install root (so
  `Versions/Current` in a `.app` survives); Windows update payloads may not contain links at all.
- Rollback moves `install → rejected` and `old → install`, keeps the old entity recoverable on
  failure, and never force-kills the business application.
- Platform signature and signing-identity checks happen after swap-in and before relaunch; a failure
  rolls back instead of launching an unverified build. `allow_untrusted_platform_signature` is an
  explicit downgrade switch (Ed25519 stays mandatory); the default is strict.

Not promised: the plain-user mode does **not** resist a same-privilege local attacker. That threat
model requires the privileged helper with protected config, transaction directories, and client
identity. Keep tokens and signed URL parameters out of logs.

---

## 7. Platform notes

- **Windows**: waits on `OpenProcess(SYNCHRONIZE)`; a running exe cannot be overwritten but can be
  renamed, so the transaction is rename-based. If the host puts the updater in a kill-on-exit job
  object, it dies with the host — use `CREATE_BREAKAWAY_FROM_JOB`. Per-user installs put the updater in
  `%LOCALAPPDATA%\Vendor\Product\updater\<version>\`; service scenarios use a machine-level path such
  as `C:\ProgramData\relayup\bin\`. Neither may sit inside the install root.
- **macOS**: whole-`.app` swap via same-volume rename; quarantine and App Translocation need host
  handling; the updater must live outside the bundle or be copied to a temp directory first.
- **Linux**: single-file transaction replace is the common shape (`install_root` is a directory,
  `relaunch_exe` is the file name inside it). There is no unified system-level executable signature, so
  `require_platform_signature` counts as failure; the boundary is Ed25519 + SHA-256.
- **Privileged helpers** are per platform, with install/uninstall scripts under `platform/`. On all
  three platforms the ceiling for `--preserve` is written into protected config by the install script
  and must match what the recovery task passes on the boot side.

---

## 8. Other languages (C ABI)

C++ is the primary interface. `include/relayup/ffi.h` exposes a stable C ABI (currently
`RELAYUP_ABI_VERSION` 5) so other languages reuse the same verification, journal binding, delta and
rollback logic instead of reimplementing it. Structs carry `abi_version` and `struct_size` and are
zero-initialized; new fields are appended, never reordered. Strings are UTF-8, NUL-terminated, borrowed
for the duration of the call; returned `char *` is released by the matching `relayup_*_free`.
`relayup_manager` is not thread-safe — only `relayup_manager_cancel` may be called from another thread.

Call order: `relayup_manager_create` → `check` → `download_and_stage` → `apply_and_relaunch`
(exit promptly on success). `ctest` runs `relayup_c_abi_smoke`, a pure C program that includes only
`ffi.h` and asserts that `RELAYUP_ABI_VERSION`, `relayup_version()`, and the CMake project version agree.

Rust users: **relayup-rs** is a separate Rust implementation, not a binding to this C ABI; this
repository no longer ships a Rust crate. Full field-evolution rules, error codes, memory ownership and
callback threading: [`docs/abi-contract.md`](docs/abi-contract.md) (Chinese).

---

## 9. Known limits

- v4 is a breaking protocol step (journal schema 4, helper protocol 4). In-flight schema 3
  transactions must reach a terminal state or be re-staged before upgrading, and updater/helper
  protocol levels must never be mixed.
- System install directories (`/Applications`, `Program Files`, `/opt`) are normally not writable:
  direct mode requires a writable parent of the install root, otherwise use the platform helper. Linux
  commits to user-level installs only.
- Single-instance locking is kernel-released (POSIX `flock`, Windows exclusive handle); stale-lock
  cleanup is part of recovery. Process waiting uses kqueue (macOS), pidfd (Linux) with a bounded
  polling fallback.
- `AutoCheckScheduler` only schedules. `UpdateManager` is synchronous; callbacks must post to a
  business thread, and shutdown order is `scheduler.stop()` → worker `request_stop` + join →
  `manager.shutdown()`.
- Because the framework never kills the business process, a locked file or a non-cooperative exit
  extends `rollback_pending` until a login, service start, or manual `--recover-pending` runs. Deployment
  must configure a recovery entry point.
- `keep_backups` is not a quota: `0` deletes the old entity at commit, non-zero keeps this round's
  copy. Long-term cleanup is the host's job.
- Manifest resource caps: 16 MiB envelope text, 8 MiB decoded payload, 64 KiB signature (exactly 64
  bytes), 64 JSON nesting levels. `HttpProviderOptions::max_manifest_bytes` can adjust the HTTP path;
  the local `FileSystemProvider` always uses the fixed caps.

---

## 10. Documentation map

| Document | Language | Contents |
| --- | --- | --- |
| [`README.zh-CN.md`](README.zh-CN.md) | zh (authoritative) | Full README: every API surface, all conventions, build/release gates |
| [`docs/en/01-quick-start.md`](docs/en/01-quick-start.md) | en | English mirror of manual chapter 1 (30-minute chain) |
| [`docs/en/02-concepts.md`](docs/en/02-concepts.md) | en | English mirror of manual chapter 2 (manifest, feed, journal, state sequence) |
| [`docs/en/07-integration.md`](docs/en/07-integration.md) | en | English mirror of manual chapter 7 (C++/C ABI integration, health handshake, `preserved_paths`) |
| [`docs/user-manual/`](docs/user-manual/) | zh (authoritative) | 10-chapter manual: quick start, concepts, signing, local feed, installer UI, helpers, integration, delta, platform limits, async |
| [`docs/CODE_WIKI.md`](docs/CODE_WIKI.md) | zh | Repository-wide code map and implementation records |
| [`docs/state-machine.md`](docs/state-machine.md) | zh | Full state machine and recovery matrix |
| [`docs/v4-protocol.md`](docs/v4-protocol.md) / [`docs/v3-protocol.md`](docs/v3-protocol.md) | zh | Current protocol and the envelope step |
| [`docs/abi-contract.md`](docs/abi-contract.md) | zh | C ABI contract, error codes, ownership, downgrade switch semantics |
| [`docs/http-provider.md`](docs/http-provider.md) / [`docs/sparkle-alignment.md`](docs/sparkle-alignment.md) | zh | HTTP layer design, status-code handling, Sparkle comparison |
| [`docs/key-rotation.md`](docs/key-rotation.md) | zh | Key rotation and revocation runbook |
| [`docs/win-relaunch-token-privileges.md`](docs/win-relaunch-token-privileges.md) / [`docs/win-transaction-file-acl.md`](docs/win-transaction-file-acl.md) | zh | Windows relaunch-API rules and transaction ACL forensics |
| [`docs/linux-single-file.md`](docs/linux-single-file.md) | zh | Linux single-file integration guide |
| [`docs/release-notes/`](docs/release-notes/) | zh | Per-version notes (release notes are bilingual from v0.5.2 onward) |

Translation policy: English covers the front door only. Each translated page states the Chinese commit
it mirrors, and Chinese stays authoritative on conflict. Deep forensic records are not translated,
because they are dated evidence tied to specific runs and issues, and a second copy would drift.

---

## 11. Releases and license

`v*` tags build source, Windows and Linux artifacts and SDKs and run `ctest`, but create no release;
publishing is a separate manual `workflow_dispatch` against an already-green tag build, which reuses
those artifacts instead of recompiling. macOS packages are built, signed, and notarized locally
(`scripts/package-macos.sh --version <tag> --output dist/<tag>`) and uploaded afterwards — the CI
macOS job is a reference implementation held at `if: false`. Artifacts are
`relayup-<tag>-{source,macos-<arch>,windows-x64,linux-x86_64}` plus per-platform SDKs and SHA256SUMS.

relayup is licensed under the [MIT License](LICENSE), SPDX **MIT** (relicensed from AGPL-3.0-only on
2026-12-06; recipients of versions already distributed under AGPL-3.0-only keep those terms). Vendored
versions, sources, local modifications and full license texts are in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and [`third_party/VENDORED.json`](third_party/VENDORED.json).
Every release publishes the matching source archive; binary packages carry a `SOURCE.txt` with commit,
source-archive name, and SHA-256. MIT does not require shipping source — the archive is a project
release practice and a release gate, not a license obligation.

Releases: <https://github.com/LinYuwei82/relayup/releases>
