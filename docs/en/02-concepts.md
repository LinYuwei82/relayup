# 2. Core concepts: manifest, feed, journal, and the update sequence

> **Translated page.** The authoritative text is the Chinese
> [`docs/user-manual/02-concepts.md`](../user-manual/02-concepts.md), mirrored at commit `4ddff82`
> (blob `423b6313295736ffb3304826bfa80407223bd01f`); after that anchor the Chinese page only gained
> its own pointer line back here, plus one cross-reference made explicit at the end of §2.6 (it now
> names `README.zh-CN.md` §7 instead of "the repo README") — neither changes any claim or protocol
> surface. Only prose is translated; state names, field
> names, and transcripts are kept verbatim because they are protocol surface. If the Chinese page has
> moved past that anchor, treat this page as stale and read the Chinese one.

## 2.1 The four roles

| Role | Responsibility | Constraint |
| --- | --- | --- |
| Main program + `UpdateManager` | Fetch the manifest, verify the signature, download, validate, write the journal, launch the updater | Never touches files that are currently running inside the install directory |
| Updater `relayup_app` | Waits for the main program to exit, re-verifies the manifest, backs up, replaces, health check, rollback, relaunch | Separate executable, placed outside the install directory |
| Manifest and artifact | Version, build, URL, size, SHA-256, signature | The public key is compiled or configured into the program, never fetched from the manifest |
| Work directory `work/` | Staged artifacts, journal, locks, backup transactions | May live on a different filesystem than the install directory |

## 2.2 The update sequence

```text
main program                            updater / boot
  check()
  download_and_stage()
  write journal-<update_id>.json
  apply_and_relaunch() ── spawn ───────►  re-verify update_id and the signed manifest
  exit(0)                                 wait for the main program PID to exit
                                          materialize payload to new on the install volume, re-hash
                                          install → old ; new → install   (same-volume renames)
                                          start the new program, record PID / launch identity
                                          wait for authenticated IPC ready / failure
                                          ready → health_passed → committed
                                          failure → rollback_pending → restore old → rolled_back
```

Two points that matter:

1. Success from `apply_and_relaunch()` only means the updater was launched, not that the install
   finished. The caller must end the process immediately.
2. The new build must call `report_update_ready(build)` once the main loop / UI is genuinely usable,
   or call `report_update_failure(build, reason)` and exit before serving traffic. Otherwise the
   updater treats it as a timeout and rolls back.

## 2.3 Two feed shapes

### Single-file artifact (verified in this manual)

```text
feed/
  manifest.json         # v3 unified envelope (seal output)
  MyApp                 # the file artifact.url points to
```

`artifact.archive` is `false`, `install_root` is a directory, and `relaunch_exe` is a relative path
inside that directory. The executable inside a macOS `.app` is a common case of this shape.

### Directory artifact (not covered by these examples)

```text
feed/
  manifest.json         # v3 unified envelope (seal output)
  payload/              # this whole directory becomes install_root
```

`artifact.url` points to `payload`. What `artifact.sha256` means depends on the artifact shape: for a
directory artifact it is the **directory tree hash**, for a single file it is the file hash, and for an
archive it is the hash of the archive itself. Archives additionally require `artifact.archive=true`
plus an exact `expanded_size`; a missing field or a mismatched unpacked byte total is rejected. When an
archive participates in a delta, `artifact.tree_sha256` is also required to re-verify the target tree
after unpacking and patching.

## 2.4 Manifest fields

A v3 manifest is a **self-contained JSON envelope**:
`{"relayup":1,"payload_b64":...,"signature_b64":...,"key_id":...}`. `signature_b64` covers the raw
bytes after decoding `payload_b64`. `key_id` is optional; once declared, verification only accepts a
trusted key with the same id (written with `seal --key-id`). The payload root must not contain
`signature` / `signature_url` / `key_id`. The table below describes fields **inside the payload**:

| Field | Required | Notes |
| --- | --- | --- |
| `version` | yes | User-facing version, e.g. `1.1.0` |
| `build` | yes | Monotonically increasing integer; used for comparison and delta baselines |
| `channel` | no | Channel name, e.g. `stable` |
| `rollout` | no | Rollout percentage 0–100; clients filter with a stable sha256 bucket over device_id, version, build. 100 means everyone |
| `minimum_os` | no | Minimum OS version |
| `architectures` | no | Allowed architectures, e.g. `["arm64", "x86_64"]` |
| `release_notes` | no | Update notes shown to the user |
| `release_notes_url` | no | Link to the full notes |
| `artifact.url` | conditional | Artifact relative path or URL; a delta-only manifest may omit it, meaning there is no full fallback |
| `artifact.size` | no | Artifact byte size; 0 means size is not separately checked (the hash is always checked) |
| `artifact.sha256` | yes | File hash or directory tree hash |
| `artifact.signature` | no | Detached Ed25519 signature over the artifact bytes (a different signature domain from the envelope signature) |
| `artifact.archive` | no | Whether the artifact is an archive; when true, `expanded_size` is mandatory |
| `artifact.expanded_size` | conditional | Total bytes of regular files after unpacking |
| `artifact.mirrors` | no | Fallback download addresses |
| `artifact.deltas` | no | Delta patch list, see chapter 8 ([Chinese](../user-manual/08-delta.md)) |

Clients recompute and compare the manifest's `sha256` and `size`; the signature alone is not trusted
for integrity.

## 2.5 The journal and the work directory

One staging run produces, under `work/`:

```text
work/
  journal-<update_id>.json    # handoff file between main program and updater
  stage-1.1.0/                # the staged artifact
  apply.lock                  # updater single-instance lock (during apply)
  update-state.json           # persisted state for anti-downgrade and skipped versions
  applied-build.json          # the last successfully committed product/build/version/update_id
  device-id                   # rollout bucket identity, auto-generated when not configured explicitly
  supervisor.lock             # supervision lock, used with relayup_boot
```

`update_id` binds the product, the manifest's raw bytes, and the signature. The updater never treats
the local paths inside a journal as a source of authority: it re-validates the manifest, the artifact,
and the install root policy.

The complete sequence of `state` strings in a transaction journal:

```text
prepared → materializing → ready → applying → applied
         → health_wait → health_passed → committed

failure at applied/health_wait → rollback_pending → restore old → rolled_back
```

The success path is `prepared → materializing → ready → applying → applied → health_wait → health_passed → committed`;
failure goes through `rollback_pending → rolled_back`. On failure the old
version stays in the transaction directory and the updater never force-kills the business process;
recovery continues on a later trigger — a login, a service start, or
`relayup_boot --recover-pending`. `relayup_boot --recover-pending` is covered by the three-platform
E2E in `ci.yml`; automatic triggers such as login and service start are not verified (see the status
table on the [manual index page](../user-manual/README.md), currently Chinese only).

## 2.6 Security boundaries

- The manifest is a unified envelope whose Ed25519 signature covers the payload's raw bytes; the
  public key must come from trusted configuration or be compiled into the program.
- A journal cannot widen permissions: the install root, the launch path, and the public key all come
  from a trusted `ApplyPolicy` or from helper configuration.
- Plain-user mode does not promise resistance to a same-privilege local attacker. System-level installs
  on macOS/Windows should use the privileged helper; Linux commits to user-level installs only (system
  level is outside the committed scope).
- The payload is materialized inside the install volume and re-hashed there, so every swap and
  rollback is a same-volume rename.

For the fuller threat model, see §7 of the authoritative Chinese
[README.zh-CN.md](../../README.zh-CN.md) (the [English README](../../README.md) §6 is a condensation).
