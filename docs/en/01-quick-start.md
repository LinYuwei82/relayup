# 1. Quick start: run one update chain in 30 minutes

> **Translated page.** The authoritative text is the Chinese
> [`docs/user-manual/01-quick-start.md`](../user-manual/01-quick-start.md), mirrored at commit
> `4ddff82` (blob `6bbbe8b1efdac0d7332d15fad06690a9107832c6`); the only change to the Chinese page
> after that anchor is its own pointer line back here. Only prose is translated here:
> commands, terminal transcripts, hashes and manifest samples are kept byte-for-byte as recorded,
> because those are the evidence. If the Chinese page has moved past that anchor, treat this page as
> stale and read the Chinese one.

Chapter goal: touch no real install directory. Everything happens in temporary directories, covering
*generate a key → write a manifest → sign it → stage an update*. When you finish, you have a journal
and a staged directory you can inspect, and you understand relayup's core data flow.

## 1.1 Get the binaries

A release package contains these tools:

| Tool | Purpose |
| --- | --- |
| `relayup_sign` | Generate Ed25519 keys, sign/seal unified-envelope manifests, verify |
| `relayup_demo` | Simulate one *check → download → stage* against a local directory |
| `relayup_app` | The standalone updater: replacement, rollback, relaunch |
| `relayup_integration` | In-app integration example: background thread + event queue |
| `relayup_delta` | Generate RLDP2 binary patches |
| `relayup_helper` | Privileged helper for system-level install directories |
| `relayup_boot` | Stable bootstrapper: supervises the updater and performs recovery |

This chapter uses the already-built macOS arm64 binaries from the repository:

```text
build/relayup_app
build/relayup_demo
build/relayup_sign
build/relayup_delta
build/relayup_integration
build/relayup_helper
build/relayup_boot
```

To build from source (the commands come from the repository README; they were not re-run for this
chapter):

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Linux needs the `libcurl` development package. Ubuntu 22.04's GCC 11 has no `std::expected`, so use
`g++-12`.

## 1.2 Create a temporary workspace

Every example below runs under `/tmp/relayup-manual-demo` and writes nothing to system directories.
`$RELAYUP_REPO` is the absolute path of your checkout; later chapters reuse the same variable:

```bash
mkdir -p /tmp/relayup-manual-demo/{feed,install,work}
cd /tmp/relayup-manual-demo
RELAYUP_REPO="$HOME/src/relayup"
export PATH="$RELAYUP_REPO/build:$PATH"
```

What each directory means:

- `feed/`: the update source — `manifest.json` (a v3 unified envelope) plus the artifact
- `install/`: the simulated application install directory
- `work/`: staging, journal, lock files

## 1.3 Generate a release key

```bash
relayup_sign keygen --out release-key --id manual-demo
```

Actual output (the screenshot's file name is `release-key-shot2`; the name is yours to choose):

![keygen actual output](../user-manual/images/01-keygen.png)

Output fields:

| Field | Meaning |
| --- | --- |
| `public_key` | Base64 Ed25519 public key; configure it into the client |
| `key_id` | Key identifier, used for rotation and envelope declaration (`seal --key-id`) |
| `public_key_spec` | `id=base64` form, convenient when several public keys are configured |
| `public_file` / `secret_file` | Paths of the public / secret key files |

The secret key file is `0600` (`-rw-------`) at creation time — no follow-up `chmod` needed. Verified
by re-running `keygen` under `umask 022`:

```text
-rw------- newkey.secret
-rw-r--r-- newkey.public
```

Overwriting an existing secret file tightens it to `0600` as well. Windows has no POSIX permission
bits, so the secret file inherits the parent directory's ACL: restrict the key directory on the
release machine to the release account only. Keep the secret key on the release machine.

## 1.4 Prepare a single-file artifact

To avoid depending on a directory tree hash, the quick start uses a single-file artifact:

```bash
cat > feed/MyApp <<'EOF'
#!/bin/sh
echo "MyApp 1.1.0 running"
EOF
chmod +x feed/MyApp

# simulate the previously installed version
cat > install/MyApp <<'EOF'
#!/bin/sh
echo "MyApp 1.0.0 running"
EOF
chmod +x install/MyApp
```

Compute the artifact size and SHA-256:

```bash
stat -f%z feed/MyApp
shasum -a 256 feed/MyApp
```

On macOS this yields 37 bytes and the SHA-256:

```text
8677e9c0440bf1caaf6c7266d898313e68328d7f3a94d5f5f3f5abe16b1b44eb
```

## 1.5 Write the manifest and seal it into an envelope

The manifest payload `feed/manifest.payload.json` (a v3 manifest no longer contains
`signature` / `signature_url` fields):

```json
{
  "version": "1.1.0",
  "build": 2,
  "channel": "stable",
  "release_notes": "用户手册演示版本",
  "artifact": {
    "url": "MyApp",
    "size": 37,
    "sha256": "8677e9c0440bf1caaf6c7266d898313e68328d7f3a94d5f5f3f5abe16b1b44eb",
    "archive": false
  }
}
```

(`release_notes` keeps the literal value recorded in the run: `用户手册演示版本` — "user manual demo
release". It is an input you author, so your own value can be in any language.)

`seal` signs the payload's raw bytes and writes the self-contained envelope `feed/manifest.json`:

```bash
relayup_sign seal --key release-key.secret \
  --input feed/manifest.payload.json --output feed/manifest.json
```

![signing and verification actual output](../user-manual/images/02-sign-verify.png)

The envelope shape is `{"relayup":1,"payload_b64":...,"signature_b64":...,"key_id":...}`, and the
signature strictly covers the decoded bytes of `payload_b64`. Add `--key-id manual-demo` when you want
the envelope bound to a key id; clients verify only against built-in or configured public keys. For
the errors you actually get after tampering with a manifest, see chapter 3
([Chinese](../user-manual/03-signing.md)).

The feed directory now looks like this:

```text
feed/
  manifest.json       # seal output: unified envelope
  MyApp
```

## 1.6 Stage an update

```bash
relayup_demo --source feed --install install --work work \
  --updater relayup_app --current-version 1.0.0 --current-build 1 \
  --relaunch MyApp --public-key "$(cat release-key.public)"
```

![demo staging actual output](../user-manual/images/03-demo.png)

Reading the output:

- `update available: 1.1.0 build 2` — the manifest is newer than the current version
- `staged 37/37 bytes` — the artifact was downloaded into the staging directory and hash-verified
- `journal: ...` — the handoff file that will be given to the updater
- `payload: ...` — the path of the staged artifact
- `dry run; pass --apply to hand off to the updater` — without `--apply`, staging only; no updater is
  launched

Inspect what was staged:

```bash
find work -maxdepth 2 -type f | sort
cat work/stage-1.1.0/MyApp
```

## 1.7 What to read next

- To understand manifest fields, the journal, and the state machine: chapter 2
  ([English](02-concepts.md)).
- To integrate with your own application: chapter 4 (local feed,
  [Chinese](../user-manual/04-local-feed.md)) and chapter 7 ([English](07-integration.md)).
- For a full installer window: chapter 5 ([Chinese](../user-manual/05-installer-ui.md)).
- If your install root is `/Applications` or `Program Files`: the privileged helper in chapter 6
  ([Chinese](../user-manual/06-helper.md)).
- On Linux, use a user-level install (install root inside a directory the current user can write).
  System-level installs such as `/opt` are outside the committed scope.
- For delta updates: chapter 8 ([Chinese](../user-manual/08-delta.md)).

`--apply` launches the updater and replaces the install directory; the examples in this chapter stop
at staging. Full replacement, the health handshake, and rollback are covered by the three-platform
real-process E2E in `ci.yml` and by the real-machine helper records (see the status table on the
[manual index page](../user-manual/README.md), currently Chinese only). Before integrating a real
application, read the health handshake requirements in chapter 7
([English](07-integration.md)).
