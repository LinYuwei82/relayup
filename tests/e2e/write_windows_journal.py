#!/usr/bin/env python3
"""为 Windows 提权安装器 E2E 生成 v2 journal（清单签名 + 交接文件）。

用法: write_windows_journal.py <root> <product> <signer> <public_key_spec>
root 下需存在 payload/、feed/ 与 signing-key.secret。
"""
import hashlib
import json
import os
import struct
import subprocess
import sys


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    root, product, signer, key = sys.argv[1:5]
    payload = os.path.join(root, "payload")
    feed = os.path.join(root, "feed")
    names = sorted(
        name for name in os.listdir(payload) if os.path.isfile(os.path.join(payload, name))
    )
    hasher = hashlib.sha256(b"updater-tree-v1\n")
    for name in names:
        with open(os.path.join(payload, name), "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        hasher.update(name.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(digest.encode())
        hasher.update(b"\n")
    manifest = json.dumps(
        {
            "version": "1.1.0",
            "build": 2,
            "artifact": {"url": "payload", "size": 0, "sha256": hasher.hexdigest()},
        },
        separators=(",", ":"),
    )
    manifest_path = os.path.join(feed, "manifest.json")
    with open(manifest_path, "wb") as handle:
        handle.write(manifest.encode("utf-8"))
    signature_path = os.path.join(feed, "manifest.sig")
    subprocess.run(
        [
            signer,
            "sign",
            "--key",
            os.path.join(root, "signing-key.secret"),
            "--input",
            manifest_path,
            "--output",
            signature_path,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    with open(signature_path, encoding="utf-8") as handle:
        signature = handle.read().strip()
    identity = b"relayup-update-v2\0"
    for value in (product, manifest, signature):
        encoded = value.encode("utf-8")
        identity += struct.pack(">Q", len(encoded)) + encoded
    journal = {
        "schema": 2,
        "product": product,
        "update_id": hashlib.sha256(identity).hexdigest(),
        "from_version": "1.0.0",
        "from_build": 1,
        "to_version": "1.1.0",
        "to_build": 2,
        "artifact_sha256": hasher.hexdigest(),
        "artifact_size": 0,
        "install_mode": "tree",
        "payload_file": "",
        "manifest_raw": manifest,
        "manifest_signature": signature,
        "manifest_key_id": "ci",
        "state": "prepared",
        "revision": 0,
        "health_nonce": "",
        "child_pid": 0,
        "child_start_id": "",
        "health_passed": False,
        "recovery_count": 0,
    }
    with open(os.path.join(root, "journal.json"), "w", encoding="utf-8") as handle:
        json.dump(journal, handle)
    print(key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
