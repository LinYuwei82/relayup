#!/usr/bin/env python3
"""为 Windows 提权安装器 E2E 生成 v4 journal（统一信封清单 + 交接文件）。

用法: write_windows_journal.py <root> <product> <signer> <public_key_spec> [--preserve rel]...
root 下需存在 payload/、feed/ 与 signing-key.secret。--preserve 写进 journal 的
preserved_paths，必须是已排序去重的安装根内相对路径（与产品侧规范形一致）。
"""
import base64
import hashlib
import json
import os
import struct
import subprocess
import sys


def tree_digest(payload: str) -> str:
    """镜像 src/sha256.cpp 的 updater-tree-v1：递归、仅普通文件、相对路径用正斜杠、
    按 UTF-8 字节序排序。只有顶层文件时与旧实现逐字节一致，故不改动既有判据。
    """
    entries = []
    for dirpath, _dirnames, filenames in os.walk(payload):
        for name in filenames:
            full = os.path.join(dirpath, name)
            relative = os.path.relpath(full, payload).replace(os.sep, "/")
            entries.append((relative, full))
    entries.sort(key=lambda entry: entry[0].encode("utf-8"))
    hasher = hashlib.sha256(b"updater-tree-v1\n")
    for relative, full in entries:
        with open(full, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        hasher.update(relative.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(digest.encode())
        hasher.update(b"\n")
    return hasher.hexdigest()


def main(argv: list) -> int:
    if len(argv) < 5:
        print(__doc__, file=sys.stderr)
        return 2
    root, product, signer, key = argv[1:5]
    preserved = []
    schema = 4
    rest = argv[5:]
    while rest:
        if rest[0] == "--schema" and len(rest) >= 2:
            schema = int(rest[1])
            rest = rest[2:]
            continue
        if rest[0] != "--preserve" or len(rest) < 2:
            print(__doc__, file=sys.stderr)
            return 2
        preserved.append(rest[1])
        rest = rest[2:]
    preserved = sorted(set(preserved))
    payload = os.path.join(root, "payload")
    feed = os.path.join(root, "feed")
    digest = tree_digest(payload)
    manifest = json.dumps(
        {
            "version": "1.1.0",
            "build": 2,
            "artifact": {"url": "payload", "size": 0, "sha256": digest},
        },
        separators=(",", ":"),
    )
    # v3：清单以统一信封发布。签名覆盖 payload 原始字节，信封内 base64 需规范。
    payload_path = os.path.join(feed, "manifest.payload.json")
    with open(payload_path, "wb") as handle:
        handle.write(manifest.encode("utf-8"))
    signature_path = os.path.join(feed, "manifest.sig")
    subprocess.run(
        [
            signer,
            "sign",
            "--key",
            os.path.join(root, "signing-key.secret"),
            "--input",
            payload_path,
            "--output",
            signature_path,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    with open(signature_path, encoding="utf-8") as handle:
        signature = handle.read().strip()
    envelope = {
        "relayup": 1,
        "payload_b64": base64.b64encode(manifest.encode("utf-8")).decode("ascii"),
        "signature_b64": signature,
        "key_id": "ci",
    }
    manifest_path = os.path.join(feed, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(envelope, handle)
    os.remove(signature_path)
    identity = b"relayup-update-v2\0"
    for value in (product, manifest, signature):
        encoded = value.encode("utf-8")
        identity += struct.pack(">Q", len(encoded)) + encoded
    journal = {
        "schema": schema,
        "product": product,
        "update_id": hashlib.sha256(identity).hexdigest(),
        "from_version": "1.0.0",
        "from_build": 1,
        "to_version": "1.1.0",
        "to_build": 2,
        "artifact_sha256": digest,
        "artifact_size": 0,
        "install_mode": "tree",
        "payload_file": "",
        "manifest_payload_b64": envelope["payload_b64"],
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
    # 空列表不写键：与 src/journal.cpp 的规范序列化同形（产品侧仅在非空时输出该键）。
    if preserved:
        journal["preserved_paths"] = preserved
    with open(os.path.join(root, "journal.json"), "w", encoding="utf-8") as handle:
        json.dump(journal, handle)
    print(key)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
