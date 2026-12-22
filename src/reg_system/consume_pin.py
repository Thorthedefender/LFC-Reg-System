"""Standalone standard-library-only candidate pin verifier; no network or execution."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from io import BytesIO
from zipfile import ZipFile, BadZipFile, ZIP_STORED

CONSUMERS = {"LFC-Staff-System", "LFC-Reg-System", "LFC-Website", "LFC-Windows", "LFC-Android"}
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"0\.1\.0-dev\.(0|[1-9][0-9]{0,5})")
MAX = 64 * 1024 * 1024


def _match(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate pin field.")
        result[key] = value
    return result


def read_regular(root: Path, name: str, limit: int) -> bytes:
    if (not root.is_absolute() or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name) or
            os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd):
        raise ValueError("Unsupported candidate path.")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
                raise ValueError("Invalid candidate artifact.")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(limit + 1)
            after = os.fstat(fd)
            if len(raw) != before.st_size or len(raw) > limit or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError("Candidate artifact changed.")
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def parse_pin(raw: bytes, expected_consumer: str) -> dict:
    if type(raw) is not bytes or len(raw) > 64 * 1024:
        raise ValueError("Invalid pin.")
    data = json.loads(raw, object_pairs_hook=_unique)
    fields = {"schema_version", "provider", "consumer", "status", "version", "source_commit",
              "dependencies_sha256", "compatibility_sha256", "matrix_sha256", "artifacts",
              "required_capabilities"}
    if (type(data) is not dict or set(data) != fields or type(data["schema_version"]) is not int or
            data["schema_version"] != 1 or data["provider"] != "LFC-Foundation" or
            expected_consumer not in CONSUMERS or data["consumer"] != expected_consumer or
            data["status"] != "development-only" or not _match(VERSION, data["version"]) or
            not _match(HEX40, data["source_commit"]) or
            any(not _match(HEX64, data[key]) for key in ("dependencies_sha256", "compatibility_sha256", "matrix_sha256"))):
        raise ValueError("Invalid candidate pin context.")
    capabilities = data["required_capabilities"]
    if (type(capabilities) is not list or not capabilities or len(capabilities) > 16 or
            not all(type(cap) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", cap) for cap in capabilities) or
            len(set(capabilities)) != len(capabilities)):
        raise ValueError("Invalid capability set.")
    allowed = [f"lfc-foundation-{data['version']}.pyz", f"lfc-foundation-{data['version']}-shared.zip"]
    artifacts = data["artifacts"]
    if type(artifacts) is not list or len(artifacts) != len(allowed):
        raise ValueError("Invalid artifact set.")
    for item, name in zip(artifacts, allowed, strict=True):
        if (type(item) is not dict or set(item) != {"name", "size", "sha256"} or item["name"] != name or
                type(item["size"]) is not int or not 0 < item["size"] <= MAX or not _match(HEX64, item["sha256"])):
            raise ValueError("Invalid pinned artifact.")
    return data


def verify_pin(root: Path, pin: dict) -> dict[str, bytes]:
    result = {}
    for item in pin["artifacts"]:
        raw = read_regular(root, item["name"], MAX)
        if len(raw) != item["size"] or hashlib.sha256(raw).hexdigest() != item["sha256"]:
            raise ValueError("Candidate differs from independently reviewed pin.")
        result[item["name"]] = raw
    shared = result[pin["artifacts"][1]["name"]]
    try:
        with ZipFile(BytesIO(shared)) as archive:
            entries = archive.infolist()
            if len({entry.filename for entry in entries}) != len(entries):
                raise ValueError("Duplicate shared bundle member.")
            for name, field in (("requirements-offline-linux-x64.lock", "dependencies_sha256"),
                                ("registry/dependencies.json", "compatibility_sha256"),
                                ("registry/consumer-compatibility.json", "matrix_sha256")):
                info = archive.getinfo(name)
                if info.compress_type != ZIP_STORED or not 0 < info.file_size <= 1024 * 1024:
                    raise ValueError("Invalid evidence member.")
                if hashlib.sha256(archive.read(info)).hexdigest() != pin[field]:
                    raise ValueError("Pinned evidence digest mismatch.")
    except (KeyError, BadZipFile, RuntimeError, OSError) as exc:
        raise ValueError("Invalid pinned shared bundle.") from exc
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-dir", type=Path, required=True)
    parser.add_argument("--pin", type=Path, required=True)
    parser.add_argument("--consumer", choices=sorted(CONSUMERS), required=True)
    args = parser.parse_args()
    try:
        pin_path = args.pin.absolute()
        pin = parse_pin(read_regular(pin_path.parent, pin_path.name, 64 * 1024), args.consumer)
        verify_pin(args.candidate_dir.absolute(), pin)
        print(json.dumps({"ok": True, "provider": pin["provider"], "consumer": pin["consumer"],
                          "version": pin["version"], "source_commit": pin["source_commit"],
                          "status": "artifact-pin-verified", "runtime_integration_verified": False}, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError):
        print('{"ok":false,"status":"artifact-pin-rejected"}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
