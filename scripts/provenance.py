"""Offline package receipts. Never open a path supplied by incident or remote data."""
import hashlib
import os
from pathlib import Path
import re
import stat
import time

from ledger import DAY, atomic_write, decode, encode, private_dir, read_private

MAX_BYTES = 512 * 1024 * 1024


def references(root):
    private_dir(root)
    raw = read_private(root / "packages.json", 256 * 1024)
    files = decode(raw.decode("utf-8"))
    if not isinstance(files, dict) or not 1 <= len(files) <= 256:
        raise ValueError("invalid package list")
    for path, row in files.items():
        p = Path(path)
        if (not p.is_absolute() or ".." in p.parts or len(path) > 512
                or "\0" in path
                or path != (p.as_posix().casefold() if os.name == "nt" else str(p))
                or (os.name == "nt" and not re.fullmatch("[a-z]:/[^:]+", path))
                or not isinstance(row, dict) or set(row) != {"source", "sha256"}
                or not isinstance(row["source"], str)
                or not re.fullmatch(r"[a-zA-Z0-9 ._+()@/-]{1,120}", row["source"])
                or not isinstance(row["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", row["sha256"])):
            raise ValueError("invalid package reference")
    return hashlib.sha256(raw).hexdigest(), files


def identity(stream):
    info = os.fstat(stream.fileno())
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_BYTES:
        raise ValueError("unsafe file type or size")
    if os.name == "nt":
        import ctypes
        import msvcrt
        from ctypes import wintypes
        query = ctypes.WinDLL("kernel32", use_last_error=True).GetFileInformationByHandleEx
        query.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
        query.restype = wintypes.BOOL
        handle = msvcrt.get_osfhandle(stream.fileno())
        key = ctypes.create_string_buffer(24)
        basic = ctypes.create_string_buffer(40)
        if not query(handle, 18, key, 24) or not query(handle, 0, basic, 40):
            raise OSError("file identity unavailable")
        serial = int.from_bytes(key.raw[:8], "little")
        ticks = int.from_bytes(basic.raw[16:24], "little")
        return f"{serial}:{key.raw[8:].hex()}:{info.st_size}:{ticks}"
    seconds, ns = divmod(info.st_mtime_ns, 10**9)
    return f"{info.st_dev}:{info.st_ino}:{info.st_size}:{seconds}:{ns}"


def measure(path):
    p = Path(path)
    if os.name == "nt":
        import ctypes
        drive_type = ctypes.WinDLL("kernel32").GetDriveTypeW
        drive_type.argtypes = (ctypes.c_wchar_p,)
        if drive_type(p.anchor) != 3:
            raise ValueError("only local fixed disks")
    for part in [*reversed(p.parents), p]:
        meta = part.lstat()
        if (stat.S_ISLNK(meta.st_mode) or getattr(meta, "st_file_attributes", 0) &
                (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE)):
            raise ValueError("unsafe path")
    if not stat.S_ISREG(meta.st_mode):
        raise ValueError("unsafe file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(p, flags), "rb") as stream:
        before = identity(stream)
        size = os.fstat(stream.fileno()).st_size
        h = hashlib.sha256()
        remaining = size
        while remaining:
            chunk = stream.read(min(1 << 20, remaining))
            if not chunk:
                raise ValueError("short file")
            h.update(chunk)
            remaining -= len(chunk)
        if (before != identity(stream) or not os.path.samestat(meta, os.fstat(stream.fileno()))
                or not os.path.samestat(meta, p.lstat())):
            raise ValueError("file changed during verification")
        return before, h.hexdigest()


def verify(root):
    manifest, files = references(root)
    records = {}
    for path, ref in files.items():
        try:
            file_id, actual = measure(path)
            records[path] = dict(file_id=file_id, match=actual == ref["sha256"])
        except (OSError, ValueError, OverflowError):
            records[path] = dict(file_id=None, match=False)
    result = dict(manifest=manifest, checked=int(time.time()), records=records)
    atomic_write(root / "verification.json", encode(result).encode("ascii"))
    verified = sum(r["match"] for r in records.values())
    return dict(verified=verified, failed=len(records)-verified)


def catalog(db, now):
    root = Path(db.execute("PRAGMA database_list").fetchone()[2]).parent
    try:
        manifest, files = references(root)
        receipt = decode(read_private(root / "verification.json", 256 * 1024).decode("utf-8"))
        if (not isinstance(receipt, dict) or receipt.get("manifest") != manifest
                or not isinstance(receipt.get("records"), dict) or type(receipt.get("checked")) is not int
                or not 0 <= now - receipt["checked"] < 7 * DAY):
            return {}
        return {path: dict(record, **files[path], checked=receipt["checked"])
                for path, record in receipt["records"].items() if path in files and isinstance(record, dict)}
    except (OSError, ValueError, RecursionError, OverflowError):
        return {}


def evidence(index, event):
    context = event.get("context", {})
    facts = {}
    for field, key in (("image", "file_id"), ("parent", "parent_file_id")):
        ref = index.get(event.get(field))
        if not ref:
            facts[field] = {"status": "No current package check"}
        elif ref.get("match") is not True:
            facts[field] = {"status": "Hash mismatch or file unavailable"}
        elif not context.get(key) or context[key] != ref.get("file_id"):
            facts[field] = {"status": "Different file identity"}
        else:
            facts[field] = dict(status="SHA-256 matched", source=ref["source"],
                                sha256=ref["sha256"], checked=ref["checked"])
    facts["verified"] = all(v["status"] == "SHA-256 matched" for v in facts.values())
    return facts


def recheck(root, event):
    """Hash just the two configured files outside the SQLite writer lock."""
    _, files = references(root)
    seen = {}
    for field, key in (("image", "file_id"), ("parent", "parent_file_id")):
        path = event[field]
        if path not in files:
            raise ValueError("missing package reference")
        if path not in seen:
            seen[path] = measure(path)
        if seen[path] != (event["context"][key], files[path]["sha256"]):
            raise ValueError("package file changed, verify files again")


def job_receipts(db, now):
    """Optional locally supplied job evidence. Never interpreted as policy."""
    root = Path(db.execute("PRAGMA database_list").fetchone()[2]).parent
    try:
        private_dir(root)
        rows = decode(read_private(root / "job-receipts.json", 65536).decode("utf-8"))
        if not isinstance(rows, list) or len(rows) > 128:
            return {}
        result = {}
        for row in rows:
            if (not isinstance(row, dict) or set(row) != {"run", "scope", "observed", "label"}
                    or not all(isinstance(row[k], str) and re.fullmatch("[a-f0-9]{64}", row[k])
                               for k in ("run", "scope"))
                    or type(row["observed"]) is not int or not isinstance(row["label"], str)
                    or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}", row["label"])):
                return {}
            key = (row["run"], row["scope"])
            if key in result:
                return {}
            result[key] = row
        return {k: v for k, v in result.items() if 0 <= now - v["observed"] <= 7 * DAY}
    except (ValueError, OSError, RecursionError, OverflowError):
        return {}
