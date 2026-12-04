"""Verify zip and tar archives against a manifest without extracting anything to disk.

Each member is streamed through SHA-256 in fixed chunks. Members that would land outside the
restore folder (zip-slip, absolute paths, drive letters, escaping links) are flagged and never read.
"""

from __future__ import annotations

import bz2
import gzip
import os
import posixpath
import re
import struct
import tarfile
import time
import zipfile
import zlib
from pathlib import Path

from .manifest import CHUNK_SIZE, Entry, Issue, Manifest, hash_stream, os_path, restore_hazards
from .verify import MTIME_TOLERANCE_NS, Diff, VerifyResult, compare, new_hazards

try:
    import lzma

    _LZMA_ERRORS: tuple[type[BaseException], ...] = (lzma.LZMAError,)
except ImportError:  # pragma: no cover - Python built without lzma
    _LZMA_ERRORS = ()

_READ_ERRORS = (OSError, EOFError, zlib.error, struct.error, zipfile.BadZipFile, tarfile.TarError, *_LZMA_ERRORS)
_DRIVE = re.compile(r"^[A-Za-z]:")


def unsafe_member_reason(name: str) -> str | None:
    """Why extracting this member name would write outside the target folder, or None if safe."""
    n = name.replace("\\", "/")
    if "\x00" in n:
        return "member name contains a NUL byte"
    if n.startswith("/"):
        return "absolute path member: would write outside the restore folder"
    if _DRIVE.match(n):
        return "drive-letter path member: absolute on Windows"
    depth = 0
    for part in n.split("/"):
        if part == "..":
            depth -= 1
            if depth < 0:
                return "path traversal (zip-slip): '..' climbs out of the restore folder"
        elif part not in ("", "."):
            depth += 1
    return None


def _link_reason(member: str, target: str) -> str | None:
    t = target.replace("\\", "/")
    if t.startswith("/") or _DRIVE.match(t):
        return f"link member points to an absolute path {target!r}"
    if unsafe_member_reason(posixpath.join(posixpath.dirname(member), t)):
        return f"link member escapes the restore folder via {target!r}"
    return None


def _clean(name: str) -> str:
    n = name.replace("\\", "/")
    while n.startswith("./"):
        n = n[2:]
    return n.rstrip("/")


def _strip(name: str, n: int) -> str:
    parts = name.split("/")
    return "/".join(parts[n:]) if len(parts) > n else ""


def _zip_members(path: str, chunk_size: int):
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            mode = (info.external_attr >> 16) & 0o170000
            mtime = int(time.mktime((*info.date_time, 0, 0, -1)) * 1e9)
            reason = unsafe_member_reason(info.filename)
            if reason:
                yield info.filename, None, reason
                continue
            try:
                if mode == 0o120000:
                    target = zf.read(info)[:4096].decode("utf-8", "replace")
                    reason = _link_reason(_clean(info.filename), target)
                    yield info.filename, Entry(_clean(info.filename), "symlink", 0, mtime, None, target), reason
                    continue
                with zf.open(info) as f:
                    digest, size = hash_stream(f, chunk_size)
                yield info.filename, Entry(_clean(info.filename), "file", size, mtime, digest), None
            except RuntimeError as exc:  # encrypted member
                yield info.filename, Diff("unreadable", _clean(info.filename), f"cannot read member: {exc}"), None
            except _READ_ERRORS as exc:
                yield info.filename, Diff("unreadable", _clean(info.filename),
                                          "member failed to decompress or its CRC is wrong "
                                          f"({type(exc).__name__})"), None


class _Counting:
    """Read-only wrapper that counts decompressed bytes, so the end of the tar can be checked."""

    def __init__(self, f) -> None:
        self.f, self.n = f, 0

    def read(self, size: int = -1) -> bytes:
        b = self.f.read(size)
        self.n += len(b)
        return b


def _decompressor(raw):
    """Pick the stdlib decompressor from magic bytes. Using gzip/bz2/lzma file objects (not tarfile's
    own stream decoder) makes a cut-off compressed stream raise EOFError on every Python version."""
    head = raw.read(6)
    raw.seek(0)
    if head[:2] == b"\x1f\x8b":
        return gzip.GzipFile(fileobj=raw, mode="rb")
    if head[:3] == b"BZh":
        return bz2.BZ2File(raw)
    if head == b"\xfd7zXZ\x00":
        if not _LZMA_ERRORS:
            raise tarfile.CompressionError("this Python was built without lzma")
        return lzma.LZMAFile(raw)
    return raw


def _tar_members(path: str, chunk_size: int):
    # Streaming mode ("r|"): one forward pass over the decompressed bytes, no seeking.
    # Truncation is caught three ways: the decompressor hits EOF early, a member's data is shorter
    # than its header says, or the stream ends without the zero-filled end-of-archive block.
    with open(os_path(path), "rb") as raw:
        stream = _Counting(_decompressor(raw))
        with tarfile.open(fileobj=stream, mode="r|") as tf:
            hashes: dict[str, Entry] = {}
            for m in tf:
                if m.isdir():
                    continue
                name = _clean(m.name)
                mtime = int(m.mtime * 1e9)
                reason = unsafe_member_reason(m.name)
                if reason:
                    yield m.name, None, reason
                    continue
                if m.issym():
                    yield m.name, Entry(name, "symlink", 0, mtime, None, m.linkname), _link_reason(name, m.linkname)
                elif m.islnk():
                    src = hashes.get(_clean(m.linkname))
                    reason = (unsafe_member_reason(m.linkname)
                              and f"hard link to {m.linkname!r} escapes the restore folder")
                    e = Entry(name, "file", src.size if src else 0, mtime, src.sha256 if src else None)
                    yield m.name, e, reason
                elif m.isfile():
                    f = tf.extractfile(m)
                    digest, size = hash_stream(f, chunk_size) if f else (None, 0)
                    if size != m.size:
                        raise tarfile.ReadError(f"member {m.name!r} has {size} of {m.size} bytes: "
                                                "unexpected end of data")
                    hashes[name] = e = Entry(name, "file", size, mtime, digest)
                    yield m.name, e, None
                else:
                    yield m.name, None, "device or FIFO member: extraction would create a special file"
            stopped_at = tf.offset
        while stream.read(1 << 16):  # drain: a cut compressed stream raises EOFError here
            pass
        if stream.n < stopped_at + tarfile.BLOCKSIZE:
            raise tarfile.ReadError("stream ends without the end-of-archive block")


def scan_archive(path: str | os.PathLike[str], chunk_size: int = CHUNK_SIZE):
    """Return (mode, entries by raw name, dangerous diffs, other diffs, duplicate names)."""
    p = os.fspath(path)
    with open(os_path(p), "rb") as f:
        looks_zip = f.read(4) == b"PK\x03\x04"
    mode = "zip" if looks_zip or zipfile.is_zipfile(os_path(p)) else "tar"
    members = _zip_members(os_path(p), chunk_size) if mode == "zip" else _tar_members(p, chunk_size)
    entries: dict[str, Entry] = {}
    dangerous: list[Diff] = []
    other: list[Diff] = []
    dupes: list[str] = []
    try:
        for raw, item, reason in members:
            if reason:
                dangerous.append(Diff("dangerous", raw, reason))
            if isinstance(item, Diff):
                other.append(item)
            elif item is not None and not reason:
                if item.path in entries:
                    dupes.append(item.path)
                entries[item.path] = item
    except _READ_ERRORS as exc:
        other.append(Diff("archive_error", Path(p).name,
                          f"archive stopped reading after {len(entries)} members, truncated or corrupt "
                          f"({type(exc).__name__}: {str(exc)[:120]})"))
    return mode, entries, dangerous, other, dupes


def verify_archive(manifest: Manifest, path: str | os.PathLike[str], *, strip: int | None = None,
                   partial: bool = False, tolerance_ns: int = MTIME_TOLERANCE_NS) -> VerifyResult:
    """Stream-verify a zip or tar(.gz/.bz2/.xz) against a manifest. strip=None picks how many
    leading folders to drop (0-2) by whichever matches the most manifest paths. partial=True skips
    "missing" results, for archives that hold only part of the tree (incrementals, exports)."""
    t0 = time.perf_counter()
    mode, raw, dangerous, other, dupes = scan_archive(path)
    if strip is None:
        strip = max(range(3), key=lambda n: (sum(_strip(x, n) in manifest.entries for x in raw), -n))
    actual: dict[str, Entry] = {}
    for name, e in raw.items():
        key = _strip(name, strip)
        if key:
            e.path = key
            actual[key] = e
    unreadable = set()
    for d in other:
        if d.kind == "unreadable":
            d.path = _strip(d.path, strip) or d.path
            unreadable.add(d.path)
    found = compare(manifest.entries, actual, tolerance_ns=tolerance_ns)
    diffs = dangerous + other + [d for d in found if not (d.kind == "missing" and (partial or d.path in unreadable))]
    issues = new_hazards([i for i in restore_hazards(actual) if i.code in ("MH001", "MH002", "MH004")], manifest)
    if dupes:
        issues.append(Issue("MH006", sorted(set(dupes)),
                            "Member name appears more than once; extraction keeps the last."))
    return VerifyResult(
        target=Path(path).name, mode=mode, manifest_root=manifest.root, checked=len(manifest.entries),
        bytes_hashed=sum(e.size for e in actual.values()), seconds=time.perf_counter() - t0,
        diffs=diffs, issues=issues,
    )
