"""Content manifests: streaming SHA-256, a directory Merkle tree and restore-hazard checks.

Paths are stored relative to the scanned root, POSIX style ("Finance/2026/ledger.xlsx"),
exactly as the filesystem returned them (no Unicode normalization), so NFC and NFD twins
stay distinguishable.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import unicodedata
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cached_property
from pathlib import Path
from typing import BinaryIO

FORMAT = "backup-audit-manifest/1"
CHUNK_SIZE = 1 << 20
LONG_PATH_LIMIT = 200  # relative chars; leaves ~60 for a restore root under the 260 MAX_PATH
MAX_COMPONENT_BYTES = 255
_WIN_RESERVED = re.compile(r"^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$", re.IGNORECASE)
_WIN_BAD_CHARS = frozenset('<>:"|?*\\') | {chr(c) for c in range(32)}


class ManifestError(ValueError):
    pass


def os_path(p: str | os.PathLike[str], force: bool = False) -> str:
    """Return a path Windows can open even past MAX_PATH; a no-op elsewhere."""
    s = os.fspath(p)
    if os.name != "nt" or s.startswith("\\\\?\\"):
        return s
    s = os.path.abspath(s)
    if len(s) < 240 and not force:
        return s
    return "\\\\?\\UNC\\" + s[2:] if s.startswith("\\\\") else "\\\\?\\" + s


def _b(s: str) -> bytes:
    return s.encode("utf-8", "surrogateescape")


def hash_stream(f: BinaryIO, chunk_size: int = CHUNK_SIZE) -> tuple[str, int]:
    """SHA-256 of a binary stream read in fixed chunks, so memory stays bounded."""
    h = hashlib.sha256()
    n = 0
    while block := f.read(chunk_size):
        h.update(block)
        n += len(block)
    return h.hexdigest(), n


def hash_file(path: str | os.PathLike[str], chunk_size: int = CHUNK_SIZE) -> tuple[str, int]:
    with open(os_path(path), "rb") as f:
        return hash_stream(f, chunk_size)


@dataclass
class Entry:
    path: str
    kind: str = "file"  # "file" or "symlink"
    size: int = 0
    mtime_ns: int = 0
    sha256: str | None = None
    target: str | None = None

    def to_dict(self) -> dict:
        d = {"path": self.path, "kind": self.kind, "size": self.size, "mtime_ns": self.mtime_ns}
        if self.sha256 is not None:
            d["sha256"] = self.sha256
        if self.target is not None:
            d["target"] = self.target
        return d

    @classmethod
    def from_dict(cls, d: dict) -> Entry:
        return cls(d["path"], d.get("kind", "file"), int(d.get("size", 0)), int(d.get("mtime_ns", 0)),
                   d.get("sha256"), d.get("target"))


@dataclass
class Issue:
    code: str  # rule id, e.g. MH002
    paths: list[str]
    message: str

    def to_dict(self) -> dict:
        return {"code": self.code, "paths": self.paths, "message": self.message}


def _leaf(e: Entry) -> bytes:
    if e.kind == "symlink":
        return hashlib.sha256(b"L" + _b(e.target or "")).digest()
    return hashlib.sha256(b"F" + bytes.fromhex(e.sha256 or "")).digest()


def children_index(entries: dict[str, Entry]) -> dict[str, dict[str, tuple[str, bytes | None]]]:
    """dir path -> {child name: (kind, leaf hash or None for dirs)}; "" is the root."""
    kids: dict[str, dict[str, tuple[str, bytes | None]]] = defaultdict(dict)
    kids.setdefault("", {})  # the root exists even for an empty tree
    for path, e in entries.items():
        parent, _, name = path.rpartition("/")
        kids[parent][name] = ("l" if e.kind == "symlink" else "f", _leaf(e))
        while parent:
            grand, _, pname = parent.rpartition("/")
            if pname in kids[grand]:
                break
            kids[grand][pname] = ("d", None)
            parent = grand
    return kids


def build_tree(entries: dict[str, Entry]) -> dict[str, str]:
    """Merkle hash for every directory. Content only: mtimes do not change the root."""
    kids = children_index(entries)
    dirs: dict[str, str] = {}
    for d in sorted(kids, key=lambda d: d.count("/") + 1 if d else 0, reverse=True):
        h = hashlib.sha256(b"D")
        for name in sorted(kids[d]):
            kind, leaf = kids[d][name]
            if kind == "d":
                leaf = bytes.fromhex(dirs[f"{d}/{name}" if d else name])
            h.update(kind.encode() + _b(name) + b"\0" + (leaf or b""))
        dirs[d] = h.hexdigest()
    return dirs


@dataclass
class Manifest:
    root: str
    entries: dict[str, Entry]
    created: str = ""
    issues: list[Issue] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)

    @cached_property
    def dirs(self) -> dict[str, str]:
        return build_tree(self.entries)

    @cached_property
    def children(self) -> dict[str, dict[str, tuple[str, bytes | None]]]:
        return children_index(self.entries)

    @property
    def merkle_root(self) -> str:
        return self.dirs[""]

    @property
    def total_bytes(self) -> int:
        return sum(e.size for e in self.entries.values())

    def files(self) -> list[Entry]:
        return [self.entries[p] for p in sorted(self.entries) if self.entries[p].kind == "file"]

    def to_dict(self) -> dict:
        return {
            "format": FORMAT, "root": self.root, "created": self.created, "algorithm": "sha256",
            "merkle_root": self.merkle_root, "file_count": len(self.entries), "total_bytes": self.total_bytes,
            "entries": [self.entries[p].to_dict() for p in sorted(self.entries)],
            "issues": [i.to_dict() for i in self.issues], "errors": self.errors,
        }

    def save(self, path: str | os.PathLike[str]) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=1) + "\n", encoding="utf-8")

    @classmethod
    def from_dict(cls, d: dict) -> Manifest:
        if d.get("format") != FORMAT:
            raise ManifestError(f"not a backup-audit manifest (format={d.get('format')!r})")
        entries = {e["path"]: Entry.from_dict(e) for e in d["entries"]}
        m = cls(d.get("root", ""), entries, d.get("created", ""),
                [Issue(i["code"], i["paths"], i["message"]) for i in d.get("issues", [])], d.get("errors", []))
        if d.get("merkle_root") and d["merkle_root"] != m.merkle_root:
            raise ManifestError("manifest entries do not match its merkle_root; the file was edited or damaged")
        return m

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> Manifest:
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def localize(a: Manifest, b: Manifest) -> tuple[list[str], int]:
    """Paths that differ between two manifests, found by descending only into directories whose
    Merkle hashes differ. Returns (changed paths, directories visited)."""

    def under(m: Manifest, p: str, node: tuple[str, bytes | None] | None) -> set[str]:
        if node is None:
            return set()
        if node[0] == "d":
            return {q for q in m.entries if q.startswith(p + "/")}
        return {p}

    changed: set[str] = set()
    visited = 0
    stack = [""] if a.merkle_root != b.merkle_root else []
    while stack:
        d = stack.pop()
        visited += 1
        ca, cb = a.children.get(d, {}), b.children.get(d, {})
        for name in set(ca) | set(cb):
            p = f"{d}/{name}" if d else name
            x, y = ca.get(name), cb.get(name)
            if x and y and x[0] == y[0] == "d":
                if a.dirs[p] != b.dirs[p]:
                    stack.append(p)
            elif x != y:
                changed |= under(a, p, x) | under(b, p, y)
    return sorted(changed), visited


def restore_hazards(paths: Iterable[str], long_path_limit: int = LONG_PATH_LIMIT) -> list[Issue]:
    """Names that would collide or fail when restored to Windows or macOS."""
    paths = sorted(set(paths))
    issues: list[Issue] = []
    nfc: dict[str, list[str]] = defaultdict(list)
    for p in paths:
        nfc[unicodedata.normalize("NFC", p)].append(p)
    for group in nfc.values():
        if len(group) > 1:
            issues.append(Issue("MH001", group,
                                "These paths differ only in Unicode normalization (NFC vs NFD). They look identical, "
                                "and macOS or a sync tool may merge them so one overwrites the other."))
    fold: dict[str, list[str]] = defaultdict(list)
    for key in nfc:
        fold[unicodedata.normalize("NFC", key.casefold())].append(key)
    for group in fold.values():
        if len(group) > 1:
            issues.append(Issue("MH002", sorted(p for key in group for p in nfc[key]),
                                "These paths differ only by letter case. A restore to Windows or a default macOS "
                                "volume keeps only one of them."))
    for p in paths:
        parts = p.split("/")
        if len(p) > long_path_limit or any(len(_b(c)) > MAX_COMPONENT_BYTES for c in parts):
            issues.append(Issue("MH003", [p], f"Path is {len(p)} characters long; under a restore folder it can "
                                              "pass the 260-character Windows limit, or a name is over 255 bytes."))
        bad = [c for c in parts if _WIN_RESERVED.match(c) or c.endswith((" ", ".")) or _WIN_BAD_CHARS & set(c)]
        if bad:
            issues.append(Issue("MH004", [p], f"Windows cannot store the name(s) {', '.join(map(repr, bad))}."))
    return issues


def _readlink(p: str) -> str:
    try:
        return os.readlink(p).replace("\\", "/")
    except OSError:
        return "?"


def _is_junction(de: os.DirEntry) -> bool:
    f = getattr(de, "is_junction", None)
    return bool(f and f())


def _err(exc: OSError) -> str:
    # strerror only: the full message carries the absolute path
    return f"{type(exc).__name__}: {exc.strerror or exc.__class__.__name__}"


def _dir_key(p: str) -> tuple[int, int]:
    st = os.stat(p)
    return st.st_dev, st.st_ino


def scan(root: str | os.PathLike[str], *, follow_symlinks: bool = False, hash_files: bool = True,
         long_path_limit: int = LONG_PATH_LIMIT, chunk_size: int = CHUNK_SIZE) -> Manifest:
    """Walk a tree and build its manifest. Symlinks (and Windows junctions) are recorded with
    their target and not followed unless follow_symlinks is set. When following, a link back to one
    of its own ancestor folders is a loop and is skipped; two links to the same folder are both walked."""
    base = Path(root)
    if not base.is_dir():
        raise NotADirectoryError(f"not a directory: {base.name or root}")
    entries: dict[str, Entry] = {}
    errors: list[dict] = []
    start = os_path(base, force=True)
    # Each stack item carries the (dev, inode) keys of its ancestors. A visited-set over the whole
    # walk would wrongly treat "real/" and "link-to-real/" as a loop and drop one of them.
    stack: list[tuple[str, str, tuple[tuple[int, int], ...]]] = [
        (start, "", (_dir_key(start),) if follow_symlinks else ())]
    while stack:
        abs_dir, rel_dir, ancestors = stack.pop()
        try:
            with os.scandir(abs_dir) as it:
                items = list(it)
        except OSError as exc:
            errors.append({"path": rel_dir or ".", "error": _err(exc)})
            continue
        for de in items:
            rel = f"{rel_dir}/{de.name}" if rel_dir else de.name
            try:
                link = de.is_symlink() or _is_junction(de)
                if link and not follow_symlinks:
                    st = de.stat(follow_symlinks=False)
                    entries[rel] = Entry(rel, "symlink", 0, st.st_mtime_ns, None, _readlink(de.path))
                elif de.is_dir(follow_symlinks=follow_symlinks):
                    chain = ancestors
                    if follow_symlinks:
                        key = _dir_key(de.path)
                        if key in ancestors:
                            errors.append({"path": rel, "error": "directory loop skipped"})
                            continue
                        chain = (*ancestors, key)
                    stack.append((de.path, rel, chain))
                elif de.is_file(follow_symlinks=follow_symlinks):
                    st = de.stat(follow_symlinks=follow_symlinks)
                    digest, size = hash_file(de.path, chunk_size) if hash_files else (None, st.st_size)
                    entries[rel] = Entry(rel, "file", size, st.st_mtime_ns, digest)
                elif link:
                    errors.append({"path": rel, "error": "broken symlink skipped"})
                else:
                    errors.append({"path": rel, "error": "special file (device, socket or fifo) skipped"})
            except OSError as exc:
                errors.append({"path": rel, "error": _err(exc)})
    issues = restore_hazards(entries, long_path_limit)
    links = sorted(p for p, e in entries.items() if e.kind == "symlink")
    if links:
        issues.append(Issue("MH005", links, f"{len(links)} symlink(s) recorded with their targets, not followed."))
    return Manifest(base.resolve().name or "root", entries, datetime.now(UTC).isoformat(timespec="seconds"),
                    issues, errors)
