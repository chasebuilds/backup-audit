"""Compare a backup copy (a directory or archive listing) against a manifest."""

from __future__ import annotations

import os
import time
import unicodedata
from dataclasses import dataclass, field

from .findings import RULES, Finding
from .manifest import Entry, Issue, Manifest, scan

MTIME_TOLERANCE_NS = 2 * 10**9  # FAT and zip store mtimes at 2-second resolution

KIND_RULE = {
    "missing": "VF001", "changed": "VF002", "truncated": "VF003", "silent_corruption": "VF004",
    "extra": "VF005", "type_changed": "VF006", "normalization_mismatch": "VF007", "unreadable": "VF008",
    "archive_error": "VF009", "dangerous": "VF010",
}
KIND_ORDER = ["dangerous", "archive_error", "silent_corruption", "truncated", "missing", "unreadable",
              "changed", "type_changed", "normalization_mismatch", "extra"]


@dataclass
class Diff:
    kind: str
    path: str
    detail: str
    expected: dict | None = None
    actual: dict | None = None

    def to_dict(self) -> dict:
        d = {"kind": self.kind, "rule": KIND_RULE[self.kind], "path": self.path, "detail": self.detail}
        if self.expected:
            d["expected"] = self.expected
        if self.actual:
            d["actual"] = self.actual
        return d


@dataclass
class VerifyResult:
    target: str
    mode: str  # "tree", "zip" or "tar"
    manifest_root: str = ""
    checked: int = 0
    bytes_hashed: int = 0
    seconds: float = 0.0
    hashed: bool = True
    diffs: list[Diff] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.diffs

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(KIND_ORDER, 0)
        for d in self.diffs:
            out[d.kind] += 1
        return {k: v for k, v in out.items() if v}

    def paths(self, kind: str) -> set[str]:
        return {d.path for d in self.diffs if d.kind == kind}

    def findings(self) -> list[Finding]:
        out = [Finding(KIND_RULE[d.kind], RULES[KIND_RULE[d.kind]].severity, d.path, d.detail,
                       {k: v for k, v in (("expected", d.expected), ("actual", d.actual)) if v})
               for d in self.diffs]
        out += [Finding(i.code, RULES[i.code].severity, i.paths[0], i.message, {"paths": i.paths})
                for i in self.issues]
        return out

    def to_dict(self) -> dict:
        mb = self.bytes_hashed / 1e6
        return {
            "target": self.target, "mode": self.mode, "manifest_root": self.manifest_root, "ok": self.ok,
            "checked": self.checked, "bytes_hashed": self.bytes_hashed, "seconds": round(self.seconds, 3),
            "mb_per_s": round(mb / self.seconds, 1) if self.seconds > 0 and mb else None,
            "hashed": self.hashed, "counts": self.counts(),
            "diffs": [d.to_dict() for d in self.diffs], "issues": [i.to_dict() for i in self.issues],
        }


def classify(exp: Entry, act: Entry, *, hashed: bool = True,
             tolerance_ns: int = MTIME_TOLERANCE_NS) -> Diff | None:
    """Name what happened to one file. Same size and mtime with a new hash is silent corruption."""
    p = exp.path
    if exp.kind != act.kind:
        return Diff("type_changed", p, f"was a {exp.kind}, now a {act.kind}", exp.to_dict(), act.to_dict())
    if exp.kind == "symlink":
        if exp.target != act.target:
            return Diff("changed", p, f"symlink target changed: {exp.target!r} -> {act.target!r}",
                        exp.to_dict(), act.to_dict())
        return None
    same_time = abs(act.mtime_ns - exp.mtime_ns) <= tolerance_ns
    if hashed and act.sha256 == exp.sha256 and act.size == exp.size:
        return None
    if act.size < exp.size:
        return Diff("truncated", p, f"only {act.size} of {exp.size} bytes present", exp.to_dict(), act.to_dict())
    if act.size != exp.size:
        return Diff("changed", p, f"size changed {exp.size} -> {act.size} bytes", exp.to_dict(), act.to_dict())
    if not hashed:
        if same_time:
            return None
        return Diff("changed", p, "timestamp differs (content not hashed in fast mode)", exp.to_dict(), act.to_dict())
    if same_time:
        return Diff("silent_corruption", p, "same size and timestamp but SHA-256 differs: bit rot or silent corruption",
                    exp.to_dict(), act.to_dict())
    return Diff("changed", p, "content and timestamp both changed (edited after the manifest was taken?)",
                exp.to_dict(), act.to_dict())


def compare(expected: dict[str, Entry], actual: dict[str, Entry], *, hashed: bool = True,
            tolerance_ns: int = MTIME_TOLERANCE_NS) -> list[Diff]:
    diffs: list[Diff] = []
    for p, e in expected.items():
        if p in actual and (d := classify(e, actual[p], hashed=hashed, tolerance_ns=tolerance_ns)):
            diffs.append(d)
    missing = sorted(p for p in expected if p not in actual)
    extra = {p for p in actual if p not in expected}
    by_nfc: dict[str, list[str]] = {}
    for q in sorted(extra):
        by_nfc.setdefault(unicodedata.normalize("NFC", q), []).append(q)
    for p in missing:
        twins = by_nfc.get(unicodedata.normalize("NFC", p))
        if twins:
            q = twins.pop(0)
            extra.discard(q)
            same = classify(expected[p], actual[q], hashed=hashed, tolerance_ns=tolerance_ns) is None
            diffs.append(Diff("normalization_mismatch", p,
                              f"stored under a differently normalized name {q!r}; "
                              + ("content matches" if same else "content also differs"),
                              expected[p].to_dict(), actual[q].to_dict()))
        else:
            diffs.append(Diff("missing", p, "in the manifest but not in the copy", expected[p].to_dict()))
    diffs += [Diff("extra", q, "in the copy but not in the manifest", None, actual[q].to_dict()) for q in sorted(extra)]
    diffs.sort(key=lambda d: (KIND_ORDER.index(d.kind), d.path))
    return diffs


def new_hazards(found: list[Issue], manifest: Manifest) -> list[Issue]:
    """Restore hazards the copy has that the source manifest did not already report."""
    known = {(i.code, tuple(i.paths)) for i in manifest.issues}
    return [i for i in found if i.code != "MH005" and (i.code, tuple(i.paths)) not in known]


def verify_tree(manifest: Manifest, root: str | os.PathLike[str], *, fast: bool = False, partial: bool = False,
                tolerance_ns: int = MTIME_TOLERANCE_NS) -> VerifyResult:
    """Verify an extracted backup or a copied folder. fast=True compares size and mtime only,
    which cannot see bit rot; the default hashes every file. partial=True ignores missing files."""
    t0 = time.perf_counter()
    copy = scan(root, hash_files=not fast)
    diffs = compare(manifest.entries, copy.entries, hashed=not fast, tolerance_ns=tolerance_ns)
    if partial:
        diffs = [d for d in diffs if d.kind != "missing"]
    diffs += [Diff("unreadable", e["path"], e["error"]) for e in copy.errors]
    return VerifyResult(
        target=copy.root, mode="tree", manifest_root=manifest.root, checked=len(manifest.entries),
        bytes_hashed=0 if fast else copy.total_bytes, seconds=time.perf_counter() - t0, hashed=not fast,
        diffs=diffs, issues=new_hazards(copy.issues, manifest),
    )
