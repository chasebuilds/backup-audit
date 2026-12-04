"""Restore drill planner: a seeded, weighted sample of files to restore and check by hash."""

from __future__ import annotations

import fnmatch
import json
import math
import os
import random
import tomllib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from .manifest import Manifest, hash_file, os_path, scan

FORMAT = "backup-audit-drill/1"
EXT_WEIGHT = {
    ".qbw": 5, ".qbb": 5, ".db": 4, ".sqlite": 4, ".mdb": 4, ".accdb": 4, ".pst": 4, ".bak": 3,
    ".xlsx": 3, ".xls": 3, ".csv": 2, ".docx": 2, ".doc": 2, ".pdf": 2, ".pptx": 1, ".txt": 1,
    ".jpg": 1, ".png": 1, ".tif": 1,
}
FOLDER_WEIGHT = {"finance": 3, "accounting": 3, "payroll": 3, "hr": 2, "legal": 2, "clients": 2, "contracts": 2}
AGE_CAP_DAYS = 5 * 365


@dataclass
class ImportanceRules:
    """First matching glob (case-insensitive, on the POSIX path) wins; otherwise built-in weights."""
    rules: list[tuple[str, float]] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> ImportanceRules:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        return cls([(str(r["pattern"]), float(r["weight"])) for r in data.get("rule", [])])

    def weight(self, path: str) -> float:
        low = path.lower()
        for pattern, w in self.rules:
            if fnmatch.fnmatchcase(low, pattern.lower()):
                return w
        p = PurePosixPath(low)
        folder = max((FOLDER_WEIGHT.get(part, 1) for part in p.parts[:-1]), default=1)
        return EXT_WEIGHT.get(p.suffix, 1) * folder


def _as_of(m: Manifest, as_of: datetime | None) -> datetime:
    if as_of:
        return as_of
    try:
        return datetime.fromisoformat(m.created)
    except ValueError:
        return datetime.now(UTC)


def plan(m: Manifest, n: int = 10, seed: int = 0, rules: ImportanceRules | None = None,
         as_of: datetime | None = None) -> dict:
    """Weighted sample without replacement (Efraimidis-Spirakis keys). Weight = importance x age
    factor, where older files count up to 6x: they are touched least and sit at retention edges.
    Same manifest, seed and as_of always give the same sample."""
    rules = rules or ImportanceRules()
    now = _as_of(m, as_of)
    now_ns = int(now.timestamp() * 1e9)
    rng = random.Random(seed)
    keyed = []
    for e in m.files():
        imp = rules.weight(e.path)
        age = max(0.0, (now_ns - e.mtime_ns) / 86_400e9)
        w = imp * (1 + min(age, AGE_CAP_DAYS) / 365)
        u = 1.0 - rng.random()  # (0, 1]
        keyed.append((math.log(u) / w, e, imp, age, w))
    keyed.sort(key=lambda k: k[0], reverse=True)
    items = [{"path": e.path, "sha256": e.sha256, "size": e.size, "importance": imp,
              "age_days": round(age, 1), "weight": round(w, 3)} for _, e, imp, age, w in keyed[:n]]
    return {"format": FORMAT, "seed": seed, "manifest_root": m.root, "merkle_root": m.merkle_root,
            "as_of": now.isoformat(timespec="seconds"), "population": len(keyed), "items": items}


def checklist(p: dict) -> str:
    lines = [f"# Restore drill: {len(p['items'])} files from '{p['manifest_root']}' (seed {p['seed']})", "",
             "1. Pick the backup copy to test (the newest offsite one is the usual choice) and start a timer.",
             "2. Restore the files below into an EMPTY folder, keeping their folder paths.",
             "3. Run: backup-audit drill verify drill.json <that folder>",
             "4. Record the elapsed time as estimated_restore_hours and today as last_restore_test.", ""]
    for i, it in enumerate(p["items"], 1):
        lines.append(f"- [ ] {i:>2}. {it['path']}  ({it['size']:,} bytes)")
        lines.append(f"       sha256 {it['sha256']}")
    return "\n".join(lines) + "\n"


def verify(p: dict, restored: str | os.PathLike[str]) -> dict:
    """Check restored files by hash. Looks at <restored>/<path> first; if a file was restored
    flat (no folders), a unique basename match is accepted."""
    root = Path(restored)
    index: dict[str, list[str]] = {}
    for rel in scan(root, hash_files=False).entries:
        index.setdefault(PurePosixPath(rel).name, []).append(rel)
    results = []
    for it in p["items"]:
        rel = it["path"]
        exact = root.joinpath(*rel.split("/"))
        if os.path.isfile(os_path(exact)):
            found = rel
        else:
            cands = index.get(PurePosixPath(rel).name, [])
            found = cands[0] if len(cands) == 1 else None
        if found is None:
            results.append({"path": rel, "status": "missing", "found_at": None})
            continue
        digest, size = hash_file(root.joinpath(*found.split("/")))
        if digest == it["sha256"]:
            status = "ok"
        elif size < it["size"]:
            status = "truncated"
        else:
            status = "mismatch"
        results.append({"path": rel, "status": status, "found_at": found, "size": size,
                        "expected_sha256": it["sha256"], "actual_sha256": digest})
    ok = sum(r["status"] == "ok" for r in results)
    return {"format": FORMAT + "-result", "seed": p["seed"], "manifest_root": p["manifest_root"],
            "passed": ok == len(results), "ok": ok, "total": len(results), "items": results}


def load_plan(path: str | os.PathLike[str]) -> dict:
    p = json.loads(Path(path).read_text(encoding="utf-8"))
    if p.get("format") != FORMAT:
        raise ValueError("not a backup-audit drill plan")
    return p
