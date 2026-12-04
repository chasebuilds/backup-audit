"""Fault-injection eval for backup-audit. All data is synthetic and lives in a temp folder that is
deleted afterwards; peak disk use stays near 40 MB.

    py -3.14 eval/run_eval.py            # writes eval/results.md and eval/results.json
    py -3.14 eval/run_eval.py --n 5      # quicker
"""

from __future__ import annotations

import argparse
import io
import json
import os
import platform
import random
import shutil
import statistics
import sys
import tarfile
import tempfile
import time
import unicodedata
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from backup_audit.archive import verify_archive  # noqa: E402
from backup_audit.generate import (  # noqa: E402
    SAFE_TEXT,
    copy_tree,
    inject_faults,
    make_office_tree,
    write_evil_zip,
    write_tar,
    write_zip,
)
from backup_audit.manifest import hash_file, scan  # noqa: E402
from backup_audit.verify import verify_tree  # noqa: E402

KIND_FOR = {"bit_flip": "silent_corruption", "truncation": "truncated", "missing": "missing", "extra": "extra"}


class Tally:
    def __init__(self) -> None:
        self.rows: dict[str, dict[str, int]] = {}

    def add(self, name: str, injected: int, exact: int, any_diff: int | None = None) -> None:
        r = self.rows.setdefault(name, {"injected": 0, "exact": 0, "any": 0})
        r["injected"] += injected
        r["exact"] += exact
        r["any"] += exact if any_diff is None else any_diff


def score_tree_faults(tally: Tally, prefix: str, result, truth: list[dict]) -> int:
    """Record detections; return false positives (diffs on paths that were not faulted)."""
    faulted = {t["path"] for t in truth}
    flagged = {d.path for d in result.diffs}
    for fault, kind in KIND_FOR.items():
        paths = {t["path"] for t in truth if t["fault"] == fault}
        tally.add(f"{prefix}{fault}", len(paths), len(paths & result.paths(kind)), len(paths & flagged))
    return len(flagged - faulted)


def flip_tar_members(path: Path, names: list[str], rng: random.Random) -> None:
    with tarfile.open(path) as tf:
        offsets = [(tf.getmember(n).offset_data, tf.getmember(n).size) for n in names]
    with open(path, "r+b") as f:
        for off, size in offsets:
            pos = off + rng.randrange(size)
            f.seek(pos)
            b = f.read(1)[0]
            f.seek(pos)
            f.write(bytes([b ^ (1 << rng.randrange(8))]))


def run_seed(seed: int, n: int, tally: Tally, fp: dict[str, int], speed: dict[str, list[float]], base: Path) -> None:
    rng = random.Random(seed)
    src = base / "office"
    make_office_tree(src, size="modest", seed=seed, hazards=False)
    for key in ("manifest_first_pass", "manifest_repeat"):
        t0 = time.perf_counter()
        m = scan(src)
        speed[key].append(m.total_bytes / 1e6 / (time.perf_counter() - t0))

    # False positives on clean copies and archives
    copy_tree(src, base / "clean")
    fp["tree"] += len(verify_tree(m, base / "clean").diffs)
    fp["tree_fast"] += len(verify_tree(m, base / "clean", fast=True).diffs)
    shutil.rmtree(base / "clean")
    write_zip(src, m, base / "clean.zip")
    fp["zip"] += len(verify_archive(m, base / "clean.zip").diffs)
    os.remove(base / "clean.zip")
    write_tar(src, m, base / "clean.tar.gz")
    r = verify_archive(m, base / "clean.tar.gz")
    fp["tar.gz"] += len(r.diffs)
    speed["verify_tar_gz"].append(r.bytes_hashed / 1e6 / r.seconds)
    os.remove(base / "clean.tar.gz")

    # File-level faults in a copied tree, then the same tree packed as zip and tar.xz
    copy_tree(src, base / "faulty")
    truth = inject_faults(base / "faulty", m, dict.fromkeys(KIND_FOR, n), seed)
    fp["faulty_tree_other_paths"] += score_tree_faults(tally, "tree: ", verify_tree(m, base / "faulty"), truth)
    score_tree_faults(tally, "tree --fast: ", verify_tree(m, base / "faulty", fast=True), truth)
    fm = scan(base / "faulty")
    write_zip(base / "faulty", fm, base / "faulty.zip")
    fp["faulty_zip_other_paths"] += score_tree_faults(tally, "zip: ", verify_archive(m, base / "faulty.zip"), truth)
    os.remove(base / "faulty.zip")
    write_tar(base / "faulty", fm, base / "faulty.tar.xz", mode="w:xz")
    fp["faulty_tarxz_other_paths"] += score_tree_faults(tally, "tar.xz: ", verify_archive(m, base / "faulty.tar.xz"),
                                                        truth)
    os.remove(base / "faulty.tar.xz")
    shutil.rmtree(base / "faulty")

    # Bit flips inside members of an uncompressed tar (same size, same mtime)
    write_tar(src, m, base / "plain.tar", mode="w")
    victims = rng.sample([e.path for e in m.files() if e.size > 0], n)
    flip_tar_members(base / "plain.tar", ["office/" + v for v in victims], rng)
    r = verify_archive(m, base / "plain.tar")
    tally.add("tar member: bit_flip", n, len(set(victims) & r.paths("silent_corruption")),
              len(set(victims) & {d.path for d in r.diffs}))
    fp["plain_tar_other_paths"] += len({d.path for d in r.diffs} - set(victims))
    os.remove(base / "plain.tar")
    shutil.rmtree(src)

    # Unicode (NFC vs NFD) twins on disk, when the filesystem allows them
    uni = base / "uni"
    pairs = []
    for i in range(n):
        name = f"Café Lumière {seed}-{i}.docx"
        for form in ("NFC", "NFD"):
            p = uni / unicodedata.normalize(form, name)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(SAFE_TEXT)
        pairs.append(unicodedata.normalize("NFC", name))
    um = scan(uni)
    created = sum(1 for p in pairs if unicodedata.normalize("NFD", p) in um.entries and p in um.entries)
    found = {unicodedata.normalize("NFC", i.paths[0]) for i in um.issues if i.code == "MH001"}
    tally.add("unicode NFC/NFD twin (disk)", created, len(found & set(pairs)))
    shutil.rmtree(uni)

    # Case-collision pairs inside a zip (Windows and macOS cannot hold both on disk)
    with zipfile.ZipFile(base / "case.zip", "w") as zf:
        for i in range(n):
            zf.writestr(f"office/Shared/Budget-{seed}-{i}.xlsx", SAFE_TEXT)
            zf.writestr(f"office/shared/BUDGET-{seed}-{i}.XLSX", SAFE_TEXT)
    r = verify_archive(m, base / "case.zip", partial=True, strip=1)
    groups = [i for i in r.issues if i.code == "MH002"]
    tally.add("case collision pair (zip)", n, sum(1 for g in groups if len(g.paths) == 2))
    os.remove(base / "case.zip")

    # Zip-slip and friends
    bad = write_evil_zip(base / "evil.zip", extra_slip=n)
    r = verify_archive(m, base / "evil.zip", partial=True)
    tally.add("zip-slip / absolute member (zip)", len(bad), len(set(bad) & r.paths("dangerous")))
    fp["evil_zip_safe_members_flagged"] += len(r.paths("dangerous") - set(bad))
    os.remove(base / "evil.zip")
    names = []
    with tarfile.open(base / "evil.tar", "w") as tf:
        for i in range(n):
            kind = i % 3
            ti = tarfile.TarInfo(f"office/link-{i}" if kind else f"{'../' * (i % 4 + 1)}slip-{i}.txt")
            if kind == 1:
                ti.type, ti.linkname = tarfile.SYMTYPE, "../" * (i % 3 + 2) + "etc"
            elif kind == 2:
                ti.type, ti.linkname = tarfile.SYMTYPE, "/var/backups"
            tf.addfile(ti, None if kind else io.BytesIO(b""))
            names.append(ti.name)
        ok = tarfile.TarInfo("office/Shared/ok-link")
        ok.type, ok.linkname = tarfile.SYMTYPE, "../Finance"
        tf.addfile(ok)
    r = verify_archive(m, base / "evil.tar", partial=True)
    tally.add("traversal / escaping link (tar)", n, len(set(names) & r.paths("dangerous")))
    fp["evil_tar_safe_members_flagged"] += len(r.paths("dangerous") - set(names))
    os.remove(base / "evil.tar")

    # Large single-file hashing throughput (32 MB, written and hashed, then deleted)
    big = base / "big.bin"
    with open(big, "wb") as f:
        for _ in range(32):
            f.write(rng.randbytes(1 << 20))
    t0 = time.perf_counter()
    hash_file(big)
    speed["hash_32mb_file"].append(32 * 1.048576 / (time.perf_counter() - t0))
    os.remove(big)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=20, help="faults of each type per seed")
    ap.add_argument("--seeds", default="11,22,33")
    a = ap.parse_args()
    tally = Tally()
    fp = dict.fromkeys(["tree", "tree_fast", "zip", "tar.gz", "faulty_tree_other_paths", "faulty_zip_other_paths",
                        "faulty_tarxz_other_paths", "plain_tar_other_paths", "evil_zip_safe_members_flagged",
                        "evil_tar_safe_members_flagged"], 0)
    speed: dict[str, list[float]] = {"manifest_first_pass": [], "manifest_repeat": [], "verify_tar_gz": [],
                                     "hash_32mb_file": []}
    seeds = [int(s) for s in a.seeds.split(",")]
    for seed in seeds:
        with tempfile.TemporaryDirectory(prefix="ba-eval-") as tmp:
            run_seed(seed, a.n, tally, fp, speed, Path(tmp))
        print(f"seed {seed} done", file=sys.stderr)

    rows = []
    for name, r in tally.rows.items():
        rate = r["exact"] / r["injected"] if r["injected"] else float("nan")
        anyr = r["any"] / r["injected"] if r["injected"] else float("nan")
        rows.append({"fault": name, **r, "exact_rate": round(rate, 4), "any_rate": round(anyr, 4)})
    med = {k: round(statistics.median(v), 1) for k, v in speed.items()}
    env = {"python": platform.python_version(), "os": platform.system(), "seeds": seeds, "n_per_type": a.n,
           "tree": "modest: 420 files, about 10 MB per seed"}
    (HERE / "results.json").write_text(json.dumps({"env": env, "detection": rows, "false_positives": fp,
                                                   "throughput_mb_s_median": med}, indent=2) + "\n",
                                       encoding="utf-8")
    lines = [
        "# Eval results", "",
        "Synthetic data only: a generated fake office tree (420 files, about 10 MB per seed, random bytes and",
        "word-salad text), faults injected by `backup_audit.generate`. These numbers show the checks do what",
        "they claim on known faults; they are not a measurement of real-world backup failure rates.", "",
        f"Seeds {', '.join(map(str, seeds))}, {a.n} faults of each type per seed. Python {env['python']} on "
        f"{env['os']}. Reproduce with `py -3.14 eval/run_eval.py`.", "",
        "## Detection by fault type", "",
        "\"Exact\" means the fault was reported under the right kind (for example a bit flip as",
        "`silent_corruption`); \"any\" means the path was reported at all.", "",
        "| Fault | Injected | Exact | Exact rate | Any rate |", "|---|---:|---:|---:|---:|",
    ]
    lines += [f"| {r['fault']} | {r['injected']} | {r['exact']} | {r['exact_rate']:.0%} | {r['any_rate']:.0%} |"
              for r in rows]
    lines += ["", "`tree --fast` compares size and mtime only. It misses every same-size, same-mtime bit flip,",
              "which is why the default mode hashes every byte.", "",
              "## False positives", "", "| Check | Unexpected findings |", "|---|---:|"]
    lines += [f"| {k} | {v} |" for k, v in fp.items()]
    lines += ["", "## Throughput (median MB/s)", "", "| Measurement | MB/s |", "|---|---:|"]
    lines += [f"| {k} | {v} |" for k, v in med.items()]
    lines += ["", "- `manifest_first_pass`: the first scan of 420 freshly written small files. On the Windows test",
              "  machine this is dominated by per-file open cost (most likely real-time antivirus inspecting each",
              "  new file on first open), not by SHA-256. Skipping the hash entirely took about 5 ms for the tree.",
              "- `manifest_repeat`: the same tree scanned again right after.",
              "- `verify_tar_gz`: streaming every member of a gzip tar through SHA-256.",
              "- `hash_32mb_file`: one large file, the upper bound for hashing speed.",
              "", "Files were just written, so the OS page cache is warm: these are hashing and parsing speeds,",
              "not disk speeds. Expect lower numbers on spinning disks and network shares.", ""]
    (HERE / "results.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
