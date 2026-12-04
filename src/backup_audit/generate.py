"""Synthetic test data: a fake office file tree, backups with injected faults, hostile archives
and an inventory with policy gaps. Nothing here reads real files; everything is generated."""

from __future__ import annotations

import io
import json
import os
import random
import shutil
import tarfile
import time
import unicodedata
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from .manifest import Manifest, os_path, scan

BASE = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
BASE_NS = int(BASE.timestamp()) * 10**9
SIZES = {"tiny": (40, 200_000), "small": (160, 2_000_000), "modest": (420, 10_000_000)}
FOLDERS = [
    ("Finance/2025", [".xlsx", ".pdf", ".csv"]), ("Finance/2026", [".xlsx", ".pdf", ".csv"]),
    ("Finance/QuickBooks", [".qbw", ".qbb"]), ("HR/Policies", [".docx", ".pdf"]), ("HR/Payroll", [".xlsx", ".csv"]),
    ("Clients/Acme Dental", [".docx", ".pdf"]), ("Clients/Northwind Supply", [".docx", ".pdf", ".xlsx"]),
    ("Clients/Contoso Legal", [".docx", ".pdf"]), ("Scans/2026", [".jpg", ".pdf"]),
    ("Shared/Templates", [".docx", ".xlsx"]), ("Projects/Office Move", [".docx", ".pptx", ".txt"]),
    ("IT/Configs", [".txt", ".csv"]),
]
STEMS = {".xlsx": "ledger", ".pdf": "statement", ".csv": "export", ".qbw": "company", ".qbb": "company-backup",
         ".docx": "memo", ".jpg": "scan", ".pptx": "deck", ".txt": "notes"}
WORDS = ["invoice", "total", "paid", "due", "client", "office", "account", "review", "quarter", "schedule",
         "backup", "server", "printer", "network", "vendor", "payroll", "policy", "note", "summary", "draft"]
LONG_DIR = ("Projects/Office Move/Phase 2 Network Cabling and Switch Replacement/"
            "Vendor Quotes and Signed Statements of Work/Archived Revisions From the Previous Fiscal Year")
LONG_FILE = "Final Approved Quote From the Selected Cabling Contractor Rev 7.pdf"
RESUME = "Résumé - Office Manager.docx"


def _write(path: Path, data: bytes, mtime_ns: int) -> None:
    p = os_path(path, force=True)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
    os.utime(p, ns=(mtime_ns, mtime_ns))


def _content(rng: random.Random, ext: str, size: int) -> bytes:
    if ext in (".txt", ".csv"):
        sep = "," if ext == ".csv" else " "
        out, n = [], 0
        while n < size:
            line = sep.join(rng.choice(WORDS) for _ in range(8)) + "\n"
            out.append(line)
            n += len(line)
        return "".join(out).encode()[:size]
    return rng.randbytes(size)


def _mtime(rng: random.Random) -> int:
    return BASE_NS - rng.randrange(86_400, 3 * 365 * 86_400) * 10**9


def make_office_tree(dest: str | os.PathLike[str], *, size: str = "small", seed: int = 7,
                     hazards: bool = True) -> dict:
    """Write a fake office share. hazards=True adds an NFC/NFD twin, a case twin, a long path
    and a symlink where the filesystem allows them; the returned dict says which were created."""
    rng = random.Random(seed)
    root = Path(dest)
    count, total = SIZES[size]
    weights = [rng.lognormvariate(0, 1.3) for _ in range(count)]
    scale = total / sum(weights)
    made = {"unicode_twin": False, "case_twin": False, "long_path": False, "symlink": False}
    for i, w in enumerate(weights):
        folder, exts = FOLDERS[i % len(FOLDERS)]
        ext = rng.choice(exts)
        _write(root / folder / f"{STEMS[ext]}-{i:04d}{ext}", _content(rng, ext, max(64, int(w * scale))), _mtime(rng))
    if hazards:
        nfc, nfd = unicodedata.normalize("NFC", RESUME), unicodedata.normalize("NFD", RESUME)
        _write(root / "HR" / nfc, rng.randbytes(3000), _mtime(rng))
        _write(root / "HR" / nfd, rng.randbytes(3100), _mtime(rng))
        made["unicode_twin"] = len({n for n in os.listdir(os_path(root / "HR", force=True)) if n in (nfc, nfd)}) == 2
        _write(root / "Shared" / "Budget.xlsx", rng.randbytes(4000), _mtime(rng))
        _write(root / "Shared" / "BUDGET.xlsx", rng.randbytes(4100), _mtime(rng))
        made["case_twin"] = {"Budget.xlsx", "BUDGET.xlsx"} <= set(os.listdir(os_path(root / "Shared", force=True)))
        try:
            _write(root / LONG_DIR / LONG_FILE, rng.randbytes(2048), _mtime(rng))
            made["long_path"] = True
        except OSError:
            pass
        try:
            os.symlink("../Finance/2026", os_path(root / "Shared" / "finance-shortcut", force=True),
                       target_is_directory=True)
            made["symlink"] = True
        except (OSError, NotImplementedError):
            pass
    return made


def copy_tree(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
    shutil.copytree(os_path(src, force=True), os_path(dst, force=True), symlinks=True)


def _file(root: Path, rel: str) -> str:
    return os_path(root.joinpath(*rel.split("/")), force=True)


def flip_bit(path: str, rng: random.Random) -> dict | None:
    """Flip one bit in place and put the timestamps back: the bit-rot case a size+mtime check misses."""
    st = os.stat(path)
    if st.st_size == 0:
        return None
    off, bit = rng.randrange(st.st_size), 1 << rng.randrange(8)
    with open(path, "r+b") as f:
        f.seek(off)
        b = f.read(1)[0]
        f.seek(off)
        f.write(bytes([b ^ bit]))
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    return {"offset": off, "bit": bit}


def truncate(path: str, rng: random.Random) -> dict | None:
    st = os.stat(path)
    if st.st_size < 2:
        return None
    new = rng.randrange(st.st_size // 4, st.st_size)
    os.truncate(path, new)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    return {"from": st.st_size, "to": new}


def inject_faults(root: str | os.PathLike[str], m: Manifest, counts: dict[str, int], seed: int = 1) -> list[dict]:
    """Damage a copy of the tree described by `m`. Each fault hits a distinct file.
    counts keys: bit_flip, truncation, missing, extra."""
    rng = random.Random(seed)
    base = Path(root)
    pool = [e.path for e in m.files() if e.size >= 64 and "/" in e.path]
    picks = rng.sample(pool, sum(counts.get(k, 0) for k in ("bit_flip", "truncation", "missing")))
    truth: list[dict] = []
    for kind in ("bit_flip", "truncation", "missing"):
        for _ in range(counts.get(kind, 0)):
            rel = picks.pop()
            p = _file(base, rel)
            if kind == "bit_flip":
                info = flip_bit(p, rng)
            elif kind == "truncation":
                info = truncate(p, rng)
            else:
                os.remove(p)
                info = {}
            if info is not None:
                truth.append({"fault": kind, "path": rel, **info})
    for i in range(counts.get("extra", 0)):
        rel = f"Shared/Templates/stray-{i:03d}.tmp"
        _write(base / rel, rng.randbytes(256), _mtime(rng))
        truth.append({"fault": "extra", "path": rel})
    return truth


def _members(root: Path, m: Manifest):
    for e in (m.entries[p] for p in sorted(m.entries)):
        yield e, (None if e.kind == "symlink" else _file(root, e.path))


def write_zip(root: str | os.PathLike[str], m: Manifest, dest: str | os.PathLike[str], prefix: str = "office/") -> None:
    with zipfile.ZipFile(os_path(dest), "w", zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
        for e, src in _members(Path(root), m):
            if src is None:
                zi = zipfile.ZipInfo(prefix + e.path, time.localtime(e.mtime_ns / 1e9)[:6])
                zi.external_attr = 0o120777 << 16
                zf.writestr(zi, e.target or "")
            else:
                zf.write(src, prefix + e.path)


def write_tar(root: str | os.PathLike[str], m: Manifest, dest: str | os.PathLike[str], mode: str = "w:gz",
              prefix: str = "office/") -> None:
    with tarfile.open(os_path(dest), mode) as tf:
        for e, src in _members(Path(root), m):
            ti = tarfile.TarInfo(prefix + e.path)
            ti.mtime = e.mtime_ns / 1e9
            if src is None:
                ti.type, ti.linkname = tarfile.SYMTYPE, e.target or ""
                tf.addfile(ti)
                continue
            ti.size = os.stat(src).st_size
            with open(src, "rb") as f:
                tf.addfile(ti, f)


SAFE_TEXT = b"synthetic test member written by backup-audit generate; harmless text\n"
EVIL_ZIP_MEMBERS = ["../../outside-the-restore-folder.txt", "/etc/cron.d/backup-audit-test",
                    "D:/backup-audit-test.bat", "office/Finance/../../../escape.txt"]


def write_evil_zip(dest: str | os.PathLike[str], extra_slip: int = 0) -> list[str]:
    """A zip with zip-slip, absolute and drive-letter members plus a case-collision pair.
    Returns the dangerous member names."""
    bad = EVIL_ZIP_MEMBERS + [f"{'../' * (i % 3 + 1)}slip-{i:03d}.txt" for i in range(extra_slip)]
    with zipfile.ZipFile(os_path(dest), "w") as zf:
        zf.writestr("office/Shared/Report.docx", SAFE_TEXT)
        zf.writestr("office/Shared/report.docx", SAFE_TEXT + b"v2")
        for name in bad:
            zf.writestr(name, SAFE_TEXT)
    return bad


def write_evil_tar(dest: str | os.PathLike[str]) -> list[str]:
    """A tar with an escaping symlink, an absolute hard link and a traversal member."""
    names = []
    with tarfile.open(os_path(dest), "w:gz") as tf:
        ti = tarfile.TarInfo("office/Shared/escape-link")
        ti.type, ti.linkname = tarfile.SYMTYPE, "../../../etc"
        tf.addfile(ti)
        names.append(ti.name)
        ti = tarfile.TarInfo("office/Shared/hard-link")
        ti.type, ti.linkname = tarfile.LNKTYPE, "/etc/hostname"
        tf.addfile(ti)
        names.append(ti.name)
        ti = tarfile.TarInfo("../tar-slip.txt")
        ti.size = len(SAFE_TEXT)
        tf.addfile(ti, io.BytesIO(SAFE_TEXT))
        names.append(ti.name)
    return names


INVENTORY_TOML = """\
# Synthetic inventory for a fictional small office. Every value is made up.
[org]
name = "Example Family Dental (synthetic)"
as_of = 2026-11-30T12:00:00Z

[[job]]
id = "fileserver"
name = "Office file shares"
source = "fs01:/shares/office"
source_host = "fs01"
importance = "critical"
schedule = "daily"
rpo_hours = 24
rto_hours = 8
estimated_restore_hours = 5
encrypted = true
last_restore_test = 2026-10-15
first_backup = 2023-01-01
restore_targets = ["end-of-last-month", "end-of-last-quarter", "end-of-last-year"]
retention = { daily = 14, weekly = 8, monthly = 12, yearly = 3 }

  [[job.destination]]
  id = "nas-nightly"
  device = "nas-01"
  media = "nas"
  location = "onsite"
  last_success = 2026-11-30T02:10:00Z
  last_verify_errors = 0

  [[job.destination]]
  id = "cloud-locked"
  device = "cloud-bucket-a"
  media = "cloud-object"
  location = "cloud"
  immutable = true
  last_success = 2026-11-30T04:05:00Z
  last_verify_errors = 0

  [[job.destination]]
  id = "usb-rotation"
  device = "usb-rotation-a"
  media = "removable"
  location = "offsite"
  offline = true
  writable_from_source = false
  last_success = 2026-11-27T18:00:00Z
  last_verify_errors = 0

[[job]]
id = "accounting-db"
name = "Accounting database"
source = "acct-pc:/QuickBooks"
source_host = "acct-pc"
importance = "critical"
schedule = "daily"
rpo_hours = 4
rto_hours = 4
encrypted = false
first_backup = 2025-03-01
retention = { daily = 7, weekly = 4 }

  [[job.destination]]
  id = "nas-share-1"
  device = "nas-01"
  media = "nas"
  location = "onsite"
  last_success = 2026-11-30T01:00:00Z

  [[job.destination]]
  id = "nas-share-2"
  device = "nas-01"
  media = "disk"
  location = "onsite"
  last_success = 2026-11-30T01:20:00Z

[[job]]
id = "workstations"
name = "Front desk and operatory PCs"
source = "ws-fleet:/profiles"
source_host = "ws-fleet"
schedule = "daily"
rpo_hours = 24
rto_hours = 48
estimated_restore_hours = 24
last_restore_test = 2026-04-20
first_backup = 2024-06-01
retention = { daily = 30, monthly = 6 }

  [[job.destination]]
  id = "cloud-sync"
  device = "sync-service"
  media = "cloud-object"
  location = "cloud"
  encrypted = false
  last_success = 2026-11-21T03:00:00Z
  last_verify_errors = 3

  [[job.destination]]
  id = "nas-images"
  device = "nas-01"
  media = "nas"
  location = "onsite"
  encrypted = true
  last_success = 2026-11-29T03:30:00Z
  last_verify_errors = 0

[[job]]
id = "email-archive"
name = "Email archive"
source = "mail01:/archive"
source_host = "mail01"
schedule = "weekly"
rpo_hours = 168
rto_hours = 72
estimated_restore_hours = 30
encrypted = true
last_restore_test = 2025-10-01
first_backup = 2022-01-02
restore_targets = ["30d", "end-of-last-quarter"]
retention = { weekly = 8 }

  [[job.destination]]
  id = "tape-weekly"
  device = "tape-lib-1"
  media = "tape"
  location = "offsite"
  offline = true
  writable_from_source = false
  last_success = 2026-11-29T22:00:00Z
  last_verify_errors = 0

  [[job.destination]]
  id = "nas-archive"
  device = "nas-01"
  media = "nas"
  location = "onsite"
  last_success = 2026-11-29T23:00:00Z
  last_verify_errors = 0
"""


def write_inventory(dest: str | os.PathLike[str]) -> None:
    Path(dest).write_text(INVENTORY_TOML, encoding="utf-8")


def build_demo(out: str | os.PathLike[str], *, size: str = "small", seed: int = 7, report: bool = True) -> dict:
    """Generate the whole demo: tree, manifest, clean and faulty copies, archives, inventory,
    drill plan and (optionally) the HTML report. Returns relative names of what was written."""
    from . import drill
    from .archive import verify_archive
    from .inventory import load_inventory
    from .policy import audit
    from .report import render_html
    from .verify import verify_tree

    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    office = out / "office"
    made = make_office_tree(office, size=size, seed=seed)
    m = scan(office)
    m.save(out / "office.manifest.json")
    copy_tree(office, out / "backup-clean")
    copy_tree(office, out / "backup-faulty")
    truth = inject_faults(out / "backup-faulty", m, {"bit_flip": 3, "truncation": 2, "missing": 2, "extra": 1}, seed)
    write_zip(office, m, out / "backup-clean.zip")
    write_tar(office, m, out / "backup-clean.tar.gz")
    faulty_m = scan(out / "backup-faulty")
    write_tar(out / "backup-faulty", faulty_m, out / "backup-faulty.tar.xz", mode="w:xz")
    write_evil_zip(out / "hostile.zip")
    write_evil_tar(out / "hostile.tar.gz")
    write_inventory(out / "inventory.toml")
    plan = drill.plan(m, n=8, seed=seed, as_of=BASE)
    (out / "drill.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")
    (out / "drill-checklist.md").write_text(drill.checklist(plan), encoding="utf-8")
    (out / "faults.json").write_text(json.dumps({"hazards_created": made, "faults": truth}, indent=2),
                                     encoding="utf-8")
    written = ["office/", "office.manifest.json", "backup-clean/", "backup-faulty/", "backup-clean.zip",
               "backup-clean.tar.gz", "backup-faulty.tar.xz", "hostile.zip", "hostile.tar.gz", "inventory.toml",
               "drill.json", "drill-checklist.md", "faults.json"]
    if report:
        verifies = [verify_tree(m, out / "backup-clean"), verify_tree(m, out / "backup-faulty"),
                    verify_archive(m, out / "backup-faulty.tar.xz"),
                    verify_archive(m, out / "hostile.zip", partial=True),
                    verify_archive(m, out / "hostile.tar.gz", partial=True)]
        html = render_html(audit(load_inventory(out / "inventory.toml")), verifies, plan, manifest=m)
        (out / "report.html").write_text(html, encoding="utf-8")
        written.append("report.html")
    return {"out": str(out), "written": written, "hazards_created": made, "faults": truth}
