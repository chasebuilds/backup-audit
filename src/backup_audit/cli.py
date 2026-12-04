"""Command line: manifest, verify, verify-archive, audit, retention, drill plan|verify, generate, rules."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from datetime import UTC, date, datetime
from pathlib import Path

from . import __version__, drill
from .archive import verify_archive
from .findings import SEVERITIES, at_or_above
from .inventory import InventoryError, load_inventory, to_datetime
from .manifest import Manifest, ManifestError, scan
from .output import audit_text, dumps, rules_markdown, sarif, verify_text
from .policy import DEFAULT_TARGETS, audit
from .report import render_html
from .retention import Retention, check_target, gfs_points
from .verify import VerifyResult, verify_tree

FAIL_CHOICES = [*SEVERITIES, "never"]


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
        print(f"wrote {Path(out).name}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _as_of(s: str | None) -> datetime | None:
    return to_datetime(s, "--as-of") if s else None


def cmd_manifest(a: argparse.Namespace) -> int:
    m = scan(a.directory, follow_symlinks=a.follow_symlinks)
    if a.output:
        m.save(a.output)
    if a.format == "json" and not a.output:
        sys.stdout.write(json.dumps(m.to_dict(), indent=1) + "\n")
    else:
        print(f"{len(m.entries)} entries, {m.total_bytes / 1e6:.2f} MB, merkle root {m.merkle_root}", file=sys.stderr)
        for i in m.issues:
            print(f"  {i.code} {' | '.join(i.paths[:4])}: {i.message}", file=sys.stderr)
        for e in m.errors:
            print(f"  error {e['path']}: {e['error']}", file=sys.stderr)
    return 0


def _verify_out(r: VerifyResult, a: argparse.Namespace) -> int:
    if a.format == "json":
        _emit(dumps(r.to_dict()), a.output)
    elif a.format == "sarif":
        _emit(dumps(sarif(r.findings(), path_locations=True)), a.output)
    else:
        _emit(verify_text(r), a.output)
    return 1 if at_or_above(r.findings(), a.fail_on) else 0


def cmd_verify(a: argparse.Namespace) -> int:
    return _verify_out(verify_tree(Manifest.load(a.manifest), a.directory, fast=a.fast, partial=a.partial), a)


def cmd_verify_archive(a: argparse.Namespace) -> int:
    return _verify_out(verify_archive(Manifest.load(a.manifest), a.archive, strip=a.strip, partial=a.partial), a)


def cmd_audit(a: argparse.Namespace) -> int:
    res = audit(load_inventory(a.inventory, _as_of(a.as_of)))
    if a.format == "json":
        _emit(dumps(res.to_dict()), a.output)
    elif a.format == "sarif":
        _emit(dumps(sarif(res.findings, artifact=Path(a.inventory).name)), a.output)
    elif a.format == "html":
        verifies = [_load_verify(p) for p in a.include_verify]
        plan = drill.load_plan(a.include_drill) if a.include_drill else None
        manifest = Manifest.load(a.manifest) if a.manifest else None
        _emit(render_html(res, verifies, plan, manifest), a.output)
    else:
        _emit(audit_text(res), a.output)
    return 1 if at_or_above(res.findings, a.fail_on) else 0


def _load_verify(path: str) -> VerifyResult:
    """Rebuild a VerifyResult from `verify --format json` output for the HTML report."""
    from .manifest import Issue
    from .verify import Diff

    d = json.loads(Path(path).read_text(encoding="utf-8"))
    return VerifyResult(
        d["target"], d["mode"], d.get("manifest_root", ""), d["checked"], d["bytes_hashed"], d["seconds"],
        d.get("hashed", True),
        [Diff(x["kind"], x["path"], x["detail"], x.get("expected"), x.get("actual")) for x in d["diffs"]],
        [Issue(i["code"], i["paths"], i["message"]) for i in d.get("issues", [])],
    )


def cmd_retention(a: argparse.Namespace) -> int:
    if a.inventory:
        inv = load_inventory(a.inventory, _as_of(a.as_of))
        jobs = [j for j in inv.jobs if not a.job or j.id == a.job]
        if not jobs:
            print(f"no job {a.job!r} in inventory", file=sys.stderr)
            return 2
        on = date.fromisoformat(a.on) if a.on else inv.as_of.date()
        specs = [(j.id, j.retention, j.first_backup, j.every, a.target or j.restore_targets or DEFAULT_TARGETS)
                 for j in jobs]
    else:
        d, w, m, y = (int(x) for x in a.gfs.split(","))
        on = date.fromisoformat(a.on) if a.on else datetime.now(UTC).date()
        first = date.fromisoformat(a.first) if a.first else date(on.year - 3, on.month, 1)
        specs = [("gfs", Retention(d, w, m, y, a.weekly_day), first, a.every, a.target)]
    report = []
    for jid, ret, first, every, targets in specs:
        first = first or date(on.year - 3, on.month, 1)
        pts = gfs_points(ret, on, first, every)
        report.append({"job": jid, "on": on.isoformat(), "retention": ret.label(), "every": every,
                       "first_backup": first.isoformat(),
                       "points": [p.to_dict() for p in pts],
                       "targets": [check_target(pts, t, on) for t in targets or []]})
    if a.format == "json":
        _emit(dumps(report), a.output)
        return 0
    lines = []
    for r in report:
        lines.append(f"{r['job']}: {len(r['points'])} restore points on {r['on']} ({r['retention']}, {r['every']})")
        lines += [f"  {p['date']}  {','.join(p['tiers'])}" for p in r["points"]]
        for t in r["targets"]:
            tail = f" from {t['point']} ({t['gap_days']}d older)" if t["status"] == "drift" else ""
            lines.append(f"  target {t['target']} = {t['date']}: {t['status']}{tail}")
    _emit("\n".join(lines) + "\n", a.output)
    return 1 if any(t["status"] == "missing" for r in report for t in r["targets"]) else 0


def cmd_drill_plan(a: argparse.Namespace) -> int:
    rules = drill.ImportanceRules.load(a.importance) if a.importance else None
    p = drill.plan(Manifest.load(a.manifest), a.count, a.seed, rules, _as_of(a.as_of))
    if a.output:
        Path(a.output).write_text(json.dumps(p, indent=2) + "\n", encoding="utf-8")
    sys.stdout.write(dumps(p) if a.format == "json" and not a.output else drill.checklist(p))
    return 0


def cmd_drill_verify(a: argparse.Namespace) -> int:
    r = drill.verify(drill.load_plan(a.plan), a.restored)
    if a.format == "json":
        _emit(dumps(r), a.output)
    else:
        lines = [f"drill verify: {r['ok']}/{r['total']} restored files match ({'PASS' if r['passed'] else 'FAIL'})"]
        lines += [f"  [{x['status']}] {x['path']}" + (f" (found at {x['found_at']})" if x.get("found_at") not in
                                                       (None, x["path"]) else "") for x in r["items"]]
        _emit("\n".join(lines) + "\n", a.output)
    return 0 if r["passed"] else 1


def cmd_generate(a: argparse.Namespace) -> int:
    from .generate import build_demo

    out = a.out or tempfile.mkdtemp(prefix="backup-audit-demo-")
    res = build_demo(out, size=a.size, seed=a.seed, report=not a.no_report)
    print(f"demo data in {res['out']}")
    for name in res["written"]:
        print(f"  {name}")
    skipped = [k for k, v in res["hazards_created"].items() if not v]
    if skipped:
        print(f"  (this filesystem refused: {', '.join(skipped)}; those hazards are covered by the archives)")
    return 0


def cmd_rules(a: argparse.Namespace) -> int:
    sys.stdout.write(rules_markdown())
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="backup-audit", description="Would our backups actually save us? "
                                 "Offline manifest, verify and policy audit for small-office backups.")
    ap.add_argument("--version", action="version", version=f"backup-audit {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def outputs(p: argparse.ArgumentParser, formats: list[str], fail_default: str | None = None) -> None:
        p.add_argument("--format", choices=formats, default=formats[0])
        p.add_argument("-o", "--output", help="write to this file instead of stdout")
        if fail_default:
            p.add_argument("--fail-on", choices=FAIL_CHOICES, default=fail_default,
                           help=f"exit 1 when a finding is at or above this severity (default {fail_default})")

    p = sub.add_parser("manifest", help="hash a directory tree into a manifest")
    p.add_argument("directory")
    p.add_argument("--follow-symlinks", action="store_true", help="follow links (loops are skipped)")
    outputs(p, ["text", "json"])
    p.set_defaults(func=cmd_manifest)

    p = sub.add_parser("verify", help="verify a copied or extracted backup folder against a manifest")
    p.add_argument("manifest")
    p.add_argument("directory")
    p.add_argument("--fast", action="store_true", help="size and mtime only (cannot see bit rot)")
    p.add_argument("--partial", action="store_true", help="the copy holds only part of the tree; skip missing files")
    outputs(p, ["text", "json", "sarif"], "medium")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("verify-archive", help="stream-verify a zip or tar(.gz/.bz2/.xz) without extracting")
    p.add_argument("manifest")
    p.add_argument("archive")
    p.add_argument("--strip", type=int, default=None, help="leading folders to drop from member names (default: auto)")
    p.add_argument("--partial", action="store_true", help="the archive holds only part of the tree; skip missing files")
    outputs(p, ["text", "json", "sarif"], "medium")
    p.set_defaults(func=cmd_verify_archive)

    p = sub.add_parser("audit", help="audit a TOML inventory of backup jobs")
    p.add_argument("inventory")
    p.add_argument("--as-of", help="evaluate at this ISO time instead of the inventory's as_of or now")
    p.add_argument("--include-verify", action="append", default=[], metavar="JSON",
                   help="html: add a `verify --format json` result (repeatable)")
    p.add_argument("--include-drill", metavar="JSON", help="html: add a drill plan")
    p.add_argument("--manifest", help="html: show this manifest's summary")
    outputs(p, ["text", "json", "sarif", "html"], "high")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("retention", help="simulate GFS restore points and check points in time")
    p.add_argument("inventory", nargs="?")
    p.add_argument("--job")
    p.add_argument("--gfs", default="7,4,12,3", help="daily,weekly,monthly,yearly when no inventory is given")
    p.add_argument("--first", help="first backup date (ISO)")
    p.add_argument("--every", choices=["daily", "weekly"], default="daily")
    p.add_argument("--weekly-day", type=int, default=6, help="0=Monday ... 6=Sunday")
    p.add_argument("--on", help="simulate as of this date (ISO)")
    p.add_argument("--as-of")
    p.add_argument("--target", action="append", help="end-of-last-quarter, end-of-last-month, 90d, 2026-06-30 ...")
    outputs(p, ["text", "json"])
    p.set_defaults(func=cmd_retention)

    p = sub.add_parser("drill", help="plan or check a restore drill")
    dsub = p.add_subparsers(dest="drill_cmd", required=True)
    q = dsub.add_parser("plan", help="seeded weighted sample of files to restore")
    q.add_argument("manifest")
    q.add_argument("-n", "--count", type=int, default=10)
    q.add_argument("--seed", type=int, default=0)
    q.add_argument("--importance", help="TOML with [[rule]] pattern/weight entries")
    q.add_argument("--as-of")
    outputs(q, ["text", "json"])
    q.set_defaults(func=cmd_drill_plan)
    q = dsub.add_parser("verify", help="check restored files against the plan's hashes")
    q.add_argument("plan")
    q.add_argument("restored")
    outputs(q, ["text", "json"])
    q.set_defaults(func=cmd_drill_verify)

    p = sub.add_parser("generate", help="write synthetic demo data (fake office tree, faulty backups, inventory)")
    p.add_argument("out", nargs="?", help="output folder (default: a new temp folder)")
    p.add_argument("--size", choices=["tiny", "small", "modest"], default="small")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--no-report", action="store_true")
    p.set_defaults(func=cmd_generate)

    p = sub.add_parser("rules", help="print the rule table as Markdown")
    p.set_defaults(func=cmd_rules)
    return ap


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    a = build_parser().parse_args(argv)
    try:
        return a.func(a)
    except (InventoryError, ManifestError, ValueError, OSError) as exc:
        print(f"backup-audit: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
