"""Text, JSON and SARIF 2.1.0 renderers."""

from __future__ import annotations

import json
from urllib.parse import quote

from . import __version__
from .archive import unsafe_member_reason
from .findings import RULES, SARIF_LEVEL, SEV_RANK, Finding
from .policy import AuditResult
from .verify import VerifyResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
CHECK_LABELS = {
    "three_copies": "3 copies", "two_media": "2 media", "one_offsite": "1 offsite",
    "one_immutable_or_offline": "1 immutable/offline", "zero_errors": "0 verify errors",
    "rpo_met": "RPO", "rto_met": "RTO", "retention_ok": "retention", "restore_tested": "restore test",
    "encrypted": "encryption",
}


def dumps(obj: object) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n"


def mark(v: bool | None) -> str:
    return "n/a" if v is None else ("pass" if v else "FAIL")


def verify_text(r: VerifyResult, limit: int = 50) -> str:
    head = f"verify {r.mode} '{r.target}' against manifest '{r.manifest_root}': "
    head += "OK" if r.ok else "PROBLEMS FOUND"
    rate = f", {r.bytes_hashed / 1e6 / r.seconds:.1f} MB/s" if r.seconds > 0 and r.bytes_hashed else ""
    lines = [head, f"  {r.checked} manifest entries, {r.bytes_hashed / 1e6:.2f} MB hashed in {r.seconds:.2f}s{rate}"]
    if not r.hashed:
        lines.append("  fast mode: size and mtime only; bit rot is invisible in this mode")
    for kind, n in r.counts().items():
        lines.append(f"  {kind:<24}{n}")
    for d in r.diffs[:limit]:
        lines.append(f"  [{d.kind}] {d.path}: {d.detail}")
    if len(r.diffs) > limit:
        lines.append(f"  ... {len(r.diffs) - limit} more (use --format json for all)")
    for i in r.issues:
        lines.append(f"  [{RULES[i.code].name}] {' | '.join(i.paths[:4])}: {i.message}")
    return "\n".join(lines) + "\n"


def audit_text(a: AuditResult) -> str:
    lines = [f"backup policy audit: {a.org or a.inventory} as of {a.as_of:%Y-%m-%d %H:%M} UTC", ""]
    for js in a.jobs:
        j = js.job
        lines.append(f"{j.id}  {j.name}  score {js.score} ({js.grade})")
        lines.append("  " + "  ".join(f"{CHECK_LABELS[k]}:{mark(v)}" for k, v in js.checks.items()))
        for t in js.targets:
            lines.append(f"  restore target {t['target']} ({t['date']}): {t['status']}"
                         + (f", from {t['point']}" if t["point"] and t["status"] != "exact" else ""))
        for f in js.findings:
            lines.append(f"  {f.severity.upper():<9}{f.rule} {f.name}: {f.message}")
            lines.append(f"           fix: {f.fix}")
        lines.append("")
    n = len(a.findings)
    lines.append(f"{n} finding(s) across {len(a.jobs)} job(s)")
    return "\n".join(lines) + "\n"


def sarif(findings: list[Finding], *, artifact: str | None = None, path_locations: bool = False) -> dict:
    """SARIF 2.1.0. For verify runs each finding's subject is a relative file path and becomes the
    artifact location; for audits the inventory file is the artifact and the job id a logical location."""
    used = sorted({f.rule for f in findings})
    rules = [{
        "id": rid, "name": RULES[rid].name,
        "shortDescription": {"text": RULES[rid].summary}, "fullDescription": {"text": RULES[rid].summary},
        "help": {"text": RULES[rid].fix}, "defaultConfiguration": {"level": SARIF_LEVEL[RULES[rid].severity]},
        "properties": {"severity": RULES[rid].severity, "group": RULES[rid].group, "references": list(RULES[rid].refs)},
    } for rid in used]
    index = {rid: i for i, rid in enumerate(used)}
    results = []
    for f in sorted(findings, key=lambda f: (SEV_RANK[f.severity], f.rule, f.subject)):
        uri = f.subject if path_locations else (artifact or "inventory.toml")
        # A hostile member name ("/etc/x", "../x") is fully escaped so the URI stays relative.
        safe = "" if path_locations and unsafe_member_reason(uri) else "/"
        loc: dict = {"physicalLocation": {"artifactLocation": {"uri": quote(uri, safe=safe)}}}
        if not path_locations:
            loc["logicalLocations"] = [{"name": f.subject, "kind": "object"}]
        results.append({
            "ruleId": f.rule, "ruleIndex": index[f.rule], "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message} Fix: {f.fix}"}, "locations": [loc],
            "properties": {"severity": f.severity, "subject": f.subject},
        })
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "backup-audit", "version": __version__,
                            "informationUri": "https://github.com/chasebuilds/backup-audit", "rules": rules}},
        "results": results,
    }]}


def rules_markdown() -> str:
    lines = ["| ID | Name | Severity | What it means | Fix hint |", "|---|---|---|---|---|"]
    lines += [f"| {r.id} | {r.name} | {r.severity} | {r.summary} | {r.fix} |" for r in RULES.values()]
    return "\n".join(lines) + "\n"
