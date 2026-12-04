"""Self-contained frosted-glass HTML report: scorecard, restore-point timeline, verify diffs, drill."""

from __future__ import annotations

import html
import json
from datetime import date, timedelta

from . import __version__
from .findings import RULES, SEV_RANK
from .manifest import Manifest
from .output import CHECK_LABELS
from .policy import AuditResult
from .retention import TIERS, RestorePoint
from .verify import VerifyResult

ROW_Y = {"yearly": 46, "monthly": 82, "weekly": 118, "daily": 154}
STATUS_COLOR = {"exact": "var(--good)", "drift": "var(--warn)", "missing": "var(--bad)"}
MAX_DIFFS = 200


def timeline_svg(points: list[RestorePoint], targets: list[dict], on: date) -> str:
    """Inline SVG of kept restore points per GFS tier. The right 38% is a zoomed last-45-days window,
    so dailies stay readable next to years of monthlies."""
    w, h, left, right = 920, 214, 86, 904
    days = [p.day for p in points] + [date.fromisoformat(t["date"]) for t in targets]
    recent = on - timedelta(days=45)
    start = min([*days, recent]) - timedelta(days=12)
    split = left + (right - left) * 0.62 if start < recent - timedelta(days=20) else left

    def x(d: date) -> float:
        if d >= recent or split == left:
            lo = recent if split != left else start
            return split + (right - split) * ((d - lo).days / max(1, (on - lo).days))
        return left + (split - left) * ((d - start).days / max(1, (recent - start).days))

    out = [f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="Restore points by retention tier" '
           f'class="tl" xmlns="http://www.w3.org/2000/svg">']
    for tier in TIERS:
        y = ROW_Y[tier]
        out.append(f'<text x="8" y="{y + 4}" class="tl-lbl">{tier}</text>'
                   f'<line x1="{left}" y1="{y}" x2="{right}" y2="{y}" class="tl-row"/>')
    if split != left:
        out.append(f'<line x1="{split:.1f}" y1="24" x2="{split:.1f}" y2="170" class="tl-split"/>'
                   f'<text x="{split + 6:.1f}" y="186" class="tl-ax">last 45 days, zoomed</text>')
    # month ticks in the long-range part
    span_months = (recent.year - start.year) * 12 + recent.month - start.month
    step = max(1, -(-span_months // 8))
    d = date(start.year, start.month, 1)
    k = 0
    while split != left and d < recent:
        if d > start and k % step == 0:
            out.append(f'<text x="{x(d):.1f}" y="186" class="tl-ax" text-anchor="middle">{d:%b %y}</text>')
        d = date(d.year + (d.month == 12), d.month % 12 + 1, 1)
        k += 1
    out.append(f'<text x="{right}" y="202" class="tl-ax" text-anchor="end">{on.isoformat()}</text>')
    for p in points:
        for tier in p.tiers:
            out.append(f'<circle cx="{x(p.day):.1f}" cy="{ROW_Y[tier]}" r="4.6" class="tl-pt t-{tier}">'
                       f'<title>{p.day.isoformat()}: kept by {", ".join(p.tiers)}</title></circle>')
    for i, t in enumerate(targets):
        tx = x(date.fromisoformat(t["date"]))
        color = STATUS_COLOR[t["status"]]
        label = html.escape(f'{t["target"]}: {t["status"]}')
        anchor = "end" if tx > right - 140 else "start"
        dx = -5 if anchor == "end" else 5
        out.append(f'<line x1="{tx:.1f}" y1="{14 + 12 * i}" x2="{tx:.1f}" y2="166" stroke="{color}" '
                   f'stroke-width="2" stroke-dasharray="4 3"/>'
                   f'<text x="{tx + dx:.1f}" y="{18 + 12 * i}" class="tl-tgt" fill="{color}" '
                   f'text-anchor="{anchor}">{label}</text>')
    out.append("</svg>")
    return "".join(out)


def build_data(audit: AuditResult | None, verifies: list[VerifyResult], plan: dict | None,
               manifest: Manifest | None = None) -> dict:
    jobs = []
    if audit:
        on = audit.as_of.date()
        for js in audit.jobs:
            d = js.to_dict()
            d.pop("restore_points")
            d["svg"] = timeline_svg(js.points, js.targets, on) if js.points or js.targets else ""
            d["point_count"] = len(js.points)
            jobs.append(d)
    findings = audit.findings if audit else []
    by_sev = {s: sum(f.severity == s for f in findings) for s in SEV_RANK}
    targets = [t for j in jobs for t in j["targets"]]
    vlist = []
    for r in verifies:
        v = r.to_dict()
        v["diffs"] = v["diffs"][:MAX_DIFFS]
        v["truncated_list"] = len(r.diffs) > MAX_DIFFS
        vlist.append(v)
    return {
        "version": __version__,
        "org": audit.org if audit else "",
        "as_of": audit.as_of.strftime("%Y-%m-%d %H:%M UTC") if audit else "",
        "manifest": {"root": manifest.root, "files": len(manifest.entries), "bytes": manifest.total_bytes,
                     "merkle_root": manifest.merkle_root} if manifest else None,
        "summary": {
            "jobs": len(jobs), "findings": len(findings), "by_sev": by_sev,
            "avg_score": round(sum(j["score"] for j in jobs) / len(jobs)) if jobs else None,
            "targets_ok": sum(t["status"] == "exact" for t in targets), "targets_total": len(targets),
            "verify_problems": sum(len(r.diffs) for r in verifies), "verify_runs": len(verifies),
        },
        "jobs": jobs, "verifies": vlist, "drill": plan, "labels": CHECK_LABELS,
        "rules": [{"id": r.id, "name": r.name, "severity": r.severity, "summary": r.summary, "fix": r.fix,
                   "group": r.group} for r in RULES.values()],
    }


def render_html(audit: AuditResult | None = None, verifies: list[VerifyResult] | None = None,
                plan: dict | None = None, manifest: Manifest | None = None, title: str = "Backup Audit Report") -> str:
    data = json.dumps(build_data(audit, verifies or [], plan, manifest), ensure_ascii=True).replace("</", "<\\/")
    return TEMPLATE.replace("__TITLE__", html.escape(title)).replace("__DATA__", data)


TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>__TITLE__</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .40);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1f8a66; --good-bg: rgba(31, 154, 114, .14); --bad: #c03f27; --bad-bg: rgba(226, 88, 58, .14); --warn: #9a5f0c; --warn-bg: rgba(200, 130, 20, .15);
  --solid: #2a2019; --solid-fg: #fbf5ee; --orb-hi: #fff; --orb-lo: #3f6532;
  --t-yearly: #b8432b; --t-monthly: #1f7a8c; --t-weekly: #a8670f; --t-daily: #6b4a33;
  --f-ui: "Onest", "Segoe UI", system-ui, sans-serif; --f-num: "Geist Mono", ui-monospace, "Cascadia Mono", Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .68); --ink-3: rgba(246, 236, 226, .40);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; --t-yearly: #ff8a6a; --t-monthly: #6cc6d6; --t-weekly: #f0b45a; --t-daily: #d9c2ad; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .68); --ink-3: rgba(246, 236, 226, .40);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; --t-yearly: #ff8a6a; --t-monthly: #6cc6d6; --t-weekly: #f0b45a; --t-daily: #d9c2ad; color-scheme: dark }

* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased }
.num, code { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.02em }
code { font-size: 12px; word-break: break-all }

.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
.room .window { right: 9%; top: 11%; width: 24%; height: 24%; border-radius: 4px; background: linear-gradient(160deg, var(--glow), var(--wall-2)); opacity: .9 }
.room .nas { right: 13%; top: 38%; width: 150px; height: 74px; border-radius: 9px; background: linear-gradient(180deg, #3b3430, #1c1714);
  box-shadow: inset 0 1px 0 rgba(255,255,255,.18), 0 10px 18px -8px rgba(0,0,0,.5) }
.room .nas::before { content: ""; position: absolute; left: 12px; right: 40px; top: 12px; bottom: 12px; border-radius: 4px;
  background: repeating-linear-gradient(90deg, #2a2420 0 24px, #4a413b 24px 27px) }
.room .nas::after { content: ""; position: absolute; right: 16px; top: 16px; width: 7px; height: 7px; border-radius: 50%; background: #4fd1a1;
  box-shadow: 0 14px 0 #4fd1a1, 0 28px 0 #f0b45a; animation: blink 2.4s steps(2) infinite }
@keyframes blink { 50% { opacity: .35 } }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }

.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge);
  transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }

.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px;
  padding-block: 18px 110px; padding-left: max(16px, env(safe-area-inset-left, 0px)); padding-right: max(16px, env(safe-area-inset-right, 0px)) }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 11px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 460px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, var(--orb-hi), var(--me) 55%, var(--orb-lo)) }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2) }
.theme { font: inherit; font-size: 12px; border: 0; cursor: pointer; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); color: var(--ink-2) }

.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em; text-wrap: balance }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }

.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2); display: flex; align-items: center; gap: 6px }
.tile .big { font-size: 30px; font-weight: 500 }
.tile .big small { font-size: 16px; opacity: .5 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .78 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap }
.pill.good { background: var(--good-bg); color: var(--good) }
.pill.bad { background: var(--bad-bg); color: var(--bad) }
.pill.warn { background: var(--warn-bg); color: var(--warn) }
.pill.flat { background: var(--card); color: var(--ink-2) }
.pills { display: flex; flex-wrap: wrap; gap: 6px; margin: 4px 0 12px }

.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 8px; font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 8px; flex-wrap: wrap }
.panel-card p { margin: 0 0 10px; max-width: 72ch }
.panel-card p:last-child { margin-bottom: 0 }
.row-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 8px; margin-bottom: 12px }
.row-head h2 { margin: 0 }
.legend { display: flex; gap: 14px; font-size: 12px; color: var(--ink-2); flex-wrap: wrap }
.legend span { display: inline-flex; align-items: center; gap: 6px }
.legend .sw { width: 14px; height: 8px; border-radius: 3px; background: var(--c) }
.legend .tk { width: 2px; height: 12px; border-radius: 1px; background: var(--ink) }
.grade { font-family: var(--f-num); font-size: 22px; font-weight: 600; width: 44px; height: 44px; border-radius: 14px; display: grid; place-items: center; background: var(--c); color: #fff; flex: none }

.fc { display: grid; grid-template-columns: minmax(130px, 240px) minmax(0, 1fr) auto; column-gap: 14px; row-gap: 4px; align-items: center }
.fc .row { display: contents }
.fc .name { font-size: 13px; padding: 4px 0; min-width: 0 }
.fc .name small { display: block; font-size: 11px; color: var(--ink-3) }
.fc .row:hover .name, .fc .row:focus-visible .name { color: var(--me) }
.fc .row:focus-visible { outline: none }
.ftrack { position: relative; height: 26px; border-radius: 6px }
.fc .row:hover .ftrack, .fc .row:focus-visible .ftrack { background: var(--card) }
.ftrack::before { content: ""; position: absolute; inset: 11px 0 auto; height: 4px; background: var(--ink-3); opacity: .25; border-radius: 4px }
.ftrack .fill { position: absolute; left: 0; top: 7px; height: 12px; border-radius: 0 4px 4px 0; background: var(--c) }
.ftrack .base { position: absolute; top: 2px; width: 3px; height: 22px; margin-left: -1.5px; border-radius: 2px; background: var(--ink); box-shadow: 0 0 0 2px var(--card-hi) }
.fc .val { font-size: 12px; white-space: nowrap; text-align: right }
.axis { position: relative; height: 16px; font-size: 10.5px; color: var(--ink-3); margin-top: 4px }
.axis span { position: absolute; transform: translateX(-50%) }

table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 9px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top }
tbody tr:hover td { background: var(--card) }
td.n, th.n { text-align: right; white-space: nowrap }
.scroll { overflow-x: auto }
.scroll table { min-width: 520px }
td .fix { display: block; color: var(--ink-2); font-size: 12px; margin-top: 2px }
.hint { font-size: 11.5px; color: var(--ink-3); margin-top: 12px }
.steps { margin: 0; padding-left: 20px; display: flex; flex-direction: column; gap: 6px; max-width: 72ch }
.check { width: 18px; height: 18px; border-radius: 6px; border: 1.5px solid var(--ink-3); display: inline-grid; place-items: center; cursor: pointer; background: transparent; padding: 0; color: transparent }
.check[aria-pressed="true"] { background: var(--good); border-color: var(--good); color: #fff }
tr.done td { opacity: .55 }

.tl { width: 100%; height: auto; display: block; overflow: visible }
.tl-lbl { font: 600 11px var(--f-ui); fill: var(--ink-2) }
.tl-ax { font: 10.5px var(--f-num); fill: var(--ink-3) }
.tl-tgt { font: 600 10.5px var(--f-ui) }
.tl-row { stroke: var(--ink-3); stroke-opacity: .35; stroke-width: 1 }
.tl-split { stroke: var(--ink-3); stroke-dasharray: 2 4 }
.tl-pt { stroke: var(--card-hi); stroke-width: 1.2 }
.t-yearly { fill: var(--t-yearly) } .t-monthly { fill: var(--t-monthly) } .t-weekly { fill: var(--t-weekly) } .t-daily { fill: var(--t-daily) }
.empty { color: var(--ink-2); font-style: italic }

[data-tip], [data-f] { cursor: help }
.i { flex: none; display: inline-grid; place-items: center; width: 15px; height: 15px; border-radius: 50%; font-size: 10px; font-weight: 700; line-height: 1; border: 1px solid currentColor; opacity: .7; font-family: var(--f-ui) }
.i:hover, .i:focus-visible { opacity: 1 }
.tip { position: fixed; z-index: 30; left: 0; top: 0; max-width: min(320px, calc(100vw - 24px)); padding: 11px 13px; border-radius: 14px;
  background: var(--solid); color: var(--solid-fg); font-size: 12.5px; line-height: 1.5; box-shadow: 0 14px 34px -10px var(--shadow);
  pointer-events: none; opacity: 0; transform: translateY(4px); transition: opacity .15s, transform .15s }
.tip.on { opacity: 1; transform: none }
.tip .t { display: block; font-weight: 600; margin-bottom: 3px }
.tip .r { display: flex; justify-content: space-between; gap: 14px }
.tip .v { font-family: var(--f-num) }
.tip hr { border: 0; border-top: 1px solid currentColor; opacity: .2; margin: 7px 0 }

.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: calc(16px + env(safe-area-inset-bottom, 0px));
  display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; transition: background .2s, color .2s; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, [tabindex]:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }

@media (prefers-reduced-motion: reduce) { .view, .room .nas::after { animation: none } .card, .tip { transition: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .chip { display: none } }
@media (max-width: 520px) {
  .who span { display: none }
  .fc { grid-template-columns: minmax(0, 1fr) auto }
  .fc .name { grid-column: 1 / -1; margin-top: 6px }
  .tile .big { font-size: 24px }
  .dock button { padding: 9px 11px; font-size: 12.5px }
}
@media print { .room, .dock { display: none } .glass { backdrop-filter: none; -webkit-backdrop-filter: none } }
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="window"></i><i class="nas"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>

<div class="app">
  <header class="bar glass">
    <div class="who" data-tip="who" tabindex="0"><b>BA</b><span>backup-audit</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span><span id="mid">Would our backups actually save us?</span></div>
    <span class="chip" data-tip="data" tabindex="0" id="chip">self-reported inventory</span>
    <button class="theme" type="button" id="theme" aria-label="Toggle light or dark theme">Theme</button>
  </header>
  <main class="stage glass" id="stage"></main>
</div>

<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="scorecard">Scorecard</button>
  <button type="button" data-view="timeline">Timeline</button>
  <button type="button" data-view="verify">Verify</button>
  <button type="button" data-view="drill">Drill</button>
  <button type="button" data-view="rules">Rules</button>
</nav>
<div class="tip" id="tip" role="tooltip"></div>

<script>
const DATA = __DATA__;
const TIPS = {
  who: `<span class="t">backup-audit</span>Offline backup verification and policy audit for small offices. Version ${DATA.version}.`,
  data: `<span class="t">Where the numbers come from</span>The policy view reads a self-reported TOML inventory: nothing was checked against a live NAS or cloud account. Verify and drill results come from hashing real bytes.`,
  score: `<span class="t">Score</span>100 minus penalties per finding: critical 35, high 15, medium 6, low 2. Grades: A 90+, B 75+, C 60+, D 40+, F below.`,
  r32110: `<span class="t">3-2-1-1-0</span>3 copies, on 2 media types, 1 offsite, 1 offline or immutable, 0 errors on the last verify.`,
  gfs: `<span class="t">GFS retention</span>Grandfather-father-son: keep the newest N dailies, N weekly backups, the last backup of N completed months and N completed years. Dashed lines are required points in time.`,
  silent: `<span class="t">Silent corruption</span>Same size and same timestamp, different SHA-256. A size-and-date check calls this file fine; only hashing sees it.`,
  drill: `<span class="t">Restore drill</span>A seeded random sample, weighted toward important and older files. Restore them, then run drill verify to check every hash.`,
  passline: `<span class="t">Passing line</span>Score 75, a B. Below it the job has at least one serious gap.`
};
const SEVCLS = {critical: "bad", high: "bad", medium: "warn", low: "flat", info: "flat"};
const GRADEC = {A: "var(--good)", B: "var(--good)", C: "var(--warn)", D: "var(--me)", F: "var(--bad)"};
const KINDCLS = {dangerous: "bad", archive_error: "bad", silent_corruption: "bad", truncated: "bad", missing: "bad", unreadable: "bad", changed: "warn", type_changed: "warn", normalization_mismatch: "warn", extra: "flat"};

const stage = document.getElementById("stage"), tip = document.getElementById("tip");
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const info = key => `<span class="i" data-tip="${key}" tabindex="0" aria-label="What does this mean?">?</span>`;
const pill = (cls, text) => `<span class="pill ${cls}">${esc(text)}</span>`;
const fmtBytes = n => n >= 1e6 ? (n / 1e6).toFixed(1) + " MB" : n >= 1e3 ? (n / 1e3).toFixed(1) + " KB" : n + " B";
const S = DATA.summary;
if (DATA.org) document.getElementById("mid").textContent = DATA.org;
if (DATA.as_of) document.getElementById("chip").textContent = "inventory as of " + DATA.as_of;

function rowTip(j) {
  const f = j.findings;
  return `<span class="t">${esc(j.name)}</span>Score ${j.score}, grade ${j.grade}.<hr>
    ${["critical", "high", "medium", "low"].map(s => `<div class="r"><span>${s}</span><span class="v">${f.filter(x => x.severity === s).length}</span></div>`).join("")}
    <hr>${f.length ? esc(f[0].name) + ": " + esc(f[0].message) : "No findings."}`;
}
function scoreBars() {
  if (!DATA.jobs.length) return `<p class="empty">No inventory was audited.</p>`;
  return `<div class="fc">${DATA.jobs.map((j, i) => `<div class="row" data-f="${i}" tabindex="0" aria-label="${esc(j.name)}: score ${j.score}">
      <div class="name">${esc(j.name)}<small>${esc(j.id)}, ${j.findings.length} finding(s)</small></div>
      <div class="ftrack"><i class="fill" style="width:${Math.max(j.score, 1)}%;--c:${GRADEC[j.grade]}"></i><i class="base" style="left:75%"></i></div>
      <div class="val num">${j.score} <span style="color:var(--ink-3)">${j.grade}</span></div></div>`).join("")}
    <div></div><div class="axis">${[0, 25, 50, 75, 100].map(t => `<span class="num" style="left:${t}%">${t}</span>`).join("")}</div><div></div></div>`;
}
function overview() {
  const crit = S.by_sev.critical + S.by_sev.high;
  const worst = DATA.jobs.flatMap(j => j.findings.map(f => ({...f, job: j.name}))).filter(f => f.severity === "critical").slice(0, 6);
  const m = DATA.manifest;
  return `<div class="head"><div><h1>Would these backups actually save the office?</h1>
    <p class="sub">${S.jobs} backup job(s) checked against 3-2-1-1-0, recovery objectives, retention, restore testing, encryption and ransomware reach. ${S.verify_runs} backup copy or archive verification(s) hashed byte for byte.</p></div><span class="tag">${esc(DATA.as_of || "no inventory")}</span></div>
  <div class="tiles">
    <div class="card lift tile"><span class="lbl">Average policy score ${info("score")}</span><span class="big num">${S.avg_score ?? "n/a"}<small>/100</small></span>${pill(S.avg_score >= 75 ? "good" : "bad", S.jobs + " jobs")}</div>
    <div class="card lift tile solid"><span class="lbl">Critical and high findings</span><span class="big num">${crit}<small>/${S.findings}</small></span><span class="note">${S.by_sev.critical} critical</span></div>
    <div class="card lift tile"><span class="lbl">Restore targets met ${info("gfs")}</span><span class="big num">${S.targets_ok}<small>/${S.targets_total}</small></span>${pill(S.targets_ok === S.targets_total ? "good" : "warn", "exact point in time")}</div>
    <div class="card lift tile"><span class="lbl">Verify problems ${info("silent")}</span><span class="big num">${S.verify_problems}</span>${pill(S.verify_problems ? "bad" : "good", S.verify_runs + " copies checked")}</div>
  </div>
  <section class="card panel-card"><div class="row-head"><h2>Policy score by job ${info("score")}</h2>
    <div class="legend"><span><i class="sw" style="--c:var(--good)"></i>A or B</span><span><i class="sw" style="--c:var(--warn)"></i>C</span><span><i class="sw" style="--c:var(--bad)"></i>D or F</span><span><i class="tk"></i>Passing line ${info("passline")}</span></div></div>
    ${scoreBars()}<p class="hint">Hover or tap a row for its finding counts.</p></section>
  <div class="grid2">
    <section class="card panel-card solid-read"><h2>Critical findings</h2>${worst.length ? `<table><tbody>${worst.map(f => `<tr><td>${pill("bad", f.rule)}</td><td><b>${esc(f.job)}</b>: ${esc(f.message)}<span class="fix">${esc(f.fix)}</span></td></tr>`).join("")}</tbody></table>` : `<p class="empty">None.</p>`}</section>
    <section class="card panel-card"><h2>How to read this</h2><ol class="steps">
      <li>The policy view trusts the inventory. It can say a copy is <i>declared</i> immutable, not prove it.</li>
      <li>Verify and drill numbers are measured: every file was streamed through SHA-256.</li>
      <li>Rules follow the 3-2-1 rule, CISA guidance on offline and immutable backups, and NIST SP 800-34 contingency planning.</li>
      ${m ? `<li>Manifest <code>${esc(m.root)}</code>: ${m.files} entries, ${fmtBytes(m.bytes)}, Merkle root <code>${esc(m.merkle_root.slice(0, 16))}...</code></li>` : ""}
    </ol></section>
  </div>`;
}
function checkPills(j) {
  const keys = ["three_copies", "two_media", "one_offsite", "one_immutable_or_offline", "zero_errors"];
  const rest = Object.keys(j.checks).filter(k => !keys.includes(k));
  const p = k => j.checks[k] === null ? pill("flat", DATA.labels[k] + ": n/a") : pill(j.checks[k] ? "good" : "bad", (j.checks[k] ? "pass " : "fail ") + DATA.labels[k]);
  return `<div class="pills">${keys.map(p).join("")}</div><div class="pills">${rest.map(p).join("")}</div>`;
}
function scorecard() {
  if (!DATA.jobs.length) return `<div class="head"><h1>Scorecard</h1></div><p class="empty">No inventory was audited.</p>`;
  return `<div class="head"><div><h1>Policy scorecard</h1><p class="sub">One card per job. Top row is 3-2-1-1-0 ${info("r32110")}, second row the other checks.</p></div></div>
  ${DATA.jobs.map(j => `<section class="card panel-card solid-read">
    <div class="row-head"><div><h2>${esc(j.name)} ${pill("flat", j.importance)}</h2><div class="note">${esc(j.id)}: every ${j.schedule_hours}h, RPO ${j.rpo_hours ?? "n/a"}h, RTO ${j.rto_hours ?? "n/a"}h, retention ${esc(j.retention)}, ${j.destinations.length} destination(s): ${j.destinations.map(d => esc(d.id + " (" + d.location + ", " + d.media + ")")).join(", ")}</div></div>
    <span class="grade" style="--c:${GRADEC[j.grade]}" aria-label="Grade ${j.grade}">${j.grade}</span></div>
    ${checkPills(j)}
    ${j.findings.length ? `<div class="scroll"><table><thead><tr><th>Severity</th><th>Rule</th><th>Finding and fix</th></tr></thead><tbody>
      ${j.findings.map(f => `<tr><td>${pill(SEVCLS[f.severity], f.severity)}</td><td><code>${f.rule}</code><br><span class="note">${esc(f.name)}</span></td><td>${esc(f.message)}<span class="fix">Fix: ${esc(f.fix)}</span></td></tr>`).join("")}
    </tbody></table></div>` : `<p>${pill("good", "no findings")}</p>`}
  </section>`).join("")}`;
}
function timeline() {
  const legend = `<div class="legend">${["yearly", "monthly", "weekly", "daily"].map(t => `<span><i class="sw" style="--c:var(--t-${t})"></i>${t}</span>`).join("")}<span><i class="sw" style="--c:var(--good)"></i>target exact</span><span><i class="sw" style="--c:var(--warn)"></i>older point only</span><span><i class="sw" style="--c:var(--bad)"></i>not restorable</span></div>`;
  return `<div class="head"><div><h1>Restore-point timeline</h1><p class="sub">What the GFS schedule keeps as of the inventory date, and whether each required point in time can be restored ${info("gfs")}.</p></div></div>
  ${DATA.jobs.map(j => `<section class="card panel-card"><div class="row-head"><h2>${esc(j.name)} <span class="note num">${esc(j.retention)}, ${j.point_count} points kept</span></h2>${legend}</div>
    ${j.svg || `<p class="empty">No retention declared, so there is nothing to simulate.</p>`}
    ${j.targets.length ? `<div class="pills">${j.targets.map(t => pill(t.status === "exact" ? "good" : t.status === "drift" ? "warn" : "bad", `${t.target} (${t.date}): ${t.status}${t.status === "drift" ? ", " + t.gap_days + "d older" : ""}`)).join("")}</div>` : ""}
  </section>`).join("") || `<p class="empty">No inventory was audited.</p>`}`;
}
function verify() {
  if (!DATA.verifies.length) return `<div class="head"><h1>Verify</h1></div><p class="empty">No verify runs were included.</p>`;
  return `<div class="head"><div><h1>Verify diffs</h1><p class="sub">Each backup copy or archive compared with the manifest. Archives were streamed member by member, never extracted ${info("silent")}.</p></div></div>
  ${DATA.verifies.map(v => `<section class="card panel-card solid-read">
    <div class="row-head"><h2><code>${esc(v.target)}</code> ${pill("flat", v.mode)} ${v.ok ? pill("good", "matches manifest") : pill("bad", v.diffs.length + " problem(s)")}</h2>
      <span class="note num">${v.checked} entries, ${fmtBytes(v.bytes_hashed)} hashed${v.mb_per_s ? ", " + v.mb_per_s + " MB/s" : ""}</span></div>
    <div class="pills">${Object.entries(v.counts).map(([k, n]) => pill(KINDCLS[k], k.replace(/_/g, " ") + ": " + n)).join("")}${v.issues.map(i => pill("warn", i.code + " " + i.paths.length + " path(s)")).join("")}</div>
    ${v.diffs.length ? `<div class="scroll"><table><thead><tr><th>Kind</th><th>Path or member</th><th>Detail</th></tr></thead><tbody>
      ${v.diffs.map(d => `<tr><td>${pill(KINDCLS[d.kind], d.kind.replace(/_/g, " "))}</td><td><code>${esc(d.path)}</code></td><td>${esc(d.detail)}</td></tr>`).join("")}
    </tbody></table></div>` : ""}
    ${v.issues.length ? `<p class="hint">${v.issues.map(i => esc(i.code + ": " + i.paths.join(" | "))).join("<br>")}</p>` : ""}
  </section>`).join("")}`;
}
const DONE_KEY = "backup-audit-drill-" + (DATA.drill ? DATA.drill.seed + "-" + DATA.drill.merkle_root.slice(0, 12) : "");
function loadDone() { try { return new Set(JSON.parse(localStorage.getItem(DONE_KEY) || "[]")) } catch (_) { return new Set() } }
function saveDone(s) { try { localStorage.setItem(DONE_KEY, JSON.stringify([...s])) } catch (_) {} }
function drill() {
  const p = DATA.drill;
  if (!p) return `<div class="head"><h1>Restore drill</h1></div><p class="empty">No drill plan was included.</p>`;
  const done = loadDone();
  return `<div class="head"><div><h1>Restore drill checklist</h1><p class="sub">${p.items.length} of ${p.population} files from <code>${esc(p.manifest_root)}</code>, seed ${p.seed} ${info("drill")}. Tick files as you restore them; ticks stay in this browser only.</p></div><span class="tag" id="dcount">${done.size}/${p.items.length} restored</span></div>
  <div class="grid2"><section class="card panel-card"><h2>Steps</h2><ol class="steps">
    <li>Pick the copy to test (usually the newest offsite one) and start a timer.</li>
    <li>Restore the files below into an empty folder, keeping their paths.</li>
    <li>Run <code>backup-audit drill verify drill.json &lt;folder&gt;</code>.</li>
    <li>Record the time as <code>estimated_restore_hours</code> and today as <code>last_restore_test</code>.</li></ol></section></div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th></th><th>File</th><th class="n">Size</th><th class="n">Weight</th><th class="n">Age</th><th>Expected SHA-256</th></tr></thead><tbody>
    ${p.items.map((it, i) => `<tr class="${done.has(it.path) ? "done" : ""}"><td><button type="button" class="check" data-i="${i}" aria-pressed="${done.has(it.path)}" aria-label="Mark ${esc(it.path)} restored">&#10003;</button></td><td><code>${esc(it.path)}</code></td><td class="n num">${fmtBytes(it.size)}</td><td class="n num">${it.weight}</td><td class="n num">${Math.round(it.age_days)}d</td><td><code title="${esc(it.sha256)}">${esc(it.sha256.slice(0, 16))}...</code></td></tr>`).join("")}
  </tbody></table></div></section>`;
}
function rules() {
  const groups = {policy: "Policy", verify: "Verify", hazard: "Restore hazards"};
  return `<div class="head"><div><h1>Rules</h1><p class="sub">Every check, its default severity and the fix hint. Citations stay general: the 3-2-1 rule, CISA guidance on offline and immutable backups, NIST SP 800-34.</p></div></div>
  ${Object.entries(groups).map(([g, label]) => `<section class="card panel-card solid-read"><h2>${label}</h2><div class="scroll"><table><thead><tr><th>ID</th><th>Severity</th><th>Rule</th></tr></thead><tbody>
    ${DATA.rules.filter(r => r.group === g).map(r => `<tr><td><code>${r.id}</code></td><td>${pill(SEVCLS[r.severity], r.severity)}</td><td><b>${esc(r.name)}</b>: ${esc(r.summary)}<span class="fix">Fix: ${esc(r.fix)}</span></td></tr>`).join("")}
  </tbody></table></div></section>`).join("")}`;
}

const SEL = "[data-tip],[data-f]";
let tipFor = null;
function tipHTML(el) {
  if (el.dataset.tip) return TIPS[el.dataset.tip] || "";
  if (el.dataset.f) return rowTip(DATA.jobs[+el.dataset.f]);
  return "";
}
function showTip(el) {
  const h = tipHTML(el);
  if (!h) return hideTip();
  tipFor = el; tip.innerHTML = h; tip.classList.add("on");
  const r = (el.classList.contains("row") ? el.querySelector(".ftrack") : el).getBoundingClientRect();
  const t = tip.getBoundingClientRect(), pad = 12;
  const left = Math.max(pad, Math.min(r.left + r.width / 2 - t.width / 2, innerWidth - t.width - pad));
  let top = r.top - t.height - 10;
  if (top < pad) top = Math.min(r.bottom + 10, innerHeight - t.height - pad);
  tip.style.left = left + "px"; tip.style.top = Math.max(pad, top) + "px";
}
function hideTip() { tipFor = null; tip.classList.remove("on") }
document.addEventListener("pointerover", e => {
  if (e.pointerType !== "mouse") return;
  const el = e.target.closest(SEL);
  if (el && el !== tipFor) showTip(el); else if (!el && tipFor) hideTip();
});
document.addEventListener("click", e => {
  const c = e.target.closest(".check");
  if (c) {
    const it = DATA.drill.items[+c.dataset.i], s = loadDone();
    s.has(it.path) ? s.delete(it.path) : s.add(it.path);
    saveDone(s);
    const on = s.has(it.path);
    c.setAttribute("aria-pressed", on); c.closest("tr").classList.toggle("done", on);
    document.getElementById("dcount").textContent = s.size + "/" + DATA.drill.items.length + " restored";
    return;
  }
  const el = e.target.closest(SEL);
  if (el) { el === tipFor && e.pointerType !== "mouse" ? hideTip() : showTip(el) } else hideTip();
});
document.addEventListener("focusin", e => { const el = e.target.closest(SEL); if (el && e.target === el) showTip(el) });
document.addEventListener("focusout", hideTip);
document.addEventListener("keydown", e => { if (e.key === "Escape") hideTip() });
addEventListener("scroll", hideTip, {passive: true});
addEventListener("resize", hideTip);
document.getElementById("theme").addEventListener("click", () => {
  const root = document.documentElement;
  const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  root.dataset.theme = dark ? "light" : "dark";
});

const VIEWS = {overview, scorecard, timeline, verify, drill, rules};
let current = "overview";
function show(name, keepHash) {
  hideTip();
  current = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[current]()}</div>`;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === current ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keepHash) { try { history.replaceState(null, "", "#" + current) } catch (_) {} scrollTo({top: 0}) }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1), true));
show(location.hash.slice(1), true);
</script>
</body>
</html>
"""
