from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from backup_audit.cli import main
from backup_audit.findings import RULES
from backup_audit.generate import build_demo, write_inventory
from backup_audit.inventory import load_inventory
from backup_audit.manifest import scan
from backup_audit.output import rules_markdown, sarif
from backup_audit.policy import audit
from backup_audit.report import render_html
from backup_audit.verify import verify_tree

LEVELS = {"error", "warning", "note", "none"}


def check_sarif(doc: dict) -> None:
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    (run,) = doc["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "backup-audit" and driver["version"]
    ids = [r["id"] for r in driver["rules"]]
    assert len(ids) == len(set(ids))
    for r in driver["rules"]:
        assert r["shortDescription"]["text"] and r["help"]["text"]
        assert r["defaultConfiguration"]["level"] in LEVELS
    for res in run["results"]:
        assert res["ruleId"] == ids[res["ruleIndex"]]
        assert res["level"] in LEVELS
        assert res["message"]["text"]
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert not uri.startswith("/") and ":" not in uri and "\\" not in uri


def test_audit_sarif_shape(tmp_path: Path) -> None:
    write_inventory(tmp_path / "inv.toml")
    res = audit(load_inventory(tmp_path / "inv.toml"))
    doc = sarif(res.findings, artifact="inv.toml")
    check_sarif(doc)
    assert len(doc["runs"][0]["results"]) == len(res.findings)
    first = doc["runs"][0]["results"][0]
    assert first["level"] == "error"  # sorted worst first
    assert first["locations"][0]["logicalLocations"][0]["name"] in {"accounting-db", "workstations"}
    json.dumps(doc)


def test_verify_sarif_uses_relative_paths(tree: Path, tmp_path: Path) -> None:
    copy = tmp_path / "c"
    shutil.copytree(tree, copy)
    (copy / "d0" / "s0" / "file0.bin").unlink()
    r = verify_tree(scan(tree), copy)
    doc = sarif(r.findings(), path_locations=True)
    check_sarif(doc)
    loc = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert loc == "d0/s0/file0.bin"


def test_rules_table_covers_catalog() -> None:
    md = rules_markdown()
    assert all(f"| {rid} |" in md for rid in RULES)


def test_html_report_is_self_contained(tmp_path: Path) -> None:
    write_inventory(tmp_path / "inv.toml")
    page = render_html(audit(load_inventory(tmp_path / "inv.toml")))
    assert page.startswith("<!doctype html>")
    assert "<svg" in page and "backdrop-filter" in page
    assert not re.search(r"<(script|link)[^>]+(src|href)=\"https?:", page)  # no external fetches
    data = page.split("const DATA = ", 1)[1].split(";\n", 1)[0]
    assert "</" not in data
    assert json.loads(data.replace("<\\/", "</"))["summary"]["jobs"] == 4
    for view in ("overview", "scorecard", "timeline", "verify", "drill", "rules"):
        assert f'data-view="{view}"' in page


def test_cli_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "demo"
    res = build_demo(out, size="tiny", seed=3)
    assert (out / "report.html").exists() and res["faults"]
    m = str(out / "office.manifest.json")
    assert main(["manifest", str(out / "office"), "-o", str(tmp_path / "m2.json")]) == 0
    assert main(["verify", m, str(out / "backup-clean")]) == 0
    assert main(["verify", m, str(out / "backup-faulty"), "--format", "json", "-o", str(tmp_path / "v.json")]) == 1
    v = json.loads((tmp_path / "v.json").read_text(encoding="utf-8"))
    assert v["counts"]["silent_corruption"] == 3
    assert main(["verify", m, str(out / "backup-faulty"), "--fail-on", "never"]) == 0
    assert main(["verify-archive", m, str(out / "backup-clean.zip")]) == 0
    assert main(["verify-archive", m, str(out / "backup-clean.tar.gz")]) == 0
    assert main(["verify-archive", m, str(out / "hostile.zip"), "--partial", "--format", "sarif",
                 "-o", str(tmp_path / "h.sarif")]) == 1
    check_sarif(json.loads((tmp_path / "h.sarif").read_text(encoding="utf-8")))
    inv = str(out / "inventory.toml")
    assert main(["audit", inv]) == 1
    assert main(["audit", inv, "--fail-on", "never", "--format", "json", "-o", str(tmp_path / "a.json")]) == 0
    assert main(["audit", inv, "--format", "html", "--include-verify", str(tmp_path / "v.json"),
                 "--include-drill", str(out / "drill.json"), "--manifest", m, "-o", str(tmp_path / "r.html")]) == 1
    assert "silent_corruption" in (tmp_path / "r.html").read_text(encoding="utf-8")
    assert main(["retention", inv, "--job", "fileserver"]) == 0
    assert main(["retention", "--gfs", "3,2,2,1", "--first", "2025-11-01", "--on", "2026-01-03",
                 "--target", "end-of-last-quarter"]) == 0
    assert main(["drill", "plan", m, "-n", "4", "--seed", "1", "-o", str(tmp_path / "p.json")]) == 0
    assert main(["drill", "verify", str(tmp_path / "p.json"), str(out / "office")]) == 0
    (tmp_path / "empty").mkdir()
    assert main(["drill", "verify", str(tmp_path / "p.json"), str(tmp_path / "empty")]) == 1
    assert main(["audit", str(tmp_path / "nope.toml")]) == 2
    assert main(["rules"]) == 0
    capsys.readouterr()
