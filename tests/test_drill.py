from __future__ import annotations

import shutil
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from conftest import T0, write

from backup_audit import drill
from backup_audit.manifest import scan

AS_OF = datetime(2026, 11, 30, tzinfo=UTC)


def office(tmp_path: Path) -> Path:
    root = tmp_path / "office"
    for i in range(30):
        write(root / "Shared" / f"note-{i:02d}.txt", f"note {i}".encode() * 20, T0)
    for i in range(3):
        write(root / "Finance" / f"company-{i}.qbw", f"qb {i}".encode() * 50, T0)
    return root


def test_same_seed_same_sample(tmp_path: Path) -> None:
    m = scan(office(tmp_path))
    a = drill.plan(m, 6, seed=11, as_of=AS_OF)
    b = drill.plan(m, 6, seed=11, as_of=AS_OF)
    assert a == b
    assert [i["path"] for i in a["items"]] != [i["path"] for i in drill.plan(m, 6, seed=12, as_of=AS_OF)["items"]]
    assert len({i["path"] for i in a["items"]}) == 6  # without replacement


def test_sample_independent_of_scan_order(tmp_path: Path) -> None:
    m = scan(office(tmp_path))
    shuffled = scan(office(tmp_path))
    shuffled.entries = dict(reversed(list(shuffled.entries.items())))
    assert drill.plan(m, 5, 3, as_of=AS_OF) == drill.plan(shuffled, 5, 3, as_of=AS_OF)


def test_weights_favor_important_files(tmp_path: Path) -> None:
    m = scan(office(tmp_path))
    hits = Counter()
    for seed in range(300):
        for it in drill.plan(m, 3, seed, as_of=AS_OF)["items"]:
            hits["finance" if it["path"].startswith("Finance") else "other"] += 1
    # 3 of 33 files (9%) carry weight 15 against 1: they should fill most of the sample.
    assert hits["finance"] / sum(hits.values()) > 0.5


def test_older_files_weigh_more(tmp_path: Path) -> None:
    root = tmp_path / "t"
    write(root / "old.txt", b"o", T0 - 3 * 365 * 86_400 * 10**9)
    write(root / "new.txt", b"n", T0)
    items = {i["path"]: i for i in drill.plan(scan(root), 2, 0, as_of=datetime.fromtimestamp(T0 / 1e9, UTC))["items"]}
    assert items["old.txt"]["weight"] > items["new.txt"]["weight"]


def test_custom_importance_rules(tmp_path: Path) -> None:
    rules_file = tmp_path / "imp.toml"
    rules_file.write_text('[[rule]]\npattern = "shared/note-07.txt"\nweight = 1000000\n', encoding="utf-8")
    m = scan(office(tmp_path))
    p = drill.plan(m, 1, 0, drill.ImportanceRules.load(rules_file), AS_OF)
    assert p["items"][0]["path"] == "Shared/note-07.txt"


def test_drill_verify_ok_missing_mismatch_truncated_and_flat(tmp_path: Path) -> None:
    src = office(tmp_path)
    m = scan(src)
    p = drill.plan(m, 5, 4, as_of=AS_OF)
    restored = tmp_path / "restored"
    paths = [i["path"] for i in p["items"]]
    for rel in paths:
        dst = restored / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src / rel, dst)
    assert drill.verify(p, restored)["passed"]
    (restored / paths[0]).unlink()
    write(restored / paths[1], b"wrong but long enough to not be truncated" * 50)
    write(restored / paths[2], (src / paths[2]).read_bytes()[:3])
    flat = restored / paths[3]
    flat.rename(restored / Path(paths[3]).name)
    r = drill.verify(p, restored)
    status = {x["path"]: x["status"] for x in r["items"]}
    assert status == {paths[0]: "missing", paths[1]: "mismatch", paths[2]: "truncated", paths[3]: "ok", paths[4]: "ok"}
    assert not r["passed"]


def test_checklist_lists_every_hash(tmp_path: Path) -> None:
    p = drill.plan(scan(office(tmp_path)), 4, 1, as_of=AS_OF)
    text = drill.checklist(p)
    assert all(i["sha256"] in text and i["path"] in text for i in p["items"])
