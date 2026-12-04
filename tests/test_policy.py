from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from itertools import product
from pathlib import Path

import pytest

from backup_audit.generate import write_inventory
from backup_audit.inventory import Destination, InventoryError, Job, load_inventory, parse_inventory
from backup_audit.policy import audit, check_job, rule_32110
from backup_audit.retention import Retention

NOW = datetime(2026, 11, 30, 12, tzinfo=UTC)
RECENT = NOW - timedelta(hours=6)


def dest(i: int, **kw) -> Destination:
    base = {"id": f"d{i}", "device": f"dev{i}", "media": "disk", "location": "onsite",
            "last_success": RECENT, "last_verify_errors": 0, "encrypted": True}
    base.update(kw)
    return Destination(**base)


def job(*dests: Destination, **kw) -> Job:
    base = {"id": "j", "name": "Job", "source": "host:/data", "source_host": "host", "schedule_hours": 24,
            "rpo_hours": 24, "rto_hours": 8, "estimated_restore_hours": 2,
            "last_restore_test": NOW.date() - timedelta(days=10),
            "retention": Retention(14, 8, 12, 3), "first_backup": date(2022, 1, 1),
            "destinations": list(dests)}
    base.update(kw)
    return Job(**base)


def rules(j: Job) -> set[str]:
    return {f.rule for f in check_job(j, NOW).findings}


# 3-2-1-1-0 truth table: every combination of the five properties, built from destinations.
@pytest.mark.parametrize(("three", "two", "off", "imm", "zero"), list(product([True, False], repeat=5)))
def test_32110_truth_table(three: bool, two: bool, off: bool, imm: bool, zero: bool) -> None:
    d1 = dest(1, media="tape" if two else "disk", location="offsite" if off else "onsite",
              immutable=imm, last_verify_errors=0 if zero else 2)
    dests = [d1, dest(2)] if three else [d1]
    got = rule_32110(job(*dests))
    assert got == {"three_copies": three, "two_media": two, "one_offsite": off,
                   "one_immutable_or_offline": imm, "zero_errors": zero}
    expected_rules = {r for r, ok in (("BA101", three), ("BA102", two), ("BA103", off), ("BA104", imm),
                                      ("BA105", zero)) if not ok}
    assert expected_rules <= rules(job(*dests))


def test_offline_counts_as_the_extra_one() -> None:
    assert rule_32110(job(dest(1, offline=True)))["one_immutable_or_offline"]


def test_cloud_counts_as_offsite_and_nas_is_disk() -> None:
    c = rule_32110(job(dest(1, media="nas"), dest(2, media="cloud-object", location="cloud")))
    assert c["one_offsite"] and c["two_media"] and c["three_copies"]
    assert not rule_32110(job(dest(1, media="nas"), dest(2, media="ssd")))["two_media"]


def test_same_device_is_one_copy_and_spof() -> None:
    j = job(dest(1, device="nas-01"), dest(2, device="nas-01"))
    assert not rule_32110(j)["three_copies"]
    assert {"BA101", "BA601"} <= rules(j)


def test_copy_on_source_host_does_not_count() -> None:
    j = job(dest(1, device="host"), dest(2))
    assert not rule_32110(j)["three_copies"]
    assert "BA602" in rules(j)


def test_never_succeeded_destination_is_not_a_copy() -> None:
    j = job(dest(1), dest(2, last_success=None))
    assert not rule_32110(j)["three_copies"]
    assert "BA107" in rules(j)


def test_zero_errors_needs_a_recorded_verify() -> None:
    j = job(dest(1, last_verify_errors=None))
    assert not rule_32110(j)["zero_errors"]
    assert "BA106" in rules(j)


def test_ransomware_reach() -> None:
    assert "BA701" in rules(job(dest(1), dest(2)))
    assert "BA701" not in rules(job(dest(1), dest(2, immutable=True)))
    assert "BA701" not in rules(job(dest(1), dest(2, offline=True)))
    assert "BA701" not in rules(job(dest(1), dest(2, writable_from_source=False, offline=True)))


def test_rpo_rules() -> None:
    assert "BA201" in rules(job(dest(1), schedule_hours=24, rpo_hours=4))
    stale = NOW - timedelta(hours=30)
    assert "BA202" in rules(job(dest(1, last_success=stale)))
    lagging = job(dest(1), dest(2, last_success=NOW - timedelta(days=5)))
    assert "BA203" in rules(lagging)
    assert "BA203" not in rules(job(dest(1), dest(2, last_success=NOW - timedelta(days=5), offline=True)))


def test_rto_rules() -> None:
    assert "BA204" in rules(job(dest(1), rto_hours=4, estimated_restore_hours=9))
    assert "BA205" in rules(job(dest(1), estimated_restore_hours=None))


def test_restore_test_staleness_by_importance() -> None:
    old = NOW.date() - timedelta(days=120)
    assert "BA402" not in rules(job(dest(1), last_restore_test=old))
    assert "BA402" in rules(job(dest(1), last_restore_test=old, importance="critical"))
    very_old = check_job(job(dest(1), last_restore_test=NOW.date() - timedelta(days=500)), NOW)
    assert [f.severity for f in very_old.findings if f.rule == "BA402"] == ["high"]
    assert "BA401" in rules(job(dest(1), last_restore_test=None))


def test_encryption_rules() -> None:
    assert "BA501" in rules(job(dest(1, location="cloud", media="cloud-object", encrypted=False)))
    assert "BA502" in rules(job(dest(1, encrypted=None), encrypted=None))
    assert "BA502" not in rules(job(dest(1, encrypted=None), encrypted=True))


def test_retention_findings() -> None:
    assert "BA301" in rules(job(dest(1), retention=Retention(daily=7)))
    drift = job(dest(1), retention=Retention(weekly=8), restore_targets=["30d"])
    assert "BA302" in rules(drift)
    assert "BA303" in rules(job(dest(1), retention=Retention()))


def test_clean_job_scores_100() -> None:
    good = job(dest(1), dest(2, media="cloud-object", location="cloud", immutable=True))
    js = check_job(good, NOW)
    assert js.findings == [] and js.score == 100 and js.grade == "A"


def test_generated_inventory_audit(tmp_path: Path) -> None:
    write_inventory(tmp_path / "inv.toml")
    res = audit(load_inventory(tmp_path / "inv.toml"))
    by = {js.job.id: js for js in res.jobs}
    assert by["fileserver"].score == 100
    assert by["accounting-db"].grade == "F"
    assert {"BA201", "BA202", "BA301", "BA401", "BA601", "BA701"} <= {f.rule for f in by["accounting-db"].findings}
    assert {"BA105", "BA203", "BA501", "BA402"} <= {f.rule for f in by["workstations"].findings}
    assert {"BA301", "BA302"} <= {f.rule for f in by["email-archive"].findings}
    assert res.to_dict()["summary"]["findings"] == len(res.findings)


@pytest.mark.parametrize(
    ("toml_job", "msg"),
    [
        ({"id": "x", "schedule": "daily"}, "missing 'source'"),
        ({"id": "x", "source": "h:/", "schedule": "sometimes"}, "schedule"),
        ({"id": "x", "source": "h:/", "schedule": "daily",
          "destination": [{"id": "d", "device": "n", "media": "floppy", "location": "onsite"}]}, "media"),
        ({"id": "x", "source": "h:/", "schedule": "daily",
          "destination": [{"id": "d", "device": "n", "media": "disk", "location": "moon"}]}, "location"),
    ],
)
def test_inventory_validation(toml_job: dict, msg: str) -> None:
    with pytest.raises(InventoryError, match=msg):
        parse_inventory({"job": [toml_job]})


@pytest.mark.parametrize(
    ("sched", "hours"), [("hourly", 1), ("4h", 4), ("every 2 days", 48), (12, 12), ("weekly", 168)]
)
def test_schedule_parsing(sched: object, hours: float) -> None:
    inv = parse_inventory({"job": [{"id": "x", "source": "h:/", "schedule": sched}]})
    assert inv.jobs[0].schedule_hours == hours
