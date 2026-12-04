"""GFS simulator against hand-computed restore points. Weekday facts used below:
2026-01-01 is a Thursday, so 2025-12-28 and 2025-12-21 are Sundays and 2026-01-03 a Saturday.
2024 is a leap year; 2024-02-25 is a Sunday and 2024-03-02 a Saturday."""

from __future__ import annotations

from datetime import date

import pytest

from backup_audit.retention import Retention, backup_days, check_target, gfs_points, resolve_target

D = date.fromisoformat


def as_map(points):
    return {p.day.isoformat(): p.tiers for p in points}


def test_year_boundary_hand_computed() -> None:
    pts = gfs_points(Retention(daily=3, weekly=2, monthly=2, yearly=1), D("2026-01-03"), D("2025-11-01"))
    assert as_map(pts) == {
        "2025-11-30": ("monthly",),
        "2025-12-21": ("weekly",),
        "2025-12-28": ("weekly",),
        "2025-12-31": ("yearly", "monthly"),
        "2026-01-01": ("daily",),
        "2026-01-02": ("daily",),
        "2026-01-03": ("daily",),
    }


def test_month_boundary_leap_year_hand_computed() -> None:
    pts = gfs_points(Retention(daily=2, weekly=1, monthly=3), D("2024-03-02"), D("2024-01-15"))
    # Only January and February are complete months; February ends on the 29th.
    assert as_map(pts) == {
        "2024-01-31": ("monthly",),
        "2024-02-25": ("weekly",),
        "2024-02-29": ("monthly",),
        "2024-03-01": ("daily",),
        "2024-03-02": ("daily",),
    }


def test_month_end_counts_on_the_day_itself() -> None:
    pts = gfs_points(Retention(monthly=1), D("2026-04-30"), D("2026-04-01"))
    assert as_map(pts) == {"2026-04-30": ("monthly",)}
    assert gfs_points(Retention(monthly=1), D("2026-04-29"), D("2026-04-01")) == []


def test_monthly_tier_drops_oldest_month() -> None:
    pts = gfs_points(Retention(monthly=3), D("2026-06-15"), D("2025-01-01"))
    assert list(as_map(pts)) == ["2026-03-31", "2026-04-30", "2026-05-31"]


def test_yearly_tier_across_several_years() -> None:
    pts = gfs_points(Retention(yearly=2), D("2026-02-01"), D("2022-06-01"))
    assert list(as_map(pts)) == ["2024-12-31", "2025-12-31"]


def test_weekly_schedule_hand_computed() -> None:
    # Weekly runs on Sundays from 2025-12-07; December is the only completed month.
    pts = gfs_points(Retention(daily=2, monthly=1), D("2026-01-20"), D("2025-12-01"), every="weekly")
    assert as_map(pts) == {"2025-12-28": ("monthly",), "2026-01-11": ("daily",), "2026-01-18": ("daily",)}
    assert backup_days(D("2025-12-01"), D("2025-12-31"), "weekly")[0] == D("2025-12-07")


def test_nothing_before_first_backup() -> None:
    assert gfs_points(Retention(7, 4, 12, 3), D("2026-01-01"), D("2026-02-01")) == []


@pytest.mark.parametrize(
    ("spec", "on", "want"),
    [
        ("end-of-last-quarter", "2026-01-03", "2025-12-31"),
        ("end-of-last-quarter", "2026-05-10", "2026-03-31"),
        ("end-of-last-quarter", "2026-07-01", "2026-06-30"),
        ("end-of-last-month", "2024-03-02", "2024-02-29"),
        ("end-of-last-year", "2026-11-30", "2025-12-31"),
        ("30d", "2026-11-30", "2026-10-31"),
        ("2w", "2026-01-03", "2025-12-20"),
        ("1m", "2026-03-31", "2026-02-28"),
        ("1y", "2024-02-29", "2023-02-28"),
        ("2025-07-04", "2026-01-01", "2025-07-04"),
    ],
)
def test_resolve_target(spec: str, on: str, want: str) -> None:
    assert resolve_target(spec, D(on)) == D(want)


def test_resolve_target_rejects_nonsense() -> None:
    with pytest.raises(ValueError):
        resolve_target("whenever", D("2026-01-01"))


def test_check_target_statuses() -> None:
    on = D("2026-01-03")
    pts = gfs_points(Retention(daily=3, weekly=2, monthly=2, yearly=1), on, D("2025-11-01"))
    assert check_target(pts, "end-of-last-quarter", on)["status"] == "exact"
    drift = check_target(pts, "2025-12-15", on)
    assert (drift["status"], drift["point"], drift["gap_days"]) == ("drift", "2025-11-30", 15)
    assert check_target(pts, "2025-10-15", on)["status"] == "missing"
