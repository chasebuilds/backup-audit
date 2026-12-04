"""Grandfather-father-son (GFS) retention simulator.

Model (one backup per run day, taken at end of day):
- daily (son): the newest `daily` backups.
- weekly (father): backups taken on `weekly_day` (0=Monday ... 6=Sunday); the newest `weekly` of them.
- monthly (grandfather): the last backup of each *completed* calendar month; the newest `monthly`.
- yearly: the last backup of each completed calendar year; the newest `yearly`.
A backup is kept if any tier keeps it. Nothing exists before `first` (the first backup ever taken).
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, timedelta

TIERS = ("yearly", "monthly", "weekly", "daily")


@dataclass(frozen=True)
class Retention:
    daily: int = 0
    weekly: int = 0
    monthly: int = 0
    yearly: int = 0
    weekly_day: int = 6

    def is_empty(self) -> bool:
        return not (self.daily or self.weekly or self.monthly or self.yearly)

    def label(self) -> str:
        return f"{self.daily}d/{self.weekly}w/{self.monthly}m/{self.yearly}y"


@dataclass(frozen=True)
class RestorePoint:
    day: date
    tiers: tuple[str, ...]

    def to_dict(self) -> dict:
        return {"date": self.day.isoformat(), "tiers": list(self.tiers)}


def month_end(d: date) -> date:
    nxt = date(d.year + 1, 1, 1) if d.month == 12 else date(d.year, d.month + 1, 1)
    return nxt - timedelta(days=1)


def backup_days(first: date, on: date, every: str = "daily", weekly_day: int = 6) -> list[date]:
    out, d = [], first
    while d <= on:
        if every == "daily" or d.weekday() == weekly_day:
            out.append(d)
        d += timedelta(days=1)
    return out


def gfs_points(ret: Retention, on: date, first: date, every: str = "daily") -> list[RestorePoint]:
    """Restore points that exist at the end of day `on`."""
    days = backup_days(first, on, every, ret.weekly_day)
    tags: dict[date, set[str]] = defaultdict(set)

    def keep(seq: list[date], n: int, tier: str) -> None:
        for d in seq[-n:] if n > 0 else []:
            tags[d].add(tier)

    keep(days, ret.daily, "daily")
    keep([d for d in days if d.weekday() == ret.weekly_day], ret.weekly, "weekly")
    months: dict[tuple[int, int], date] = {}
    years: dict[int, date] = {}
    for d in days:
        if month_end(d) <= on:
            months[d.year, d.month] = d
        if date(d.year, 12, 31) <= on:
            years[d.year] = d
    keep(sorted(months.values()), ret.monthly, "monthly")
    keep(sorted(years.values()), ret.yearly, "yearly")
    return [RestorePoint(d, tuple(t for t in TIERS if t in tags[d])) for d in sorted(tags)]


_REL = re.compile(r"^(\d+)\s*([dwmy])$")


def resolve_target(spec: str, on: date) -> date:
    """Turn 'end-of-last-quarter', 'end-of-last-month', 'end-of-last-year', '30d', '6m', '1y'
    or an ISO date into a calendar date, relative to `on`."""
    s = spec.strip().lower()
    if s == "end-of-last-month":
        return date(on.year, on.month, 1) - timedelta(days=1)
    if s == "end-of-last-quarter":
        return date(on.year, 3 * ((on.month - 1) // 3) + 1, 1) - timedelta(days=1)
    if s == "end-of-last-year":
        return date(on.year, 1, 1) - timedelta(days=1)
    if m := _REL.match(s):
        n, unit = int(m[1]), m[2]
        if unit == "d":
            return on - timedelta(days=n)
        if unit == "w":
            return on - timedelta(weeks=n)
        if unit == "y":
            return _shift_months(on, -12 * n)
        return _shift_months(on, -n)
    try:
        return date.fromisoformat(s)
    except ValueError:
        raise ValueError(f"unknown restore target {spec!r}") from None


def _shift_months(d: date, months: int) -> date:
    y, m = divmod(d.year * 12 + d.month - 1 + months, 12)
    first = date(y, m + 1, 1)
    return first.replace(day=min(d.day, month_end(first).day))


def check_target(points: list[RestorePoint], spec: str, on: date) -> dict:
    """Is the end of day `target` restorable? exact = a point on that day; drift = only an
    older point exists (gap_days older); missing = nothing at or before the target."""
    target = resolve_target(spec, on)
    older = [p for p in points if p.day <= target]
    if not older:
        return {"target": spec, "date": target.isoformat(), "status": "missing", "point": None, "gap_days": None}
    p = older[-1]
    gap = (target - p.day).days
    return {"target": spec, "date": target.isoformat(), "status": "exact" if gap == 0 else "drift",
            "point": p.day.isoformat(), "gap_days": gap}
