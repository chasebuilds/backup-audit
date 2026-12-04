"""Load the TOML inventory of backup jobs. Everything here is self-reported by the operator."""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

from .retention import Retention

MEDIA = {"disk", "nas", "tape", "cloud-object", "removable", "optical", "ssd"}
LOCATIONS = {"onsite", "offsite", "cloud"}
OFFSITE = {"offsite", "cloud"}
_SCHEDULE_NAMES = {"hourly": 1.0, "daily": 24.0, "weekly": 168.0, "monthly": 720.0}
_SCHEDULE_RE = re.compile(r"^(?:every\s+)?(\d+(?:\.\d+)?)\s*(h|hours?|d|days?)$")


class InventoryError(ValueError):
    pass


@dataclass
class Destination:
    id: str
    device: str
    media: str
    location: str
    immutable: bool = False
    offline: bool = False
    writable_from_source: bool = True
    encrypted: bool | None = None
    last_success: datetime | None = None
    last_verify_errors: int | None = None


@dataclass
class Job:
    id: str
    name: str
    source: str
    source_host: str
    schedule_hours: float
    source_media: str = "disk"
    importance: str = "normal"
    rpo_hours: float | None = None
    rto_hours: float | None = None
    estimated_restore_hours: float | None = None
    encrypted: bool | None = None
    last_restore_test: date | None = None
    retention: Retention = field(default_factory=Retention)
    first_backup: date | None = None
    restore_targets: list[str] = field(default_factory=list)
    destinations: list[Destination] = field(default_factory=list)

    @property
    def every(self) -> str:
        return "weekly" if self.schedule_hours >= 168 else "daily"


@dataclass
class Inventory:
    org: str
    as_of: datetime
    jobs: list[Job]
    source_file: str = "inventory.toml"


def parse_schedule(v: object, where: str) -> float:
    if isinstance(v, int | float) and not isinstance(v, bool) and v > 0:
        return float(v)
    if isinstance(v, str):
        s = v.strip().lower()
        if s in _SCHEDULE_NAMES:
            return _SCHEDULE_NAMES[s]
        if m := _SCHEDULE_RE.match(s):
            n = float(m[1])
            return n * 24 if m[2].startswith("d") else n
    raise InventoryError(f"{where}: schedule {v!r} is not hourly/daily/weekly/monthly, '4h', '2d' or a number of hours")


def to_datetime(v: object, where: str) -> datetime | None:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=UTC)
    if isinstance(v, date):
        return datetime(v.year, v.month, v.day, tzinfo=UTC)
    if isinstance(v, str):
        try:
            return to_datetime(datetime.fromisoformat(v), where)
        except ValueError:
            pass
    raise InventoryError(f"{where}: {v!r} is not a date or datetime")


def to_date(v: object, where: str) -> date | None:
    dt = to_datetime(v, where)
    return dt.date() if dt else None


def _opt_bool(v: object, where: str) -> bool | None:
    if v is None or isinstance(v, bool):
        return v
    raise InventoryError(f"{where}: expected true or false, got {v!r}")


def _dest(d: dict, where: str) -> Destination:
    for key in ("id", "device", "media", "location"):
        if key not in d:
            raise InventoryError(f"{where}: missing '{key}'")
    media, loc = str(d["media"]).lower(), str(d["location"]).lower()
    if media not in MEDIA:
        raise InventoryError(f"{where}: media {media!r} not in {sorted(MEDIA)}")
    if loc not in LOCATIONS:
        raise InventoryError(f"{where}: location {loc!r} not in {sorted(LOCATIONS)}")
    errs = d.get("last_verify_errors")
    return Destination(
        id=str(d["id"]), device=str(d["device"]), media=media, location=loc,
        immutable=bool(d.get("immutable", False)), offline=bool(d.get("offline", False)),
        writable_from_source=bool(d.get("writable_from_source", True)),
        encrypted=_opt_bool(d.get("encrypted"), where),
        last_success=to_datetime(d.get("last_success"), where),
        last_verify_errors=None if errs is None else int(errs),
    )


def _job(j: dict, i: int) -> Job:
    jid = str(j.get("id") or f"job{i + 1}")
    where = f"job '{jid}'"
    for key in ("source", "schedule"):
        if key not in j:
            raise InventoryError(f"{where}: missing '{key}'")
    r = j.get("retention") or {}
    ret = Retention(int(r.get("daily", 0)), int(r.get("weekly", 0)), int(r.get("monthly", 0)),
                    int(r.get("yearly", 0)), int(r.get("weekly_day", 6)))
    dests = j.get("destination", [])
    if isinstance(dests, dict):
        dests = [dests]
    return Job(
        id=jid, name=str(j.get("name", jid)), source=str(j["source"]),
        source_host=str(j.get("source_host", str(j["source"]).split(":")[0])),
        schedule_hours=parse_schedule(j["schedule"], where),
        source_media=str(j.get("source_media", "disk")).lower(),
        importance=str(j.get("importance", "normal")).lower(),
        rpo_hours=j.get("rpo_hours"), rto_hours=j.get("rto_hours"),
        estimated_restore_hours=j.get("estimated_restore_hours"),
        encrypted=_opt_bool(j.get("encrypted"), where),
        last_restore_test=to_date(j.get("last_restore_test"), where),
        retention=ret, first_backup=to_date(j.get("first_backup"), where),
        restore_targets=[str(t) for t in j.get("restore_targets", [])],
        destinations=[_dest(d, f"{where} destination {k + 1}") for k, d in enumerate(dests)],
    )


def load_inventory(path: str | os.PathLike[str], as_of: datetime | None = None) -> Inventory:
    p = Path(path)
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise InventoryError(f"{p.name}: {exc}") from None
    return parse_inventory(data, as_of, p.name)


def parse_inventory(data: dict, as_of: datetime | None = None, source_file: str = "inventory.toml") -> Inventory:
    org = data.get("org", {})
    when = as_of or to_datetime(org.get("as_of") or data.get("as_of"), "as_of") or datetime.now(UTC)
    jobs = [_job(j, i) for i, j in enumerate(data.get("job", []))]
    ids = [j.id for j in jobs]
    if len(ids) != len(set(ids)):
        raise InventoryError("job ids must be unique")
    return Inventory(str(org.get("name", "")), when, jobs, source_file)
