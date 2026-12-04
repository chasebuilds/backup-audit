"""Policy audit: 3-2-1-1-0, RPO/RTO, retention, restore tests, encryption, SPOF and ransomware reach."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .findings import RULES, SEV_RANK, Finding
from .inventory import OFFSITE, Destination, Inventory, Job
from .retention import RestorePoint, check_target, gfs_points

MEDIA_CLASS = {"disk": "disk", "nas": "disk", "ssd": "disk", "removable": "removable", "tape": "tape",
               "cloud-object": "cloud-object", "optical": "optical"}
PENALTY = {"critical": 35, "high": 15, "medium": 6, "low": 2, "info": 0}
DEFAULT_TARGETS = ["end-of-last-month", "end-of-last-quarter"]
RESTORE_TEST_MAX_DAYS = {"critical": 90}
RESTORE_TEST_DEFAULT_DAYS = 180


def grade(score: int) -> str:
    return next(g for floor, g in ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")) if score >= floor)


@dataclass
class JobScore:
    job: Job
    score: int
    grade: str
    checks: dict[str, bool | None]
    findings: list[Finding]
    points: list[RestorePoint] = field(default_factory=list)
    targets: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        j = self.job
        return {
            "id": j.id, "name": j.name, "importance": j.importance, "score": self.score, "grade": self.grade,
            "checks": self.checks, "retention": j.retention.label(), "schedule_hours": j.schedule_hours,
            "rpo_hours": j.rpo_hours, "rto_hours": j.rto_hours,
            "destinations": [{"id": d.id, "device": d.device, "media": d.media, "location": d.location,
                              "immutable": d.immutable, "offline": d.offline} for d in j.destinations],
            "findings": [f.to_dict() for f in self.findings],
            "restore_points": [p.to_dict() for p in self.points], "targets": self.targets,
        }


@dataclass
class AuditResult:
    inventory: str
    org: str
    as_of: datetime
    jobs: list[JobScore]

    @property
    def findings(self) -> list[Finding]:
        return [f for js in self.jobs for f in js.findings]

    def to_dict(self) -> dict:
        counts = defaultdict(int)
        for f in self.findings:
            counts[f.severity] += 1
        return {"inventory": self.inventory, "org": self.org, "as_of": self.as_of.isoformat(),
                "summary": {"jobs": len(self.jobs), "findings": len(self.findings), "by_severity": dict(counts)},
                "jobs": [js.to_dict() for js in self.jobs]}


def _usable(job: Job) -> list[Destination]:
    return [d for d in job.destinations if d.last_success is not None]


def rule_32110(job: Job) -> dict[str, bool]:
    """3-2-1-1-0 as booleans. Copies count production plus distinct backup devices that are not the
    source host and have succeeded at least once; media counts production media too."""
    good = _usable(job)
    devices = {d.device for d in good if d.device != job.source_host}
    media = {MEDIA_CLASS.get(job.source_media, job.source_media)} | {MEDIA_CLASS[d.media] for d in good}
    return {
        "three_copies": 1 + len(devices) >= 3,
        "two_media": len(media) >= 2,
        "one_offsite": any(d.location in OFFSITE for d in good),
        "one_immutable_or_offline": any(d.immutable or d.offline for d in good),
        "zero_errors": bool(good) and all(d.last_verify_errors == 0 for d in good),
    }


def _hours(td: timedelta) -> float:
    return td.total_seconds() / 3600


def check_job(job: Job, as_of: datetime) -> JobScore:
    out: list[Finding] = []

    def add(rule: str, msg: str, severity: str | None = None, **ev) -> None:
        out.append(Finding(rule, severity or RULES[rule].severity, job.id, msg, ev))

    dests = job.destinations
    good = _usable(job)
    c = rule_32110(job)
    if not dests:
        add("BA100", f"'{job.name}' lists no destinations, so nothing protects {job.source}.")
    for d in dests:
        if d.last_success is None:
            add("BA107", f"Destination '{d.id}' on {d.device} has never recorded a successful backup.", dest=d.id)
    if dests:
        if not c["three_copies"]:
            n = 1 + len({d.device for d in good if d.device != job.source_host})
            add("BA101", f"Only {n} copy(ies) counting production; 3-2-1 needs 3 on separate devices.", copies=n)
        if not c["two_media"]:
            add("BA102", "Production and every backup use the same media type, so one failure mode hits all.")
        if not c["one_offsite"]:
            add("BA103", "Every copy is onsite; fire, flood or theft at the office takes all of them.")
        if not c["one_immutable_or_offline"]:
            add("BA104", "No copy is immutable or offline, so anything that can delete production can delete backups.")
        for d in good:
            if d.last_verify_errors is None:
                add("BA106", f"Destination '{d.id}' has no recorded verify result.", dest=d.id)
            elif d.last_verify_errors > 0:
                add("BA105", f"Destination '{d.id}' reported {d.last_verify_errors} error(s) on its last verify.",
                    dest=d.id, errors=d.last_verify_errors)

    # Recovery point and time objectives
    if job.rpo_hours is not None:
        if job.schedule_hours > job.rpo_hours:
            add("BA201", f"Runs every {job.schedule_hours:g}h but the RPO is {job.rpo_hours:g}h; worst-case "
                         f"loss is {job.schedule_hours:g}h of work.", schedule_hours=job.schedule_hours)
        latest = max((d.last_success for d in good), default=None)
        if latest is not None:
            age = _hours(as_of - latest)
            if age > job.rpo_hours:
                add("BA202", f"Newest good backup is {age:.0f}h old against a {job.rpo_hours:g}h RPO.",
                    age_hours=round(age, 1))
            limit = max(2 * job.schedule_hours, job.rpo_hours)
            for d in good:
                lag = _hours(latest - d.last_success)
                if lag > limit and not d.offline:
                    add("BA203", f"Destination '{d.id}' is {lag / 24:.1f} days behind the newest copy; it stopped "
                                 "while others kept running.", dest=d.id, behind_hours=round(lag, 1))
    if job.rto_hours is not None:
        if job.estimated_restore_hours is None:
            add("BA205", f"RTO is {job.rto_hours:g}h but no restore has been timed.")
        elif job.estimated_restore_hours > job.rto_hours:
            add("BA204", f"Restore takes about {job.estimated_restore_hours:g}h; the RTO is {job.rto_hours:g}h.",
                estimate_hours=job.estimated_restore_hours)

    # Retention
    on = as_of.date()
    points: list[RestorePoint] = []
    targets: list[dict] = []
    if job.retention.is_empty():
        add("BA303", "No retention counts declared, so restorable points in time cannot be checked.")
    else:
        first = job.first_backup or (on - timedelta(days=3 * 366))
        points = gfs_points(job.retention, on, first, job.every)
        for spec in job.restore_targets or DEFAULT_TARGETS:
            t = check_target(points, spec, on)
            targets.append(t)
            if t["status"] == "missing":
                add("BA301", f"'{spec}' ({t['date']}) is not restorable: no backup is kept at or before it "
                             f"under {job.retention.label()}.", target=spec, date=t["date"])
            elif t["status"] == "drift":
                add("BA302", f"'{spec}' ({t['date']}) only restores from {t['point']}, {t['gap_days']} day(s) "
                             "earlier.", target=spec, date=t["date"], point=t["point"])

    # Restore tests
    limit_days = RESTORE_TEST_MAX_DAYS.get(job.importance, RESTORE_TEST_DEFAULT_DAYS)
    if job.last_restore_test is None:
        add("BA401", "No restore test on record; the backups are unproven.")
    else:
        age_days = (on - job.last_restore_test).days
        if age_days > limit_days:
            add("BA402", f"Last restore test was {age_days} days ago; the limit for {job.importance} jobs is "
                         f"{limit_days}.", "high" if age_days > 2 * limit_days else None, age_days=age_days)

    # Encryption
    for d in dests:
        enc = d.encrypted if d.encrypted is not None else job.encrypted
        if not enc:
            word = "is not encrypted" if enc is False else "does not declare encryption"
            if d.location in OFFSITE:
                add("BA501", f"{d.location.title()} destination '{d.id}' {word}.", dest=d.id)
            else:
                add("BA502", f"Onsite destination '{d.id}' {word}.", dest=d.id)

    # Single points of failure
    by_device: dict[str, list[str]] = defaultdict(list)
    for d in dests:
        by_device[d.device].append(d.id)
    for device, ids in by_device.items():
        if len(ids) > 1:
            add("BA601", f"Destinations {', '.join(ids)} all live on {device}; losing it loses every one of them.",
                device=device, destinations=ids)
        if device == job.source_host:
            add("BA602", f"Destination(s) {', '.join(ids)} sit on the source host {device}.", device=device)

    # Ransomware reach
    if dests and all(d.writable_from_source and not d.offline and not d.immutable for d in dests):
        add("BA701", f"Every destination is writable from {job.source_host} and none is offline or immutable; "
                     "ransomware on that host can encrypt or delete all backups.")

    out.sort(key=lambda f: (SEV_RANK[f.severity], f.rule))
    score = max(0, 100 - sum(PENALTY[f.severity] for f in out))
    checks: dict[str, bool | None] = dict(c)
    checks["rpo_met"] = None if job.rpo_hours is None else not any(f.rule in ("BA201", "BA202") for f in out)
    checks["rto_met"] = None if job.rto_hours is None else not any(f.rule in ("BA204", "BA205") for f in out)
    checks["retention_ok"] = not any(f.rule.startswith("BA3") for f in out)
    checks["restore_tested"] = not any(f.rule.startswith("BA4") for f in out)
    checks["encrypted"] = not any(f.rule.startswith("BA5") for f in out)
    return JobScore(job, score, grade(score), checks, out, points, targets)


def audit(inv: Inventory) -> AuditResult:
    return AuditResult(inv.source_file, inv.org, inv.as_of, [check_job(j, inv.as_of) for j in inv.jobs])
