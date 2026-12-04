"""Rule catalog and the Finding record shared by every check."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}

REF_321 = ("3-2-1 backup rule: three copies, two media types, one offsite "
           "(3-2-1-1-0 adds one offline or immutable copy and zero verify errors)")
REF_CISA = "CISA ransomware guidance: keep offline or immutable, encrypted backups and test restores regularly"
REF_NIST = "NIST SP 800-34 Rev. 1, Contingency Planning Guide (backup, recovery objectives, testing)"


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    summary: str
    fix: str
    refs: tuple[str, ...] = ()
    group: str = "policy"


_R = [
    # Policy: 3-2-1-1-0
    Rule("BA100", "no-destinations", "critical", "The job has no backup destinations.",
         "Add at least two destinations on separate devices, one of them offsite.", (REF_321, REF_NIST)),
    Rule("BA101", "fewer-than-three-copies", "high",
         "Fewer than three copies exist (production plus backups on distinct devices).",
         "Add a backup destination on a device that holds no other copy.", (REF_321,)),
    Rule("BA102", "single-media-type", "medium", "Every copy sits on the same kind of media.",
         "Put one copy on a different media type: cloud object storage, tape or rotated removable disk.", (REF_321,)),
    Rule("BA103", "no-offsite-copy", "high", "No copy is stored offsite or in the cloud.",
         "Send one copy to another building or a cloud region away from the office.", (REF_321, REF_NIST)),
    Rule("BA104", "no-immutable-or-offline-copy", "high",
         "No copy is immutable or offline (the extra 1 in 3-2-1-1-0).",
         "Turn on object lock or WORM retention, or rotate a disk or tape that is unplugged between runs.",
         (REF_321, REF_CISA)),
    Rule("BA105", "verify-errors", "high", "The last verification reported errors (the 0 in 3-2-1-1-0).",
         "Find the cause, re-run the backup and verify until the error count is zero.", (REF_321,)),
    Rule("BA106", "verify-unknown", "medium", "No verification result is recorded for a destination.",
         "Schedule a verify pass after each backup and record its error count.", (REF_321, REF_NIST)),
    Rule("BA107", "never-succeeded", "critical", "A destination has no recorded successful backup.",
         "Check the job log; a destination that never succeeded is not a copy.", (REF_NIST,)),
    # Recovery objectives
    Rule("BA201", "schedule-exceeds-rpo", "high", "The backup interval is longer than the recovery point objective.",
         "Run the job at least as often as the RPO, or agree a longer RPO with the business.", (REF_NIST,)),
    Rule("BA202", "rpo-breached", "critical", "The newest successful backup is older than the RPO right now.",
         "Fix the failing job today; data written since the last success is unprotected.", (REF_NIST,)),
    Rule("BA203", "destination-stale", "medium",
         "One destination stopped receiving backups while others continue.",
         "Check that destination's credentials, space and network path.", (REF_NIST,)),
    Rule("BA204", "rto-exceeded", "high", "The estimated or measured restore time is longer than the RTO.",
         "Keep a faster local copy, restore critical data first, or agree a longer RTO.", (REF_NIST,)),
    Rule("BA205", "rto-unmeasured", "low", "No restore time has been measured, so the RTO is a guess.",
         "Time the next restore drill and record it as estimated_restore_hours.", (REF_NIST,)),
    # Retention
    Rule("BA301", "restore-point-missing", "high",
         "No restore point exists at or before a required point in time.",
         "Add or lengthen a monthly or yearly tier so that point is kept.", (REF_NIST,)),
    Rule("BA302", "restore-point-drift", "medium",
         "A required point in time can only be restored from an older backup.",
         "Keep a monthly tier so month and quarter ends are restorable exactly.", (REF_NIST,)),
    Rule("BA303", "no-retention-policy", "medium", "No retention policy is declared for the job.",
         "Declare daily, weekly, monthly and yearly counts so restore points can be checked.", (REF_NIST,)),
    # Testing
    Rule("BA401", "restore-never-tested", "high", "No restore test has ever been recorded.",
         "Run a restore drill (backup-audit drill plan) and record the date.", (REF_CISA, REF_NIST)),
    Rule("BA402", "restore-test-stale", "medium", "The last restore test is older than the allowed age.",
         "Repeat the restore drill; untested backups often fail when needed.", (REF_CISA, REF_NIST)),
    # Encryption
    Rule("BA501", "unencrypted-offsite", "high", "An offsite or cloud copy is not encrypted.",
         "Encrypt the backup before it leaves the building and keep the key somewhere that survives a disaster.",
         (REF_CISA,)),
    Rule("BA502", "unencrypted-onsite", "low", "An onsite copy is not encrypted.",
         "Encrypt local backups too, especially removable media.", (REF_CISA,)),
    # Single points of failure
    Rule("BA601", "shared-device", "high", "Two destinations live on the same device, so they are one copy.",
         "Move one destination to separate hardware.", (REF_321,)),
    Rule("BA602", "copy-on-source-host", "high", "A destination sits on the same host as the source data.",
         "Store backups on a different machine; losing the host loses both.", (REF_321, REF_NIST)),
    # Ransomware
    Rule("BA701", "ransomware-reachable", "critical",
         "Every destination is writable from the source host and none is offline or immutable.",
         "Make one copy unreachable from the source: object lock, a pull-based backup server, or offline media.",
         (REF_CISA,)),
    # Verify
    Rule("VF001", "missing-file", "high", "A file in the manifest is missing from the copy.",
         "Re-run the backup and check its include and exclude rules.", group="verify"),
    Rule("VF002", "changed-file", "medium", "A file's content differs from the manifest.",
         "Confirm the change was expected; otherwise restore it from an older point.", group="verify"),
    Rule("VF003", "truncated-file", "high", "A file in the copy is shorter than the original.",
         "Check for full disks or interrupted transfers, then re-copy the file.", group="verify"),
    Rule("VF004", "silent-corruption", "critical",
         "Same size and timestamp but a different SHA-256: bit rot or silent corruption.",
         "Replace the copy from a good source and check the storage device's health.", group="verify"),
    Rule("VF005", "extra-file", "low", "The copy holds a file that is not in the manifest.",
         "Usually harmless; check it is not left over from a failed or foreign job.", group="verify"),
    Rule("VF006", "type-changed", "medium", "A path changed type (file versus symlink).",
         "Check whether the backup tool follows or stores symlinks.", group="verify"),
    Rule("VF007", "normalization-mismatch", "medium",
         "The copy stores the name in a different Unicode normalization (NFC versus NFD).",
         "Restore tools may not find the file by its original name; rename it or pin the normalization.",
         group="verify"),
    Rule("VF008", "unreadable", "high", "A file or archive member could not be read.",
         "Check permissions, encryption or media errors on that item.", group="verify"),
    Rule("VF009", "archive-error", "high", "The archive is truncated or corrupt.",
         "Re-create the archive; members after the damage cannot be restored.", group="verify"),
    Rule("VF010", "dangerous-member", "critical",
         "An archive member would write outside the restore folder (zip-slip, absolute path or escaping link).",
         "Do not extract this archive with a naive tool; rebuild it from a trusted source.", group="verify"),
    # Restore hazards found in a manifest or archive listing
    Rule("MH001", "unicode-collision", "medium", "Two paths differ only in Unicode normalization.",
         "Rename one; macOS and many sync tools treat them as the same file.", group="hazard"),
    Rule("MH002", "case-collision", "medium", "Two paths differ only by letter case.",
         "Rename one; Windows and default macOS volumes keep only one of them on restore.", group="hazard"),
    Rule("MH003", "long-path", "low", "A path is long enough to break restores on Windows.",
         "Shorten folder names or restore near the drive root.", group="hazard"),
    Rule("MH004", "windows-invalid-name", "low", "A name is reserved or has characters Windows cannot store.",
         "Rename it before you need to restore to Windows.", group="hazard"),
    Rule("MH005", "symlink-not-followed", "info", "Symlinks were recorded, not followed.",
         "Back up the link targets separately if they matter.", group="hazard"),
    Rule("MH006", "duplicate-member", "medium", "An archive holds the same member name more than once.",
         "Extraction keeps only the last one; rebuild the archive.", group="hazard"),
    Rule("MH007", "special-file", "info", "A device, socket or FIFO was skipped.",
         "These are not data; nothing to do unless the backup tool chokes on them.", group="hazard"),
]
RULES: dict[str, Rule] = {r.id: r for r in _R}


@dataclass
class Finding:
    rule: str
    severity: str
    subject: str
    message: str
    evidence: dict = field(default_factory=dict)

    @property
    def name(self) -> str:
        return RULES[self.rule].name

    @property
    def fix(self) -> str:
        return RULES[self.rule].fix

    def to_dict(self) -> dict:
        r = RULES[self.rule]
        return {"rule": self.rule, "name": r.name, "severity": self.severity, "subject": self.subject,
                "message": self.message, "fix": r.fix, "refs": list(r.refs), "evidence": self.evidence}


def worst(findings: list[Finding]) -> str | None:
    return min((f.severity for f in findings), key=SEV_RANK.__getitem__, default=None)


def at_or_above(findings: list[Finding], threshold: str) -> list[Finding]:
    if threshold == "never":
        return []
    return [f for f in findings if SEV_RANK[f.severity] <= SEV_RANK[threshold]]
