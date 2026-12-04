"""Scan observations stay separate from local assessments."""

from dataclasses import dataclass, field
from datetime import date

SEVERITIES = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Informational"}


@dataclass(frozen=True)
class PackageIssue:
    installed: str
    required: str


@dataclass(frozen=True)
class Host:
    key: str
    name: str
    aliases: tuple[str, ...]
    operating_system: str
    groups: tuple[str, ...] = ()
    credentialed: str = "unknown"
    scan_date: date | None = None
    scan_date_utc: bool = False


@dataclass(frozen=True)
class Finding:
    host_key: str
    plugin_id: int
    name: str
    severity: int
    risk_factor: str
    cves: tuple[str, ...]
    links: tuple[str, ...]
    synopsis: str
    solution: str
    packages: tuple[PackageIssue, ...]
    output: str
    port: str
    protocol: str
    service: str
    packages_complete: bool = True


@dataclass
class Scan:
    source: str
    report_names: list[str] = field(default_factory=list)
    hosts: dict[str, Host] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


# Each package/CVE combination must be covered before its finding is cleared.
# None represents a finding with no extracted RPM or no listed CVE.
CoverageKey = tuple[PackageIssue | None, str | None]


@dataclass(frozen=True)
class Assessment:
    finding: Finding
    coverage: dict[CoverageKey, tuple[str, ...]]

    def status(self, package: PackageIssue | None = None) -> str:
        if self.finding.severity == 0:
            return "informational"
        entries = [ids for (p, _), ids in self.coverage.items() if package is None or p == package]
        if entries and all(entries):
            return "false_positive"
        if any(entries):
            return "partial"
        return "open"

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return tuple(sorted({rule for ids in self.coverage.values() for rule in ids}))
