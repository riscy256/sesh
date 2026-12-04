"""Count different reporting units explicitly and estimate RPM remediation coverage."""

from collections import defaultdict

from .models import Assessment, PackageIssue


def rpm_name(installed: str) -> str:
    """Collapse name-version-release strings across installed builds and hosts."""
    parts = installed.rsplit("-", 2)
    return parts[0] if len(parts) == 3 and all(parts) else installed


def update_recommended(assessment: Assessment, package: PackageIssue) -> bool:
    return (assessment.finding.severity > 0 and has_rpm_update(package)
            and any(not ids for (p, _), ids in assessment.coverage.items() if p == package))


def has_rpm_update(package: PackageIssue | None) -> bool:
    if package is None:
        return False
    target = package.required.strip()
    return (target.casefold().rstrip(".") not in {
        "", "n/a", "none", "unknown", "unavailable", "not available", "unpatched",
        "no fix", "no fix available", "no patch available", "no update available",
    } and target != package.installed.strip())


def awaiting_rpm_fix(assessment: Assessment) -> bool:
    """At least one active component lacks a scanner-provided RPM update target."""
    return assessment.finding.severity > 0 and any(
        not ids and not has_rpm_update(package)
        for (package, _), ids in assessment.coverage.items())


def percentage(numerator: int, denominator: int) -> str:
    if not denominator:
        return "N/A (0/0)"
    return f"{100 * numerator / denominator:.1f}% ({numerator}/{denominator})"


class Rollups:
    """A finding is one original ReportItem; a CVE appearance is one finding/CVE pair.

    Full remediation means every remaining component has a different RPM target.
    Plugin and CVE rollups require coverage across ALL their active occurrences,
    so an update for one host or one plugin cannot clear the same ID elsewhere.
    """

    def __init__(self, assessments: list[Assessment]):
        self.plugin_ids: set[int] = set()
        self.cve_ids: set[str] = set()
        self.host_cves: set[tuple[str, str]] = set()
        self.finding_count = 0
        self.cve_appearances = 0
        self.recommended_rpms: set[str] = set()
        self.awaiting_rpm_plugin_ids: set[int] = set()
        self.active_finding_count = 0
        self.rpm_finding_count = 0
        plugin_coverage: dict[int, list[bool]] = defaultdict(list)
        cve_coverage: dict[str, list[bool]] = defaultdict(list)
        host_cve_coverage: dict[tuple[str, str], list[bool]] = defaultdict(list)
        self.active_cve_appearances = 0
        self.rpm_cve_appearances = 0
        for assessment in assessments:
            finding = assessment.finding
            if finding.severity == 0:
                continue
            self.finding_count += 1
            self.plugin_ids.add(finding.plugin_id)
            cves = set(finding.cves)
            self.cve_ids.update(cves)
            self.cve_appearances += len(cves)
            self.host_cves.update((finding.host_key, cve) for cve in cves)
            unresolved = [(package, cve) for (package, cve), ids in assessment.coverage.items() if not ids]
            if not unresolved:
                continue
            self.active_finding_count += 1
            fixable = [has_rpm_update(package) for package, _ in unresolved]
            fully_fixable = all(fixable)
            if not fully_fixable:
                self.awaiting_rpm_plugin_ids.add(finding.plugin_id)
            self.rpm_finding_count += int(fully_fixable)
            plugin_coverage[finding.plugin_id].append(fully_fixable)
            for package in finding.packages:
                if update_recommended(assessment, package):
                    self.recommended_rpms.add(rpm_name(package.installed))
            for cve in {cve for _, cve in unresolved if cve is not None}:
                cve_fixable = all(ok for (_, component_cve), ok in zip(unresolved, fixable) if component_cve == cve)
                cve_coverage[cve].append(cve_fixable)
                host_cve_coverage[(finding.host_key, cve)].append(cve_fixable)
                self.active_cve_appearances += 1
                self.rpm_cve_appearances += int(cve_fixable)
        self.active_plugin_ids = set(plugin_coverage)
        self.active_cve_ids = set(cve_coverage)
        self.rpm_plugin_ids = {pid for pid, coverage in plugin_coverage.items() if all(coverage)}
        self.partial_rpm_plugin_ids = {pid for pid, coverage in plugin_coverage.items() if any(coverage) and not all(coverage)}
        self.rpm_cve_ids = {cve for cve, coverage in cve_coverage.items() if all(coverage)}
        self.partial_rpm_cve_ids = {cve for cve, coverage in cve_coverage.items() if any(coverage) and not all(coverage)}
        self.active_host_cves = set(host_cve_coverage)
        self.rpm_host_cves = {key for key, coverage in host_cve_coverage.items() if all(coverage)}

    def observed_rows(self) -> list[tuple[str, str]]:
        return [
            ("Unique vulnerability plugin IDs", str(len(self.plugin_ids))),
            ("Unique CVE IDs", str(len(self.cve_ids))),
            ("Vulnerability finding instances (ReportItems)", str(self.finding_count)),
            ("Distinct host/CVE pairs", str(len(self.host_cves))),
            ("CVE appearances across findings (finding/CVE pairs)", str(self.cve_appearances)),
        ]

    def remediation_rows(self) -> list[tuple[str, str]]:
        return [
            ("Unique RPM packages recommended for update", str(len(self.recommended_rpms))),
            ("Active unique plugin IDs", str(len(self.active_plugin_ids))),
            ("Awaiting RPM Fix (unique plugin IDs)", str(len(self.awaiting_rpm_plugin_ids))),
            ("Active unique CVE IDs", str(len(self.active_cve_ids))),
            ("Active vulnerability finding instances", str(self.active_finding_count)),
            ("Unique plugin IDs potentially resolved by RPM updates", str(len(self.rpm_plugin_ids))),
            ("Unique CVE IDs potentially resolved by RPM updates", str(len(self.rpm_cve_ids))),
            ("Finding instances potentially remediated by RPM updates", str(self.rpm_finding_count)),
            ("Unique plugin IDs with only partial RPM coverage", str(len(self.partial_rpm_plugin_ids))),
            ("Unique CVE IDs with only partial RPM coverage", str(len(self.partial_rpm_cve_ids))),
            ("Potential RPM coverage of active plugin IDs", percentage(len(self.rpm_plugin_ids), len(self.active_plugin_ids))),
            ("Potential RPM coverage of active CVE IDs", percentage(len(self.rpm_cve_ids), len(self.active_cve_ids))),
            ("Potential RPM coverage of active finding instances", percentage(self.rpm_finding_count, self.active_finding_count)),
            ("Potential RPM coverage of active host/CVE pairs", percentage(len(self.rpm_host_cves), len(self.active_host_cves))),
            ("Potential RPM coverage of active CVE appearances", percentage(self.rpm_cve_appearances, self.active_cve_appearances)),
        ]


COUNT_NOTE = ("Counts below cover severity 1-4 only. Unique plugin IDs, unique CVE IDs, "
              "host/CVE pairs, and finding/CVE appearances are different units; appearances "
              "repeat a CVE when several findings report it. Findings without CVEs still count as findings.")
REMEDIATION_NOTE = ("RPM counts deduplicate package names across versions and hosts. Potential coverage "
                    "uses active findings after documented false positives. An ID is fully covered only "
                    "when all its remaining occurrences have RPM update requirements. These are scanner-based "
                    "estimates, not verified fixes; multiple packages may be needed. Percentages show their denominators. "
                    "Awaiting RPM Fix counts active plugin IDs with at least one unresolved component lacking "
                    "an RPM update target in the scan, including missing or incomplete RPM evidence. "
                    "It is a subset of active plugins and describes scan evidence, not a live vendor availability check.")
