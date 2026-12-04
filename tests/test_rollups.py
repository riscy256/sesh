"""Rollup units must remain distinct across hosts, plugins, CVEs, and packages."""

from datetime import date
import unittest

from sesh_report.adjudication import assess
from sesh_report.models import Assessment, Finding, Host, PackageIssue, Scan
from sesh_report.reports import ReportData, render_html, render_rpms, render_vulnerabilities
from sesh_report.rollups import Rollups, percentage, awaiting_rpm_fix, update_recommended

PACKAGE = PackageIssue("example-agent-1.0-4.el10", "example-agent-1.1-1.el10")


def finding(host="compute-01", plugin=900001, cves=("CVE-2020-0001",), packages=(PACKAGE,), severity=3, complete=True):
    return Finding(host, plugin, "Example finding", severity, "High", cves, (), "", "", packages, "", "0", "tcp", "general", complete)


def assess_findings(findings, rules=None):
    scan = Scan("synthetic.xml", ["Synthetic scan"])
    scan.findings = findings
    scan.hosts = {f.host_key: Host(f.host_key, f.host_key, (f.host_key,), "Example Linux") for f in findings}
    assessments, _ = assess(scan, rules or [])
    return scan, assessments


class RollupTests(unittest.TestCase):
    def test_one_rpm_ten_plugins_one_hundred_hosts_counts_one_update(self):
        findings = [finding(f"compute-{host}", 900000 + plugin, (f"CVE-2020-{plugin:04}",))
                    for host in range(100) for plugin in range(10)]
        _, assessments = assess_findings(findings)
        rollups = Rollups(assessments)
        self.assertEqual(len(rollups.recommended_rpms), 1)
        self.assertEqual(len(rollups.rpm_plugin_ids), 10)
        self.assertEqual(len(rollups.rpm_cve_ids), 10)
        self.assertEqual(rollups.rpm_finding_count, 1000)

    def test_same_cve_in_two_plugins_on_two_hosts_has_three_different_counts(self):
        findings = [finding(host, plugin) for host in ("compute-01", "compute-02") for plugin in (900001, 900002)]
        _, assessments = assess_findings(findings)
        rollups = Rollups(assessments)
        self.assertEqual(len(rollups.plugin_ids), 2)
        self.assertEqual(len(rollups.cve_ids), 1)
        self.assertEqual(len(rollups.host_cves), 2)
        self.assertEqual(rollups.cve_appearances, 4)
        self.assertEqual(rollups.finding_count, 4)

    def test_installed_versions_and_multiple_targets_do_not_inflate_rpm_names(self):
        findings = [finding(), finding("compute-02", packages=(PackageIssue("example-agent-0.9-1.el10", PACKAGE.required),)),
                    finding("compute-03", packages=(PackageIssue(PACKAGE.installed, "example-agent-1.2-1.el10"),))]
        _, assessments = assess_findings(findings)
        self.assertEqual(Rollups(assessments).recommended_rpms, {"example-agent"})

    def test_multi_package_finding_counts_once_for_remediation(self):
        other = PackageIssue("example-library-1-1", "example-library-2-1")
        _, assessments = assess_findings([finding(packages=(PACKAGE, other))])
        rollups = Rollups(assessments)
        self.assertEqual(len(rollups.recommended_rpms), 2)
        self.assertEqual(rollups.rpm_finding_count, 1)
        self.assertEqual(len(rollups.rpm_cve_ids), 1)

    def test_false_positives_and_information_are_excluded_from_active_denominators(self):
        findings = [finding(), finding("compute-02"), finding("compute-03", plugin=900002, severity=0)]
        rule = {"id": "documented-fix", "plugin_ids": [900001], "hosts": ["compute-01"], "covers_entire_finding": True}
        _, assessments = assess_findings(findings, [rule])
        rollups = Rollups(assessments)
        self.assertEqual(rollups.finding_count, 2)
        self.assertEqual(rollups.active_finding_count, 1)
        self.assertEqual(rollups.rpm_finding_count, 1)
        self.assertEqual(len(rollups.active_host_cves), 1)
        _, assessments = assess_findings([finding()], [rule])
        self.assertEqual(Rollups(assessments).recommended_rpms, set())

    def test_shared_cve_is_not_fully_resolved_if_another_plugin_has_no_rpm_fix(self):
        _, assessments = assess_findings([finding(), finding(plugin=900002, packages=())])
        rollups = Rollups(assessments)
        self.assertEqual(rollups.rpm_plugin_ids, {900001})
        self.assertEqual(rollups.rpm_cve_ids, set())
        self.assertEqual(rollups.partial_rpm_cve_ids, {"CVE-2020-0001"})
        self.assertEqual(rollups.rpm_host_cves, set())
        self.assertEqual(rollups.rpm_cve_appearances, 1)

    def test_plugin_with_only_some_fixable_hosts_is_partial(self):
        _, assessments = assess_findings([finding(), finding("compute-02", packages=())])
        rollups = Rollups(assessments)
        self.assertEqual(rollups.rpm_plugin_ids, set())
        self.assertEqual(rollups.partial_rpm_plugin_ids, {900001})
        self.assertEqual(rollups.rpm_finding_count, 1)

    def test_incomplete_or_unchanged_rpm_requirements_do_not_claim_full_remediation(self):
        unchanged = PackageIssue(PACKAGE.installed, PACKAGE.installed)
        _, assessments = assess_findings([finding(complete=False), finding("compute-02", packages=(unchanged,))])
        rollups = Rollups(assessments)
        self.assertEqual(rollups.rpm_finding_count, 0)
        self.assertEqual(rollups.rpm_cve_ids, set())

    def test_cve_coverage_is_evaluated_independently_of_other_cves(self):
        f = finding(cves=("CVE-2020-0001", "CVE-2020-0002"))
        assessment = Assessment(f, {(PACKAGE, "CVE-2020-0001"): (), (None, "CVE-2020-0002"): ()})
        rollups = Rollups([assessment])
        self.assertEqual(rollups.rpm_cve_ids, {"CVE-2020-0001"})
        self.assertEqual(rollups.rpm_finding_count, 0)

    def test_no_cve_finding_still_counts_and_zero_denominators_are_explicit(self):
        _, assessments = assess_findings([finding(cves=())])
        rollups = Rollups(assessments)
        self.assertEqual(len(rollups.plugin_ids), 1)
        self.assertEqual(len(rollups.cve_ids), 0)
        self.assertEqual(rollups.rpm_finding_count, 1)
        self.assertEqual(percentage(0, 0), "N/A (0/0)")
        self.assertEqual(percentage(1, 2), "50.0% (1/2)")

    def test_all_views_include_explicit_rollup_units_and_update_field(self):
        scan, assessments = assess_findings([finding()])
        data = ReportData(scan, assessments, [], date(2026, 6, 1), [])
        for report in (render_vulnerabilities(data), render_rpms(data), render_html(data)):
            self.assertIn("Unique vulnerability plugin IDs", report)
            self.assertIn("Unique CVE IDs", report)
            self.assertIn("CVE appearances across findings", report)
            self.assertIn("Unique RPM packages recommended for update", report)
            self.assertIn("Awaiting RPM Fix (unique plugin IDs)", report)
            self.assertIn("Update recommended", report)
            self.assertIn("100.0% (1/1)", report)

    def test_awaiting_is_active_plugins_without_complete_rpm_coverage(self):
        _, assessments = assess_findings([finding(), finding("compute-02", packages=()),
                                         finding("compute-03", packages=()),
                                         finding(plugin=900002), finding(plugin=900003, complete=False)])
        rollups = Rollups(assessments)
        self.assertEqual(rollups.awaiting_rpm_plugin_ids, {900001, 900003})
        self.assertEqual(rollups.awaiting_rpm_plugin_ids,
                         rollups.active_plugin_ids - rollups.rpm_plugin_ids)

    def test_empty_and_placeholder_targets_are_not_updates(self):
        for target in ("", "N/A", "None", "No fix available", PACKAGE.installed):
            with self.subTest(target=target):
                package = PackageIssue(PACKAGE.installed, target)
                _, assessments = assess_findings([finding(packages=(package,))])
                self.assertTrue(awaiting_rpm_fix(assessments[0]))
                self.assertFalse(update_recommended(assessments[0], package))
                rollups = Rollups(assessments)
                self.assertEqual(rollups.awaiting_rpm_plugin_ids, {900001})
                self.assertEqual(rollups.recommended_rpms, set())
                self.assertEqual(rollups.rpm_plugin_ids, set())


if __name__ == "__main__":
    unittest.main()
