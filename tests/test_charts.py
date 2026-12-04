"""Chart totals must not multiply plugin IDs or hide partially covered findings."""

import unittest

from sesh_report.charts import render_severity_charts, severity_chart_counts
from sesh_report.rollups import Rollups
from test_rollups import assess_findings, finding


class SeverityChartTests(unittest.TestCase):
    def test_hosts_and_multiple_severities_count_one_plugin_at_highest_severity(self):
        _, assessments = assess_findings([finding("compute-01", severity=3), finding("compute-02", severity=4),
                                         finding("compute-03", severity=2)])
        chart = severity_chart_counts(assessments)
        self.assertEqual(chart.reported, {4: 1})
        self.assertEqual(chart.active, {4: 1})
        self.assertEqual(chart.false_positive, {})

    def test_partial_host_coverage_stays_in_attention_panel(self):
        rules = [{"id": "fix", "plugin_ids": [900001], "hosts": ["compute-01"], "covers_entire_finding": True}]
        _, assessments = assess_findings([finding("compute-01"), finding("compute-02")], rules)
        chart = severity_chart_counts(assessments)
        self.assertEqual(chart.active, {3: 1})
        self.assertEqual(chart.partial, 1)
        self.assertEqual(chart.false_positive, {})

    def test_fully_adjudicated_plugin_moves_to_false_positive_panel(self):
        rules = [{"id": "fix", "plugin_ids": [900001], "hosts": ["compute-*"], "covers_entire_finding": True}]
        _, assessments = assess_findings([finding("compute-01"), finding("compute-02"), finding(plugin=900002)], rules)
        chart = severity_chart_counts(assessments)
        self.assertEqual(chart.reported, {3: 2})
        self.assertEqual(chart.false_positive, {3: 1})
        self.assertEqual(chart.active, {3: 1})
        self.assertEqual(chart.partial, 0)
        self.assertEqual(chart.scale_max, 2)

    def test_information_is_separate_and_empty_panels_have_explicit_zeros(self):
        _, assessments = assess_findings([finding(severity=0)])
        chart = severity_chart_counts(assessments)
        self.assertEqual(chart.informational, 1)
        self.assertEqual(chart.reported, {})
        html = render_severity_charts(chart, 0, 0, 1, show_false_positives=True)
        self.assertEqual(html.count('class="chart-total">0</div>'), 4)
        self.assertEqual(html.count('class="chart-count">0</span>'), 16)
        self.assertEqual(html.count('role="img"'), 4)
        self.assertNotIn('nan', html.lower())

    def test_all_panels_share_scale_even_when_some_counts_are_zero(self):
        _, assessments = assess_findings([finding(plugin=900000 + i) for i in range(11)])
        chart = severity_chart_counts(assessments)
        self.assertEqual(chart.scale_max, 20)
        html = render_severity_charts(chart, 1, 1, 1)
        self.assertEqual(html.count('shared scale 0 to 20'), 3)
        self.assertEqual(html.count('width:55.000000%'), 2)
        self.assertNotIn('<script', html)

    def test_awaiting_counts_plugin_once_across_hosts_at_highest_severity(self):
        _, assessments = assess_findings([finding(severity=4),
                                         finding("compute-02", packages=(), severity=2),
                                         finding("compute-03", packages=(), severity=3)])
        chart = severity_chart_counts(assessments)
        self.assertEqual(chart.awaiting, {4: 1})
        self.assertEqual(chart.active, {4: 1})
        self.assertIn('Awaiting RPM Fix', render_severity_charts(chart, 1, 1, 3))

    def test_awaiting_excludes_covered_occurrences_and_information(self):
        rules = [{"id": "fix", "plugin_ids": [900001], "hosts": ["compute-02"],
                  "covers_entire_finding": True}]
        _, assessments = assess_findings([finding(), finding("compute-02", packages=()),
                                         finding(plugin=900002, packages=(), severity=0)], rules)
        chart = severity_chart_counts(assessments)
        self.assertEqual(chart.awaiting, {})
        self.assertEqual(chart.active, {3: 1})

    def test_partial_cve_assessment_still_awaits_fix(self):
        rules = [{"id": "fix", "plugin_ids": [900001], "cves": ["CVE-2020-0001"]}]
        _, assessments = assess_findings([
            finding(packages=(), cves=("CVE-2020-0001", "CVE-2020-0002"))], rules)
        chart = severity_chart_counts(assessments)
        self.assertEqual(chart.awaiting, {3: 1})
        self.assertEqual(chart.partial, 1)

    def test_rpm_panels_partition_reported_plugins_after_false_positives(self):
        rules = [{"id": "fix", "plugin_ids": [900003], "covers_entire_finding": True}]
        _, assessments = assess_findings([
            finding(plugin=900001), finding("compute-02", plugin=900001),
            finding(plugin=900002), finding("compute-02", plugin=900002, packages=()),
            finding(plugin=900003, packages=()), finding(plugin=900004, complete=False),
            finding(plugin=900005, severity=0)], rules)
        chart = severity_chart_counts(assessments)
        self.assertEqual(chart.rpm, {3: 1})
        self.assertEqual(chart.awaiting, {3: 2})
        self.assertEqual(chart.false_positive, {3: 1})
        for severity, count in chart.reported.items():
            self.assertEqual(count, chart.rpm.get(severity, 0) + chart.awaiting.get(severity, 0)
                             + chart.false_positive.get(severity, 0))
        self.assertEqual(sum(chart.rpm.values()), len(Rollups(assessments).rpm_plugin_ids))
        html = render_severity_charts(chart, 1, 1, 2, show_false_positives=True)
        self.assertEqual(html.count('class="chart-panel"'), 4)
        self.assertIn('it does not mean updates have been installed', html)


if __name__ == '__main__':
    unittest.main()
