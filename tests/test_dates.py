"""Scan chronology stays separate from report generation and rule evaluation."""

from datetime import date
from pathlib import Path
import tempfile
import unittest

from sesh_report.adjudication import assess
from sesh_report.parser import parse_scan
from sesh_report.reports import ReportData, render_html, render_rpms, render_vulnerabilities
from test_reporting import document, host


def dated_host(name, start=None, epoch=None):
    tags = ''
    if start is not None:
        tags += f'<tag name="HOST_START">{start}</tag>'
    if epoch is not None:
        tags += f'<tag name="HOST_START_TIMESTAMP">{epoch}</tag>'
    return host(name).replace('</HostProperties>', tags + '</HostProperties>')


class DateTests(unittest.TestCase):
    def read(self, hosts):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'scan.xml'
            path.write_text(document(hosts))
            scan = parse_scan(path, {})
        assessments, _ = assess(scan, [])
        return ReportData(scan, assessments, [], date(2024, 1, 2), [], generated_on=date(2025, 2, 3))

    def test_scanner_calendar_date_precedes_epoch_and_generation_is_independent(self):
        # A local date near midnight can differ from the UTC epoch's date.
        data = self.read(dated_host('compute-01', 'Mon Jan  1 23:30:00 2024', '1704155400'))
        self.assertEqual(data.date_rows(), [
            ('Scan Date', '2024-01-01'), ('Scan Report Generated', '2025-02-03'),
            ('False-positive rules evaluated as of', '2024-01-02')])
        for report in (render_html(data), render_vulnerabilities(data), render_rpms(data)):
            self.assertLess(report.index('Scan Date'), report.index('Scan Report Generated'))
            self.assertIn('2024-01-01', report)
            self.assertIn('2025-02-03', report)
            self.assertNotIn('Assessment date', report)

    def test_epoch_only_dates_are_labeled_utc(self):
        data = self.read(dated_host('compute-01', epoch='1704067200'))
        self.assertEqual(data.date_rows()[0], ('Scan Date', '2024-01-01 (UTC)'))

    def test_date_range_and_missing_host_dates_are_explicit(self):
        data = self.read(dated_host('compute-01', 'Mon Jan  1 10:00:00 2024') +
                         dated_host('compute-02', 'Wed Jan  3 10:00:00 2024') + host('compute-03'))
        self.assertEqual(data.date_rows()[0], ('Scan Date', '2024-01-01 to 2024-01-03 (1 hosts without a scan date)'))

    def test_missing_and_malformed_dates_do_not_abort_report(self):
        data = self.read(host('compute-01'))
        self.assertEqual(data.date_rows()[0], ('Scan Date', 'Unavailable in scan'))
        self.assertEqual(data.scan.warnings, [])
        data = self.read(dated_host('compute-01', 'invalid date', 'not an epoch'))
        self.assertEqual(data.date_rows()[0], ('Scan Date', 'Unavailable in scan'))
        self.assertIn('scan start date could not be parsed', data.scan.warnings[0])

    def test_invalid_text_date_can_fall_back_to_epoch(self):
        data = self.read(dated_host('compute-01', 'invalid date', '1704067200'))
        self.assertEqual(data.date_rows()[0], ('Scan Date', '2024-01-01 (UTC)'))


if __name__ == '__main__':
    unittest.main()
