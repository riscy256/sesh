"""Output selection and PDF integration checks using only synthetic findings."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from sesh_report.cli import main
from sesh_report.pdf import render_pdf
from test_reporting import document, host, rule


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        previous_directory = Path.cwd()
        self.addCleanup(os.chdir, previous_directory)
        os.chdir(self.root)
        self.scan = self.root / "synthetic.xml"
        self.scan.write_text(document(host()), encoding="utf-8")

    def test_output_selection_always_writes_text_and_pdf_uses_saved_html(self):
        for selection in (None, "text", "html", "pdf"):
            with self.subTest(selection=selection):
                directory = self.root / str(selection)
                args = [str(self.scan), "--output-dir", str(directory)]
                if selection is not None:
                    args.extend(["-o", selection])

                def export(html_path, pdf_path):
                    self.assertEqual(html_path, directory / "synthetic.xml.html")
                    self.assertIn("Example finding", html_path.read_text())
                    self.assertTrue((directory / "synthetic.xml.txt").exists())
                    pdf_path.write_bytes(b"%PDF-test")

                with patch("sesh_report.cli.render_pdf", side_effect=export) as exporter, contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(args), 0)
                expected = {"synthetic.xml.txt", "synthetic.xml.rpm.txt"}
                if selection in {"html", "pdf"}:
                    expected.add("synthetic.xml.html")
                if selection == "pdf":
                    expected.add("synthetic.xml.pdf")
                self.assertEqual({p.name for p in directory.iterdir()}, expected)
                self.assertEqual(exporter.call_count, int(selection == "pdf"))

    def test_missing_pdf_dependency_keeps_text_and_html(self):
        directory = self.root / "missing"
        errors = io.StringIO()
        with patch.dict(sys.modules, {"weasyprint": None}), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
            code = main([str(self.scan), "-o", "pdf", "--output-dir", str(directory)])
        self.assertEqual(code, 2)
        self.assertIn("PDF output requires WeasyPrint", errors.getvalue())
        self.assertTrue((directory / "synthetic.xml.txt").exists())
        self.assertTrue((directory / "synthetic.xml.rpm.txt").exists())
        self.assertTrue((directory / "synthetic.xml.html").exists())
        self.assertFalse((directory / "synthetic.xml.pdf").exists())

    def test_findings_index_is_opt_in_and_does_not_change_text_reports(self):
        baseline = None
        for flag in (None, '-I', '--include-index'):
            with self.subTest(flag=flag):
                directory = self.root / str(flag)
                args = [str(self.scan), '-o', 'html', '--output-dir', str(directory)]
                if flag:
                    args.append(flag)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(args), 0)
                html = (directory / 'synthetic.xml.html').read_text()
                self.assertEqual('Findings index — severity order' in html, flag is not None)
                self.assertEqual('href="#plugin-900001"' in html, flag is not None)
                self.assertIn('<section id="plugin-900001"', html)
                texts = tuple((directory / name).read_bytes()
                              for name in ('synthetic.xml.txt', 'synthetic.xml.rpm.txt'))
                if baseline is None:
                    baseline = texts
                self.assertEqual(texts, baseline)

    def test_customer_file_is_automatic_and_name_is_escaped_in_html(self):
        directory = self.root / 'branded'
        name = 'Example & <Operations>, LLC'
        (self.root / 'customer.json').write_text(json.dumps({'customerName': name}))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.scan), '-o', 'html', '--output-dir', str(directory)]), 0)
        html = (directory / 'synthetic.xml.html').read_text()
        expected = 'Example &amp; &lt;Operations&gt;, LLC — Nessus Report'
        self.assertIn(f'<h1>{expected}</h1>', html)
        self.assertIn(f'<title>{expected}</title>', html)
        self.assertNotIn('<Operations>', html)
        self.assertTrue((directory / 'synthetic.xml.txt').read_text().startswith(name + ' — Nessus Report'))
        self.assertTrue((directory / 'synthetic.xml.rpm.txt').read_text().startswith(name + ' — Nessus RPM Report'))

    def test_missing_customer_file_keeps_sesh_header(self):
        directory = self.root / 'default-header'
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.scan), '-o', 'html', '--output-dir', str(directory)]), 0)
        self.assertIn('<h1>Sesh — Nessus Report</h1>', (directory / 'synthetic.xml.html').read_text())

    def test_invalid_customer_configuration_does_not_overwrite_reports(self):
        directory = self.root / 'invalid-customer'
        directory.mkdir()
        report = directory / 'synthetic.xml.txt'
        report.write_text('Previous report')
        invalid = ['{}', '{"customerName":" "}', '{"customerName":42}',
                   '{"customerName":"Example", "extra":true}',
                   '{"customerName":"Example", "customerName":"Duplicate"}',
                   json.dumps({'customerName': 'Example\nSecond line'}), 'not json']
        for content in invalid:
            with self.subTest(content=content):
                (self.root / 'customer.json').write_text(content)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main([str(self.scan), '--output-dir', str(directory)]), 2)
                self.assertEqual(report.read_text(), 'Previous report')

    def test_false_positive_panel_depends_on_file_flag_even_with_no_matches(self):
        cases = [(None, [], 3), ("--false-positives", [], 4),
                 ("--false-positives", [rule(plugin_ids=[999999])], 4),
                 ("--false-positives", [rule()], 4), ("--exceptions", [], 4)]
        for index, (flag, rules, panels) in enumerate(cases):
            with self.subTest(flag=flag, rules=rules):
                directory = self.root / f"panels-{index}"
                args = [str(self.scan), "-o", "html", "--output-dir", str(directory)]
                if flag:
                    rules_path = self.root / "rules.json"
                    rules_path.write_text(json.dumps({"rules": rules}))
                    args += [flag, str(rules_path)]
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(args), 0)
                html = (directory / "synthetic.xml.html").read_text()
                self.assertEqual(html.count('class="chart-panel"'), panels)
                self.assertEqual('<h3>Documented false positives</h3>' in html, flag is not None)
                self.assertIn('<h3>Remediated by RPM</h3>', html)
                self.assertIn('<h3>Awaiting RPM Fix</h3>', html)
                self.assertNotIn('Still requires attention', html)

    def test_renderer_failure_preserves_previous_pdf(self):
        html_path, pdf_path = self.root / "report.html", self.root / "report.pdf"
        html_path.write_text("<p>Example</p>")
        pdf_path.write_bytes(b"previous report")
        from unittest.mock import MagicMock
        module = MagicMock()
        module.HTML.return_value.write_pdf.side_effect = RuntimeError("renderer failed")
        with patch.dict(sys.modules, {"weasyprint": module}), self.assertRaisesRegex(ValueError, "PDF export failed"):
            render_pdf(html_path, pdf_path)
        self.assertEqual(pdf_path.read_bytes(), b"previous report")
        self.assertFalse(list(self.root.glob(".sesh-pdf-*")))

    @unittest.skipUnless(importlib.util.find_spec("weasyprint") and shutil.which("pdftotext"), "optional PDF renderer and Poppler required")
    def test_actual_pdf_contains_visible_details_and_host_columns(self):
        (self.root / 'customer.json').write_text('{"customerName":"Example Company, LLC"}')
        for include_index in (False, True):
            with self.subTest(include_index=include_index):
                directory = self.root / f"actual-{include_index}"
                args = [str(self.scan), "-o", "pdf", "--output-dir", str(directory)]
                if include_index:
                    args.append('-I')
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(args), 0)
                pdf = directory / "synthetic.xml.pdf"
                result = subprocess.run(["pdftotext", str(pdf), "-"], check=True, capture_output=True, text=True)
                self.assertEqual('Findings index' in result.stdout, include_index)
                for text in ("Example finding", "compute-01", "https://example.invalid/advisory", "example-agent-1.0-4.el10",
                             "Affected hosts", "Scanner details", "RPM update available", "Example Company, LLC"):
                    self.assertIn(text, result.stdout)


if __name__ == "__main__":
    unittest.main()
