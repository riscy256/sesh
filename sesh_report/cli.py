"""CLI configuration, execution, and atomic report writes."""

import argparse
from datetime import date
import os
from pathlib import Path
import sys
import tempfile
import xml.etree.ElementTree as ET

from . import __version__
from .adjudication import assess
from .config import load_customer, load_groups, load_rules
from .parser import parse_scan
from .pdf import render_pdf
from .reports import ReportData, render_html, render_rpms, render_vulnerabilities


def write_report(path: Path, content: str) -> None:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="seshReport", description="Summarize Nessus scans by vulnerability and RPM, with evidence-backed false-positive decisions.")
    parser.add_argument("scan", type=Path, help="Nessus v2 XML export")
    parser.add_argument("--version", action="version", version=f"seshReport {__version__}")
    parser.add_argument("--output-dir", type=Path, default=Path("reports"), help="Report directory (default: reports)")
    parser.add_argument("-o", "--output", choices=("html", "pdf", "text"), default="text",
                        help="Output selection (default: text). Text is always written; html adds HTML; pdf adds HTML and PDF")
    parser.add_argument("--config", type=Path, help="JSON host group configuration")
    parser.add_argument("-I", "--include-index", action="store_true",
                        help="Include the Findings Index in HTML and PDF (omitted by default)")
    parser.add_argument("--false-positives", "--exceptions", dest="exceptions", type=Path,
                        help="JSON evidence-backed false-positive rules; adds the false-positive summary panel")
    parser.add_argument("--as-of", type=date.fromisoformat, default=date.today(),
                        help="Date for evaluating false-positive rules in YYYY-MM-DD (default: today); does not change the report generation date")
    parser.add_argument("--include-plugin-output", action="store_true", help="Include original plugin output in vulnerability text and HTML; can be large")
    args = parser.parse_args(argv)
    try:
        customer_path = Path("customer.json")
        customer_path = customer_path if customer_path.exists() else None
        customer_name = load_customer(customer_path)
        groups = load_groups(args.config)
        rules, warnings = load_rules(args.exceptions, groups, args.as_of)
        scan = parse_scan(args.scan, groups)
        assessments, matched = assess(scan, rules)
        warnings = scan.warnings + warnings + [f"{r['id']}: rule matched no findings" for r in rules if r['id'] not in matched]
        data = ReportData(scan, assessments, rules, args.as_of, warnings,
                          show_false_positives=args.exceptions is not None,
                          include_index=args.include_index, customer_name=customer_name)
        outputs = [(f"{args.scan.name}.txt", render_vulnerabilities(data, args.include_plugin_output)),
                   (f"{args.scan.name}.rpm.txt", render_rpms(data))]
        if args.output in {"html", "pdf"}:
            outputs.append((f"{args.scan.name}.html", render_html(data, args.include_plugin_output)))
        pdf_path = args.output_dir / f"{args.scan.name}.pdf"
        inputs = {p.resolve() for p in (args.scan, args.config, args.exceptions, customer_path) if p is not None}
        destinations = [args.output_dir / name for name, _ in outputs]
        if args.output == "pdf":
            destinations.append(pdf_path)
        if any(path.resolve() in inputs for path in destinations):
            raise ValueError("An output path would overwrite an input file")
        args.output_dir.mkdir(parents=True, exist_ok=True)
        for name, content in outputs:
            path = args.output_dir / name
            write_report(path, content)
            print(f"Wrote {path}")
        if args.output == "pdf":
            render_pdf(args.output_dir / f"{args.scan.name}.html", pdf_path)
            print(f"Wrote {pdf_path}")
        print(f"{len(scan.hosts)} hosts; {len(data.plugins)} unique plugins; {len(assessments)} finding instances; {len(data.rpms)} installed RPMs with requirements.")
        for warning in warnings:
            print(f"Warning: {warning}", file=sys.stderr)
        return 0
    except (OSError, ValueError, ET.ParseError) as error:
        print(f"seshReport: {error}", file=sys.stderr)
        return 2
