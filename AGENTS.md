# Sesh development guidance

## Purpose and structure

`seshReport` turns Nessus v2 exports into vulnerability and RPM reports for Linux
and HPC administration. Keep parsing, assessment, rollups, and rendering separate:

- `parser.py` and `models.py`: original scan observations and package evidence.
- `config.py` and `adjudication.py`: validated, scoped false-positive rules.
- `rollups.py`: explicit counting units and potential RPM remediation.
- `reports.py` and `charts.py`: text and self-contained HTML presentation.
- `pdf.py`: render the saved HTML using optional WeasyPrint dependencies.
- `cli.py`: arguments, orchestration, and atomic output writes.

## Private data and repository hygiene

- Do not put customer or site identifiers in source, comments, docstrings, tests,
  examples, documentation, filenames, commit messages, or review descriptions.
  This includes actual hostnames, network addresses, scan names, local paths,
  organizational branding, and assessment evidence tied to a private deployment.
- Use synthetic fixtures, fictional hostnames, and `example.invalid` URLs.
  Product/vendor names needed to describe supported formats are acceptable.
- Preserve user-supplied scan observations in generated reports. Do not rewrite
  or delete private inputs as part of source cleanup.
- Keep raw scans, generated reports, local configurations, local exception files,
  and historical scripts out of version control. Maintain `.gitignore` coverage
  for `*.nessus`, `*.txt`, `*.html`, `*.pdf`, scan-derived files, and `reports/`.
- Audit tracked and proposed source files before sharing changes. Do not stage
  ignored local files or include their contents in commits or review text.
- Use SSH for Git remotes and network Git operations; preserve the account's SSH
  configuration. Commit or push only when requested.

## Reporting invariants

- Keep original findings separate from local assessments. Never erase findings
  or change scanner severity to represent a false-positive decision.
- Preserve evidence URLs, reasons, reviewers, dates, and exact rule scope.
  Apply assessments per host/package/CVE before aggregation. Partial coverage
  must not clear an entire finding, plugin, or CVE.
- Distinguish unique plugin IDs, unique CVEs, finding instances, host/CVE pairs,
  and finding/CVE appearances. Exclude informational findings from vulnerability
  and remediation totals. Deduplicate RPM update counts by package name.
- RPM remediation is an estimate from scanner targets, not confirmation of an
  installed fix. Missing or incomplete RPM evidence belongs in Awaiting RPM Fix.
- Sort findings Critical, High, Medium, Low, Informational using the highest
  numeric severity per plugin; sort Plugin IDs within each severity.
- Keep all scanner text HTML-escaped and external links restricted to HTTP(S).
  Do not add DNS or network lookups while parsing or generating reports.
- Derive Scan Date from recorded host start dates, with labeled UTC fallback for
  epoch-only timestamps. Keep Scan Report Generated independent of `--as-of`,
  which controls false-positive assessment timing. Never infer scan dates from filenames.

## CLI and presentation

- `-o text|html|pdf`: text is the default and always written. HTML is written for
  HTML or PDF requests; PDF only for a PDF request.
- The Findings Index is omitted unless capital `-I` / `--include-index` is supplied.
  Detailed findings remain present; text outputs do not depend on this flag.
- Automatically read `customer.json` from the current working directory when it
  exists; its validated `customerName` supplies report headings and the document
  title. Default to Sesh when absent. Escape names in HTML. Include the sample
  `customer.json` in version control with `Customer Name, LLC` as its committed
  value. Do not commit local edits containing real customer names.
- `--false-positives FILE` (`--exceptions` alias) supplies evidence-backed rules
  and enables the fourth summary panel, even with empty or unmatched rules.
  Without the flag, show Scan reported, Remediated by RPM, and Awaiting RPM Fix.
- Use the same HTML for screen and PDF. Keep charts self-contained and preserve
  clickable evidence, advisory, and CVE links. PDF is the primary layout target.
- Details put severity, counts, and recommended action first, followed by RPM
  comparison and assessment evidence. Hosts and scanner details stay visible.
- Use a package icon for available RPM updates and the prohibited sign U+1F6C7
  for Awaiting RPM Fix. Preserve the font-independent vector fallback in PDF.
- Host tables use the regular report font, no header shading, and no grid lines.
  Deduplicate names and sort naturally left to right across rows.
- Choose host columns from the longest name in each finding: up to 10 characters
  = 8; 11 = 7; 12–16 = 6; 17–24 = 5; 25–34 = 4; 35–49 = 3; 50+ = 2.
  Preserve header repetition across PDF pages and narrow-screen reflow.

## Validation

- Run relevant synthetic tests for behavior changes:
  `python3 -m unittest discover -s tests -v`.
- For PDF integration, use an environment with the optional PDF extra installed:
  `.venv/bin/python -m unittest discover -s tests -v`.
- For layout changes, generate representative reports, render PDF pages with
  Poppler, and inspect spacing, wrapping, links, and page transitions. Exercise
  mixed assessments and long hostnames when changing host layouts.
- Use local real scans only as ignored validation inputs; never copy their
  identifiers into fixtures, documentation, or code comments.
- Run `git diff --check` and review repository status before delivering changes.
  Do not add tests that merely duplicate static styling.
