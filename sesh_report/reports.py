"""All output views consume the same assessed scan; rendering performs no I/O."""

from collections import Counter, defaultdict
from datetime import date
from html import escape
import re
from urllib.parse import quote

from .config import web_url
from .charts import CHART_STYLE, render_severity_charts, severity_chart_counts
from .models import Assessment, PackageIssue, Scan, SEVERITIES
from .rollups import COUNT_NOTE, REMEDIATION_NOTE, Rollups, rpm_name, update_recommended

STATUS_LABELS = {"open": "Requires review/remediation", "partial": "Partially adjudicated",
                 "false_positive": "False positive (documented)", "informational": "Informational"}


def host_sort_key(host: str) -> tuple:
    """Natural alphanumeric order with a deterministic tie-break for case/zero padding."""
    return (tuple((0, int(part)) if part.isdigit() else (1, part.casefold())
                  for part in re.split(r"(\d+)", host)), host)


def combined_status(statuses) -> str:
    values = set(statuses)
    if values == {"informational"}:
        return "informational"
    if values == {"false_positive"}:
        return "false_positive"
    if "partial" in values or "false_positive" in values:
        return "partial"
    return "open"


def host_statuses(assessments: list[Assessment], package: PackageIssue | None = None) -> dict[str, list[str]]:
    hosts = defaultdict(list)
    for assessment in assessments:
        hosts[assessment.finding.host_key].append(assessment.status(package))
    result = defaultdict(list)
    for host, states in sorted(hosts.items(), key=lambda item: host_sort_key(item[0])):
        result[combined_status(states)].append(host)
    return dict(result)


def coverage_details(assessments: list[Assessment]) -> list[str]:
    groups = defaultdict(set)
    for assessment in assessments:
        for (package, cve), ids in assessment.coverage.items():
            for rule_id in ids:
                component = f"{package.installed} -> {package.required}" if package else "non-RPM finding"
                groups[(rule_id, component, cve or "no CVE listed")].add(assessment.finding.host_key)
    return [f"{rule_id}: {component}; {cve}; hosts: {', '.join(sorted(hosts))}"
            for (rule_id, component, cve), hosts in sorted(groups.items())]


class ReportData:
    def __init__(self, scan: Scan, assessments: list[Assessment], rules: list[dict], as_of: date, warnings: list[str],
                 *, show_false_positives: bool = False, include_index: bool = False,
                 generated_on: date | None = None, customer_name: str = "Sesh"):
        self.scan, self.assessments, self.as_of, self.warnings = scan, assessments, as_of, warnings
        self.show_false_positives = show_false_positives
        self.include_index = include_index
        self.generated_on = generated_on if generated_on is not None else date.today()
        self.customer_name = customer_name
        self.report_title = f"{customer_name} — Nessus Report"
        self.rules = {rule["id"]: rule for rule in rules}
        self.rollups = Rollups(assessments)
        self.plugins = defaultdict(list)
        self.rpms = defaultdict(lambda: defaultdict(list))
        for assessment in assessments:
            finding = assessment.finding
            self.plugins[finding.plugin_id].append(assessment)
            for package in finding.packages:
                self.rpms[package.installed][(package.required, finding.plugin_id)].append(assessment)

    def plugin_order(self) -> list[int]:
        return sorted(self.plugins, key=lambda pid: (-max(a.finding.severity for a in self.plugins[pid]), pid))

    def date_rows(self) -> list[tuple[str, str]]:
        dated_hosts = [host for host in self.scan.hosts.values() if host.scan_date is not None]
        dates = sorted({host.scan_date for host in dated_hosts})
        scan_date = "Unavailable in scan"
        if dates:
            scan_date = dates[0].isoformat()
            if len(dates) > 1:
                scan_date += " to " + dates[-1].isoformat()
            if all(host.scan_date_utc for host in dated_hosts):
                scan_date += " (UTC)"
            elif any(host.scan_date_utc for host in dated_hosts):
                scan_date += " (includes UTC dates for timestamp-only hosts)"
            missing = len(self.scan.hosts) - len(dated_hosts)
            if missing:
                scan_date += f" ({missing} hosts without a scan date)"
        rows = [("Scan Date", scan_date), ("Scan Report Generated", self.generated_on.isoformat())]
        if self.as_of != self.generated_on:
            rows.append(("False-positive rules evaluated as of", self.as_of.isoformat()))
        return rows

    def summary(self) -> list[tuple[str, str]]:
        statuses = Counter(a.status() for a in self.assessments)
        credentials = Counter(host.credentialed for host in self.scan.hosts.values())
        values = [("Source", self.scan.source), ("Scan", "; ".join(self.scan.report_names)),
                  *self.date_rows(), ("Hosts", str(len(self.scan.hosts))),
                  ("Unique plugins (including informational)", str(len(self.plugins))),
                  ("Finding instances", str(len(self.assessments))),
                  ("Installed RPMs with reported requirements", str(len(self.rpms))),
                  ("Credentialed hosts: yes / no / unknown", f"{credentials['yes']} / {credentials['no']} / {credentials['unknown']}")]
        values.extend((f"Finding instances: {label}", str(statuses[status])) for status, label in STATUS_LABELS.items())
        return values


def rule_text(rule: dict) -> list[str]:
    result = [f"{rule['id']}: {rule['reason']}", f"Reviewed by {rule['reviewed_by']} on {rule['reviewed_on']}"]
    if rule.get("review_after"):
        result.append(f"Review after: {rule['review_after']}")
    result.extend(f"Evidence: {item['title']} — {item['url']}" for item in rule["evidence"])
    return result


def render_vulnerabilities(data: ReportData, include_output: bool = False) -> str:
    lines = [data.report_title, ""]
    lines.extend(f"{label}: {value}" for label, value in data.summary())
    lines.extend(["", "Vulnerability rollups", COUNT_NOTE])
    lines.extend(f"{label}: {value}" for label, value in data.rollups.observed_rows())
    lines.extend(["", "RPM remediation potential", REMEDIATION_NOTE])
    lines.extend(f"{label}: {value}" for label, value in data.rollups.remediation_rows())
    lines.extend(["", "Counts distinguish finding instances from unique plugins and hosts.",
                  "False-positive decisions are local assessments; original scanner findings are retained."])
    lines.extend(f"Warning: {warning}" for warning in data.warnings)
    for pid in data.plugin_order():
        assessments = data.plugins[pid]
        findings = [a.finding for a in assessments]
        severity = max(f.severity for f in findings)
        lines.extend(["", "=" * 78, f"Plugin {pid}: {' / '.join(sorted({f.name for f in findings}))}",
                      f"Severity: {SEVERITIES[severity]}",
                      f"Scanner risk factor: {', '.join(sorted({f.risk_factor or 'unspecified' for f in findings}))}",
                      f"Finding instances: {len(findings)}; affected hosts: {len({f.host_key for f in findings})}"])
        for status, hosts in host_statuses(assessments).items():
            lines.append(f"{STATUS_LABELS[status]} — {len(hosts)} hosts: {', '.join(hosts)}")
        group_counts = Counter(g for host in {f.host_key for f in findings} for g in (data.scan.hosts[host].groups or ("ungrouped",)))
        lines.append("Groups (may overlap): " + ", ".join(f"{g}: {n}" for g, n in sorted(group_counts.items())))
        for label, attr in (("Synopsis", "synopsis"), ("Solution", "solution")):
            lines.extend(f"{label}: {value}" for value in sorted({getattr(f, attr) for f in findings} - {""}))
        packages = sorted({p for f in findings for p in f.packages}, key=lambda p: (p.installed, p.required))
        if packages:
            lines.extend(["", "Installed RPM | Nessus requires | Assessment | Update recommended"])
        for package in packages:
            relevant = [a for a in assessments if package in a.finding.packages]
            for status, hosts in host_statuses(relevant, package).items():
                recommended = any(update_recommended(a, package) for a in relevant if a.finding.host_key in hosts)
                lines.append(f"{package.installed} | {package.required} | {STATUS_LABELS[status]} ({len(hosts)} hosts: {', '.join(hosts)}) | {'Yes' if recommended else 'No'}")
        for cve in sorted({cve for f in findings for cve in f.cves}):
            lines.append(f"CVE: {cve} — https://www.cve.org/CVERecord?id={quote(cve, safe='')}")
        lines.extend(f"Reference: {link}" for link in sorted({link for f in findings for link in f.links}))
        lines.extend("Coverage: " + detail for detail in coverage_details(assessments))
        for rule_id in sorted({r for a in assessments for r in a.rule_ids}):
            lines.extend(rule_text(data.rules[rule_id]))
        if include_output:
            outputs = defaultdict(set)
            for finding in findings:
                outputs[finding.output].add(finding.host_key)
            for output, hosts in sorted(outputs.items()):
                lines.extend([f"Plugin output — hosts: {', '.join(sorted(hosts))}", output or "(not supplied)"])
    return "\n".join(lines) + "\n"


def render_rpms(data: ReportData) -> str:
    lines = [f"{data.customer_name} — Nessus RPM Report", f"Source: {data.scan.source}",
             *(f"{label}: {value}" for label, value in data.date_rows()),
             f"Installed RPMs with reported requirements: {len(data.rpms)}",
             "Requirements are scanner observations, not a resolved upgrade plan.",
             "Versions are displayed lexically; no RPM version comparison is performed.", ""]
    lines.extend(["Vulnerability rollups", COUNT_NOTE])
    lines.extend(f"{label}: {value}" for label, value in data.rollups.observed_rows())
    lines.extend(["", "RPM remediation potential", REMEDIATION_NOTE])
    lines.extend(f"{label}: {value}" for label, value in data.rollups.remediation_rows())
    lines.extend(f"Warning: {warning}" for warning in data.warnings)
    for installed, requirements in sorted(data.rpms.items()):
        recommended = any(update_recommended(a, PackageIssue(installed, required))
                          for (required, _), assessments in requirements.items() for a in assessments)
        lines.extend(["", f"RPM {installed}", f"Update recommended: {'Yes' if recommended else 'No'}",
                      "Plugin ID | Severity | Recommended RPM | Assessment | Hosts"])
        for (required, pid), assessments in sorted(requirements.items()):
            severity = max(a.finding.severity for a in assessments)
            for status, hosts in host_statuses(assessments, PackageIssue(installed, required)).items():
                lines.append(f"{pid} | {SEVERITIES[severity]} | {required} | {STATUS_LABELS[status]} | {', '.join(hosts)}")
            for detail in coverage_details(assessments):
                if f": {installed} -> {required};" in detail:
                    lines.append(f"  Coverage: {detail}")
    applied = {r for a in data.assessments for r in a.rule_ids}
    if applied:
        lines.extend(["", "Assessment evidence"])
    for rule_id in sorted(applied):
        lines.extend(rule_text(data.rules[rule_id]))
    return "\n".join(lines) + "\n"


STYLE = """
:root { color-scheme: light dark; font-family: system-ui, sans-serif; line-height: 1.5; }
body { max-width: 1200px; margin: 2rem auto; padding: 0 1rem; }
a { color: #1768ad; overflow-wrap: anywhere; } h1,h2,h3 { line-height: 1.2; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
th,td { border: 1px solid #8886; padding: .6rem; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { background: #8882; } section { margin: 2rem 0; padding-top: .5rem; border-top: 2px solid #8885; }
summary { cursor: pointer; font-weight: 600; padding: .5rem 0; }
.critical { border-top-color: #c53030; } .high { border-top-color: #c87510; }
.medium { border-top-color: #b99a00; } .low { border-top-color: #3286c2; }
.finding-card { border-top-width: 3px; padding-top: 0; }
.finding-header { padding: 1rem 0 .8rem; border-bottom: 1px solid #8885; break-inside: avoid; break-after: avoid; }
.finding-header h2 { margin: .4rem 0 .6rem; }
.finding-meta, .finding-facts { margin: 0; }
.finding-meta { font-size: .9rem; }
.finding-facts span { display: inline-block; margin-right: 1.4rem; }
.finding-action { font-size: 1.05rem; font-weight: 600; margin: 1rem 0 .4rem; break-after: avoid; }
.action-icon { width: 1.2em; height: 1.2em; vertical-align: -.2em; margin-right: .45em; }
.finding-card h3 { margin: 1rem 0 .4rem; }
.finding-card p { margin-top: .4rem; }
.rpm-comparison th:first-child, .rpm-comparison th:nth-child(2) { width: 30%; }
.rpm-comparison td:first-child, .rpm-comparison td:nth-child(2) { font-family: ui-monospace, monospace; }
.assessment-evidence { padding: .7rem; border-left: 3px solid #8888; background: #8881; }
.host-table { table-layout: fixed; margin: .6rem 0; }
.host-table th, .host-table td { border: 0; background: transparent; font-family: inherit; }
.host-table td { padding: .35rem .5rem; }
.host-assessment { display: block; font-family: system-ui, sans-serif; font-size: .85em; }
.finding-references { margin: .4rem 0; padding-left: 1.4rem; }
.finding-card dl { margin: .4rem 0; }
.finding-card dt { font-weight: 600; break-after: avoid; }
.finding-card dd { margin: .15rem 0 .6rem; }
@media screen and (max-width: 600px) {
  .host-table tr { display: flex; flex-wrap: wrap; }
  .host-table td { display: block; width: 50%; box-sizing: border-box; }
  .host-table th { width: 100%; }
}
.notice { padding: .8rem; background: #bc7c1020; } .muted { opacity: .8; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; } .scroll { overflow-x: auto; }
@media (prefers-color-scheme: dark) { a { color: #8dcaff; } }
@page {
  size: Letter; margin: 0.6in;
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 8pt; }
}
@media print {
  :root { color-scheme: light; font-size: 9pt; }
  body { max-width: none; margin: 0; padding: 0; color: #111; background: white; }
  a { color: #1768ad; }
  .scroll { overflow: visible; }
  table { table-layout: fixed; }
  th,td { overflow-wrap: anywhere; }
  thead { display: table-header-group; }
  tr { break-inside: avoid; }
  .finding-index th:first-child { width: 68%; }
  .finding-details-heading { break-before: page; }
  .finding-card { line-height: 1.35; }
  .finding-header { padding-top: .75rem; padding-bottom: .6rem; }
  .host-table td { padding: .2rem .5rem; }
  .host-table th { padding: .35rem .5rem; }
  .finding-card dd { margin-bottom: .4rem; }
  h1,h2,h3,summary { break-after: avoid; }
  details { break-inside: auto; }
  details:not([open]) > :not(summary) { display: block !important; }
  details::details-content { content-visibility: visible !important; }
}
""" + CHART_STYLE


def html_link(url: str, title: str) -> str:
    if not web_url(url):
        return escape(title)
    return f'<a href="{escape(url, quote=True)}" rel="noreferrer">{escape(title)}</a>'


def html_table(headers: list[str], rows: list[list[str]], css_class: str = "") -> str:
    return f'<div class="scroll"><table class="{escape(css_class, quote=True)}"><thead><tr>' + ''.join(f"<th>{escape(h)}</th>" for h in headers) + \
        '</tr></thead><tbody>' + ''.join('<tr>' + ''.join(f'<td>{cell}</td>' for cell in row) + '</tr>' for row in rows) + '</tbody></table></div>'


def host_column_count(hosts: list[str]) -> int:
    longest = max((len(host) for host in hosts), default=0)
    for limit, columns in ((11, 8), (12, 7), (17, 6), (25, 5), (35, 4), (50, 3)):
        if longest < limit:
            return columns
    return 2


def render_host_table(assessments: list[Assessment]) -> str:
    statuses = host_statuses(assessments)
    by_host = {host: status for status, hosts in statuses.items() for host in hosts}
    hosts = sorted(by_host, key=host_sort_key)
    columns = host_column_count(hosts)
    parts = [f'<table class="host-table"><colgroup><col span="{columns}" style="width:{100 / columns:.6f}%"></colgroup>'
             f'<thead><tr><th colspan="{columns}">Affected hosts — {len(hosts)}</th></tr></thead><tbody>']
    for offset in range(0, len(hosts), columns):
        cells = []
        for host in hosts[offset:offset + columns]:
            status = (f'<span class="host-assessment">{escape(STATUS_LABELS[by_host[host]])}</span>'
                      if len(statuses) > 1 else '')
            cells.append(f'<td><span class="host-name">{escape(host)}</span>{status}</td>')
        cells.extend('<td></td>' for _ in range(columns - len(cells)))
        parts.append('<tr>' + ''.join(cells) + '</tr>')
    parts.append('</tbody></table>')
    return '\n'.join(parts)



def render_finding_detail(data: ReportData, pid: int, include_output: bool = False) -> str:
    e = escape
    assessments = data.plugins[pid]
    findings = [a.finding for a in assessments]
    severity = max(f.severity for f in findings)
    packages = sorted({p for f in findings for p in f.packages}, key=lambda p: (p.installed, p.required))
    cves = sorted({c for f in findings for c in f.cves})
    host_count = len({f.host_key for f in findings})
    rpm_count = len({rpm_name(p.installed) for p in packages})
    if severity == 0:
        action = "Informational finding"
    elif pid not in data.rollups.active_plugin_ids:
        action = "False positive (documented)"
    elif pid in data.rollups.rpm_plugin_ids:
        action = "RPM update available"
    elif any(update_recommended(a, p) for a in assessments for p in a.finding.packages):
        action = "RPM updates available; additional review required"
    else:
        action = "Awaiting RPM Fix"
    # Vector outlines keep the U+1F6C7 sign printable when PDF fonts lack that glyph.
    icon = ''
    if action == "Awaiting RPM Fix":
        icon = ('<svg class="action-icon" viewBox="0 0 24 24" role="img" aria-label="🛇 No RPM update available">'
                '<title>🛇 No RPM update available</title>'
                '<circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2"/>'
                '<path d="M5.6 5.6L18.4 18.4" fill="none" stroke="currentColor" stroke-width="2"/></svg>')
    elif action.startswith("RPM update"):
        icon = ('<svg class="action-icon" viewBox="0 0 24 24" role="img" aria-label="RPM update available">'
                '<title>RPM update available</title>'
                '<path d="M3 7L12 2L21 7V17L12 22L3 17Z M3 7L12 12L21 7 M12 12V22 M7.5 4.5L16.5 9.5" '
                'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/></svg>')
    parts = [f'<section id="plugin-{pid}" class="{SEVERITIES[severity].lower()} finding-card">',
             '<header class="finding-header">',
             f'<p class="finding-meta"><strong>{SEVERITIES[severity]}</strong> · Plugin {pid}</p>',
             f'<h2>{e(" / ".join(sorted({f.name for f in findings})))}</h2>',
             f'<p class="finding-facts"><span><strong>{host_count}</strong> hosts</span>'
             f'<span><strong>{len(cves)}</strong> unique CVEs</span>'
             f'<span><strong>{rpm_count}</strong> RPM packages</span>'
             f'<span><strong>{len(findings)}</strong> finding instances</span></p></header>',
             f'<p class="finding-action">{icon}{action}</p>']
    if action == "Awaiting RPM Fix":
        parts.append('<p>No RPM update target covers the remaining findings in this scan.</p>')
    for solution in sorted({f.solution for f in findings} - {""}):
        parts.append(f'<p>{e(solution)}</p>')
    if packages:
        rows = []
        for package in packages:
            relevant = [a for a in assessments if package in a.finding.packages]
            rows.append([e(package.installed), e(package.required), '<br>'.join(
                f'{e(STATUS_LABELS[status])}: {len(hosts)} hosts'
                for status, hosts in host_statuses(relevant, package).items()),
                'Yes' if any(update_recommended(a, package) for a in relevant) else 'No'])
        parts.extend(['<h3>RPM comparison</h3>', html_table(
            ['Installed', 'Nessus requires', 'Assessment / scope', 'Update recommended'], rows, 'rpm-comparison')])
    details = coverage_details(assessments)
    if details:
        parts.append('<div class="assessment-evidence"><h3>Documented false-positive assessments</h3>')
        for rule_id in sorted({r for a in assessments for r in a.rule_ids}):
            rule = data.rules[rule_id]
            parts.extend([f'<p><strong>{e(rule_id)}:</strong> {e(rule["reason"])}</p>',
                          f'<p>Reviewed by {e(rule["reviewed_by"])} on {e(rule["reviewed_on"])}</p>'])
            if rule.get('review_after'):
                parts.append(f'<p>Review after: {e(rule["review_after"])}</p>')
            parts.append('<ul>' + ''.join(f'<li>{html_link(item["url"], item["title"])}</li>'
                                          for item in rule['evidence']) + '</ul>')
        parts.append('<p><strong>Assessment coverage</strong></p><ul>' +
                     ''.join(f'<li>{e(detail)}</li>' for detail in details) + '</ul></div>')
    if cves:
        parts.append('<p><strong>CVEs:</strong> ' + ', '.join(
            html_link('https://www.cve.org/CVERecord?id=' + quote(cve, safe=''), cve) for cve in cves) + '</p>')
    links = sorted({url for f in findings for url in f.links})
    if links:
        parts.append('<h3>Advisories and references</h3><ul class="finding-references">' + ''.join(
            f'<li>{html_link(url, url)}</li>' for url in links) + '</ul>')
    parts.append('<p>' + ' · '.join(f'{e(STATUS_LABELS[status])}: {len(hosts)} hosts'
                                  for status, hosts in host_statuses(assessments).items()) + '</p>')
    parts.append(render_host_table(assessments))
    parts.append('<h3>Scanner details</h3><dl>')
    for label, attr in (("Synopsis", "synopsis"), ("Scanner risk factor", "risk_factor")):
        values = sorted({getattr(f, attr) for f in findings} - {""})
        if values:
            parts.append(f'<dt>{label}</dt><dd>' + '<br>'.join(e(value) for value in values) + '</dd>')
    group_hosts = defaultdict(set)
    for finding in findings:
        for group in data.scan.hosts[finding.host_key].groups or ("ungrouped",):
            group_hosts[group].add(finding.host_key)
    parts.append('<dt>Groups (may overlap)</dt><dd>' + e(', '.join(
        f'{group}: {len(hosts)}' for group, hosts in sorted(group_hosts.items()))) + '</dd></dl>')
    if include_output:
        outputs = defaultdict(set)
        for finding in findings:
            outputs[finding.output].add(finding.host_key)
        for output, hosts in sorted(outputs.items()):
            parts.append('<h3>Plugin output</h3><p>Hosts: ' + e(', '.join(sorted(hosts, key=host_sort_key))) +
                         f'</p><pre>{e(output or "(not supplied)")}</pre>')
    parts.append('</section>')
    return '\n'.join(parts)


def render_html(data: ReportData, include_output: bool = False) -> str:
    e = escape
    severity_rows = []
    for severity in range(4, -1, -1):
        subset = [a for a in data.assessments if a.finding.severity == severity]
        counts = Counter(a.status() for a in subset)
        severity_rows.append([e(SEVERITIES[severity]), str(len({a.finding.plugin_id for a in subset})), str(len(subset)),
                              str(counts['open']), str(counts['partial']), str(counts['false_positive']), str(counts['informational'])])
    parts = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
             f'<title>{e(data.report_title)}</title><style>' + STYLE + '</style></head><body>',
             f'<h1>{e(data.report_title)}</h1><p>Vulnerability distribution, package requirements, and documented assessments.</p>',
             '<h2>Severity and assessment</h2>',
             render_severity_charts(severity_chart_counts(data.assessments), len(data.rollups.cve_ids),
                                    len(data.rollups.recommended_rpms), len(data.scan.hosts),
                                    show_false_positives=data.show_false_positives),
             html_table(
                 ['Severity', 'Distinct plugins', 'Instances', 'Open', 'Partial', 'False positive', 'Info'], severity_rows),
             html_table(["Scan summary", "Value"], [[e(k), e(v)] for k, v in data.summary()]),
             '<p class="muted">Original scanner observations remain intact. Informational findings are excluded from remediation counts. '
             'Partially adjudicated findings still require review. Group memberships may overlap.</p>']
    for warning in data.warnings:
        parts.append(f'<p class="notice">{e(warning)}</p>')
    parts.extend(['<h2>Vulnerability rollups</h2>', f'<p>{e(COUNT_NOTE)}</p>',
                  html_table(['Reporting unit', 'Count'], [[e(k), e(v)] for k, v in data.rollups.observed_rows()]),
                  '<h2>RPM remediation potential</h2>', f'<p>{e(REMEDIATION_NOTE)}</p>',
                  html_table(['Metric', 'Count / coverage'], [[e(k), e(v)] for k, v in data.rollups.remediation_rows()])])
    ordered_plugins = data.plugin_order()
    if data.include_index:
        parts.extend(['<h2>Findings index — severity order</h2>',
                      '<p>Critical, High, Medium, Low, then Informational. Plugin IDs sort within each severity. '
                      'Detailed findings follow the complete index in the same order.</p>'])
        for severity in range(4, -1, -1):
            plugin_ids = [pid for pid in ordered_plugins
                          if max(a.finding.severity for a in data.plugins[pid]) == severity]
            if not plugin_ids:
                continue
            label = SEVERITIES[severity]
            parts.append(f'<h3>{label} — {len(plugin_ids)} unique plugins</h3>')
            parts.append(html_table([f'{label} plugins', 'Severity', 'Hosts'], [
                [f'<a href="#plugin-{pid}">{pid} — {e(data.plugins[pid][0].finding.name)}</a>',
                 label, str(len({a.finding.host_key for a in data.plugins[pid]}))]
                for pid in plugin_ids], 'finding-index'))
    parts.append('<h2 class="finding-details-heading">Detailed findings — severity order</h2>')
    previous_severity = None
    for pid in ordered_plugins:
        assessments = data.plugins[pid]
        findings = [a.finding for a in assessments]
        severity = max(f.severity for f in findings)
        if severity != previous_severity:
            parts.append(f'<h2>{SEVERITIES[severity]} findings</h2>')
            previous_severity = severity
        parts.append(render_finding_detail(data, pid, include_output))
    parts.append('</body></html>')
    return '\n'.join(parts) + '\n'
