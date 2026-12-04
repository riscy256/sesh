"""Self-contained severity bars, shared by HTML and its printed PDF."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from html import escape

from .models import Assessment, SEVERITIES
from .rollups import awaiting_rpm_fix


@dataclass(frozen=True)
class SeverityCharts:
    reported: dict[int, int]
    false_positive: dict[int, int]
    active: dict[int, int]
    rpm: dict[int, int]
    awaiting: dict[int, int]
    partial: int
    informational: int
    scale_max: int


def severity_chart_counts(assessments: list[Assessment]) -> SeverityCharts:
    plugins = defaultdict(list)
    for assessment in assessments:
        plugins[assessment.finding.plugin_id].append(assessment)
    reported, false_positive, active, awaiting = Counter(), Counter(), Counter(), Counter()
    rpm = Counter()
    partial = informational = 0
    for occurrences in plugins.values():
        vulnerabilities = [a for a in occurrences if a.finding.severity > 0]
        if not vulnerabilities:
            informational += 1
            continue
        severity = max(a.finding.severity for a in vulnerabilities)
        reported[severity] += 1
        states = {a.status() for a in vulnerabilities}
        if states == {"false_positive"}:
            false_positive[severity] += 1
        else:
            active[severity] += 1
            if any(awaiting_rpm_fix(a) for a in vulnerabilities):
                awaiting[severity] += 1
            else:
                rpm[severity] += 1
            if "partial" in states or "false_positive" in states:
                partial += 1
    largest = max(reported.values(), default=1)
    magnitude = 10 ** (len(str(largest)) - 1)
    scale_max = next(step * magnitude for step in (1, 2, 5, 10) if step * magnitude >= largest)
    return SeverityCharts(dict(reported), dict(false_positive), dict(active), dict(rpm), dict(awaiting), partial, informational, scale_max)


def render_severity_charts(charts: SeverityCharts, unique_cves: int, rpm_updates: int, hosts: int,
                           *, show_false_positives: bool = False) -> str:
    parts = ['<div class="severity-dashboard" aria-label="Severity and assessment charts">',
             '<p class="chart-unit">Unique vulnerability plugin IDs</p>', '<div class="chart-metrics">']
    for label, value in (("Unique plugin IDs", sum(charts.reported.values())),
                         ("Unique CVE IDs", unique_cves), ("RPM packages to update", rpm_updates)):
        parts.append(f'<div><span>{label}</span><strong>{value:,}</strong></div>')
    parts.append('</div><div class="chart-panels">')
    panels = [("Scan reported", "Unique vulnerability plugin IDs", charts.reported)]
    if show_false_positives:
        panels.append(("Documented false positives", "Fully covered plugin IDs", charts.false_positive))
    panels.extend([("Remediated by RPM", "RPM update targets available", charts.rpm),
                   ("Awaiting RPM Fix", "No RPM update target in scan", charts.awaiting)])
    for title, caption, counts in panels:
        total = sum(counts.values())
        parts.extend([f'<div class="chart-panel" aria-label="{escape(title)}">', f'<h3>{title}</h3>',
                      f'<div class="chart-total">{total:,}</div>', f'<p class="chart-caption">{caption}</p>',
                      f'<div class="severity-bars" role="img" aria-label="{escape(title)}; ' +
                      '; '.join(f'{SEVERITIES[s]}: {counts.get(s, 0)}' for s in range(4, 0, -1)) +
                      f' unique plugin IDs; shared scale 0 to {charts.scale_max}">'])
        for severity in range(4, 0, -1):
            count = counts.get(severity, 0)
            width = 100 * count / charts.scale_max
            parts.append(
                f'<div class="chart-row" aria-hidden="true"><span class="chart-label">{SEVERITIES[severity]}</span>'
                f'<div class="chart-track"><span class="chart-bar severity-{severity}" style="width:{width:.6f}%"></span></div>'
                f'<span class="chart-count">{count:,}</span></div>')
        parts.append(f'<div class="chart-axis" aria-hidden="true"><span>0</span><span>{charts.scale_max:,}</span></div>')
        parts.append('<p class="chart-axis-label">Unique plugin IDs</p></div></div>')
    parts.extend(['</div>', f'<p class="chart-footnote">Informational-only plugin IDs: {charts.informational:,} '
                  f'(excluded from these charts) · {hosts:,} hosts</p>',
                  '<p class="chart-footnote">Each plugin counts once at its highest observed vulnerability severity. '
                  'Remediated by RPM means all unresolved components have RPM update targets in the scan; '
                  'it does not mean updates have been installed. Awaiting RPM Fix means at least one unresolved '
                  'component lacks an RPM update target, including missing or incomplete RPM evidence.</p>'])
    if show_false_positives:
        parts.append(f'<p class="chart-footnote">Partially adjudicated plugin IDs: {charts.partial:,}; '
                     'classified by their remaining unresolved components.</p>')
    parts.append('</div>')
    return '\n'.join(parts)


CHART_STYLE = """
.severity-dashboard { margin: .7rem 0 1.4rem; }
.chart-unit, .chart-caption, .chart-footnote, .chart-axis-label { color: #52606c; }
.chart-unit { margin: 0 0 1rem; }
.chart-metrics { display: flex; gap: 1.5rem; padding: 0 0 1rem; margin-bottom: 1.4rem; border-bottom: 1px solid #8885; }
.chart-metrics > div { flex: 1; min-width: 0; }
.chart-metrics span { display: block; font-size: .85rem; }
.chart-metrics strong { display: block; font-size: 1.6rem; font-variant-numeric: tabular-nums; }
.chart-panels { display: flex; gap: 1.5rem; }
.chart-panel { flex: 1; min-width: 0; }
.chart-panel h3 { font-size: 1rem; min-height: 2.6em; margin: 0 0 .25rem; }
.chart-total { font-size: 2rem; font-weight: 600; font-variant-numeric: tabular-nums; }
.chart-caption { font-size: .8rem; min-height: 2.6em; margin: .2rem 0 .8rem; }
.chart-row { display: flex; align-items: center; gap: .5rem; margin: .8rem 0; }
.chart-label { flex: 0 0 4.6em; font-size: .85rem; }
.chart-track { flex: 1; min-width: 0; height: .85rem; background: #8882; }
.chart-bar { display: block; height: 100%; }
.chart-bar.severity-4 { background: #dc4545; }
.chart-bar.severity-3 { background: #e58a16; }
.chart-bar.severity-2 { background: #c5a400; }
.chart-bar.severity-1 { background: #3286c2; }
.chart-count { flex: 0 0 3.5em; text-align: right; font-size: .85rem; font-variant-numeric: tabular-nums; }
.chart-axis { display: flex; justify-content: space-between; margin: 0 4em 0 5.1em; font-size: .75rem; color: #52606c; }
.chart-axis-label { text-align: center; font-size: .75rem; margin: .35rem 0 0; }
.chart-footnote { font-size: .8rem; margin: .8rem 0 0; }
@media (prefers-color-scheme: dark) {
  .chart-unit, .chart-caption, .chart-footnote, .chart-axis, .chart-axis-label { color: #bdc7d0; }
}
@media screen and (max-width: 700px) {
  .chart-panels { flex-direction: column; gap: 1.2rem; }
  .chart-panel h3, .chart-caption { min-height: 0; }
  .chart-metrics { gap: .7rem; }
}
@media print {
  .severity-dashboard { break-inside: avoid; }
  .chart-panels { gap: 9pt; }
  .chart-metrics { gap: 12pt; }
  .chart-panel h3 { font-size: 9pt; }
  .chart-label, .chart-count, .chart-caption { font-size: 8pt; }
  .chart-row { gap: 3pt; }
  .chart-count { flex-basis: 2.5em; }
  .chart-axis { margin-left: 5.3em; margin-right: 3em; }
  .chart-axis, .chart-axis-label, .chart-footnote { font-size: 7.5pt; }
  .chart-unit, .chart-caption, .chart-footnote, .chart-axis, .chart-axis-label { color: #52606c; }
  .chart-track, .chart-bar { print-color-adjust: exact; }
}
"""
