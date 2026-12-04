"""Apply evidence-backed decisions to occurrences before aggregation."""

import fnmatch

from .models import Assessment, Scan


def assess(scan: Scan, rules: list[dict]) -> tuple[list[Assessment], set[str]]:
    assessments, matched = [], set()
    by_plugin: dict[int, list[dict]] = {}
    by_cve: dict[str, list[dict]] = {}
    for rule in rules:
        if rule.get("plugin_ids"):
            for plugin_id in rule["plugin_ids"]:
                by_plugin.setdefault(plugin_id, []).append(rule)
        else:
            for cve in rule["cves"]:
                by_cve.setdefault(cve, []).append(rule)
    for finding in scan.findings:
        host = scan.hosts[finding.host_key]
        packages = finding.packages or (None,)
        if finding.packages and not finding.packages_complete:
            packages = (*packages, None)
        coverage = {(package, cve): [] for package in packages for cve in (finding.cves or (None,))}
        candidates = {r["id"]: r for r in by_plugin.get(finding.plugin_id, [])}
        for cve in finding.cves:
            candidates.update({r["id"]: r for r in by_cve.get(cve, [])})
        for rule in candidates.values():
            if finding.severity == 0:
                continue
            if rule.get("hosts") and not any(fnmatch.fnmatchcase(a.casefold(), p.casefold()) for a in host.aliases for p in rule["hosts"]):
                continue
            if rule.get("groups") and not set(host.groups).intersection(rule["groups"]):
                continue
            if rule.get("operating_system") and (not host.operating_system or not fnmatch.fnmatchcase(host.operating_system, rule["operating_system"])):
                continue
            for (package, cve), ids in coverage.items():
                if rule.get("cves") and cve not in rule["cves"]:
                    continue
                if rule.get("installed_rpms") and (package is None or package.installed not in rule["installed_rpms"]):
                    continue
                ids.append(rule["id"])
                matched.add(rule["id"])
        assessments.append(Assessment(finding, {key: tuple(sorted(ids)) for key, ids in coverage.items()}))
    return assessments, matched
