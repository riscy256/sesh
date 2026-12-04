"""Small, validated JSON configuration; no customer assumptions in code."""

import json
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit


def web_url(value: str) -> bool:
    try:
        url = urlsplit(value)
        return url.scheme in {"https", "http"} and bool(url.hostname) and not any(c.isspace() for c in value)
    except ValueError:
        return False


def load_json(path: Path) -> dict:
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON key: {key}")
            result[key] = value
        return result

    value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return value


def check_keys(value: dict, allowed: set[str], label: str) -> None:
    if not isinstance(value, dict):
        raise ValueError(f"{label}: expected an object")
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"{label}: unknown fields: {', '.join(sorted(unknown))}")


def strings(value, label: str) -> list[str]:
    if not isinstance(value, list) or not value or any(not isinstance(s, str) or not s.strip() for s in value):
        raise ValueError(f"{label}: expected a nonempty list of nonempty strings")
    return value


def load_customer(path: Path | None) -> str:
    if path is None:
        return "Sesh"
    data = load_json(path)
    check_keys(data, {"customerName"}, "customer configuration")
    name = data.get("customerName")
    if not isinstance(name, str) or not name.strip() or not name.isprintable():
        raise ValueError("customerName must be a nonempty, single-line printable string")
    return name.strip()


def load_groups(path: Path | None) -> dict[str, tuple[str, ...]]:
    if path is None:
        return {}
    data = load_json(path)
    check_keys(data, {"groups"}, "configuration")
    groups = data.get("groups", {})
    if not isinstance(groups, dict):
        raise ValueError("groups must be an object mapping group names to host patterns")
    result = {}
    for name, patterns in groups.items():
        if not name.strip():
            raise ValueError("group names must not be empty")
        result[name] = tuple(strings(patterns, f"group {name}"))
    return result


def load_rules(path: Path | None, groups: dict, as_of: date) -> tuple[list[dict], list[str]]:
    if path is None:
        return [], []
    data = load_json(path)
    check_keys(data, {"rules"}, "exceptions")
    rules = data.get("rules")
    if not isinstance(rules, list):
        raise ValueError("exceptions.rules must be a list")
    allowed = {"id", "plugin_ids", "cves", "hosts", "groups", "operating_system", "installed_rpms",
               "covers_entire_finding", "reason", "evidence", "reviewed_by", "reviewed_on", "review_after"}
    active, warnings, seen = [], [], set()
    for rule in rules:
        check_keys(rule, allowed, "exception rule")
        for name in ("id", "reason", "reviewed_by", "reviewed_on"):
            if not isinstance(rule.get(name), str) or not rule[name].strip():
                raise ValueError(f"exception rule requires a nonempty {name}")
        label = rule["id"]
        if label in seen:
            raise ValueError(f"Duplicate exception id: {label}")
        seen.add(label)
        for name in ("cves", "hosts", "groups", "installed_rpms"):
            if name in rule:
                strings(rule[name], f"{label}.{name}")
        if "operating_system" in rule and (not isinstance(rule["operating_system"], str) or not rule["operating_system"].strip()):
            raise ValueError(f"{label}: operating_system must be a nonempty pattern")
        if "plugin_ids" in rule:
            ids = rule["plugin_ids"]
            if not isinstance(ids, list) or not ids or any(type(i) is not int or i <= 0 for i in ids):
                raise ValueError(f"{label}: plugin_ids must contain positive integers")
        if not rule.get("plugin_ids") and not rule.get("cves"):
            raise ValueError(f"{label}: specify plugin_ids or cves")
        if not rule.get("hosts") and not rule.get("groups"):
            raise ValueError(f"{label}: specify hosts or groups")
        if set(rule.get("groups", [])) - set(groups):
            raise ValueError(f"{label}: references undefined groups")
        if "covers_entire_finding" in rule and type(rule["covers_entire_finding"]) is not bool:
            raise ValueError(f"{label}: covers_entire_finding must be boolean")
        if rule.get("covers_entire_finding"):
            if rule.get("cves") or rule.get("installed_rpms"):
                raise ValueError(f"{label}: whole-finding coverage cannot also restrict CVEs or RPMs")
        elif not rule.get("cves"):
            raise ValueError(f"{label}: specify cves, or explicitly set covers_entire_finding to true")
        evidence = rule.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            raise ValueError(f"{label}: at least one evidence link is required")
        for item in evidence:
            check_keys(item, {"title", "url"}, f"{label}.evidence")
            if not isinstance(item.get("title"), str) or not item["title"].strip():
                raise ValueError(f"{label}: evidence requires a title")
            if not isinstance(item.get("url"), str) or not web_url(item["url"]):
                raise ValueError(f"{label}: evidence requires an HTTP(S) URL")
        if "review_after" in rule and not isinstance(rule["review_after"], str):
            raise ValueError(f"{label}: review_after must be an ISO date string")
        reviewed = date.fromisoformat(rule["reviewed_on"])
        review_after = date.fromisoformat(rule["review_after"]) if "review_after" in rule else None
        if review_after and review_after < reviewed:
            raise ValueError(f"{label}: review_after precedes reviewed_on")
        if reviewed > as_of:
            warnings.append(f"{label}: future review date; rule not applied")
        elif review_after and review_after < as_of:
            warnings.append(f"{label}: review date passed; rule not applied")
        else:
            active.append(rule)
    return active, warnings
