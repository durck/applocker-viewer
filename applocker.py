#!/usr/bin/env python3
"""AppLocker policy XML parser/viewer/analyzer (stdlib-only)."""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from xml.etree import ElementTree as ET

SCHEMA_VERSION = 1

WELL_KNOWN_SIDS: dict[str, str] = {
    "S-1-1-0": "Everyone",
    "S-1-5-11": "NT AUTHORITY\\Authenticated Users",
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-546": "BUILTIN\\Guests",
    "S-1-5-32-547": "BUILTIN\\Power Users",
    "S-1-5-32-551": "BUILTIN\\Backup Operators",
    "S-1-5-32-555": "BUILTIN\\Remote Desktop Users",
    "S-1-5-32-559": "BUILTIN\\Performance Log Users",
    "S-1-5-32-562": "BUILTIN\\Distributed COM Users",
}

VALID_COLLECTIONS = {"Exe", "Msi", "Script", "Dll", "Appx"}
RULE_TAG_TO_TYPE = {
    "FilePathRule": "FilePath",
    "FilePublisherRule": "FilePublisher",
    "FileHashRule": "FileHash",
}


class ParseError(Exception):
    """Raised when AppLocker XML cannot be parsed safely."""


# --- XXE pre-check -----------------------------------------------------------

def _check_xxe(raw: bytes) -> None:
    head = raw[:8192].lower()
    if b"<!doctype" in head or b"<!entity" in head:
        raise ParseError("XML contains DOCTYPE/ENTITY declaration; refusing to parse (XXE prevention).")


# --- Condition normalization -------------------------------------------------

def _parse_condition(elem: ET.Element) -> dict[str, Any] | None:
    if elem.tag == "FilePathCondition":
        return {"type": "path", "path": elem.get("Path", "")}
    if elem.tag == "FilePublisherCondition":
        version_range = elem.find("BinaryVersionRange")
        return {
            "type": "publisher",
            "publisher": elem.get("PublisherName", ""),
            "product": elem.get("ProductName", ""),
            "binary": elem.get("BinaryName", ""),
            "version_min": version_range.get("LowSection", "*") if version_range is not None else "*",
            "version_max": version_range.get("HighSection", "*") if version_range is not None else "*",
        }
    if elem.tag == "FileHashCondition":
        hashes = []
        for h in elem.findall("FileHash"):
            length_attr = h.get("SourceFileLength", "0") or "0"
            try:
                length = int(length_attr)
            except ValueError:
                length = 0
            hashes.append({
                "algorithm": h.get("Type", ""),
                "data": h.get("Data", ""),
                "source_file": h.get("SourceFileName", ""),
                "source_length": length,
            })
        return {"type": "hash", "hashes": hashes}
    return None


def _parse_conditions(container: ET.Element | None) -> list[dict[str, Any]]:
    if container is None:
        return []
    out = []
    for child in container:
        cond = _parse_condition(child)
        if cond is not None:
            out.append(cond)
    return out


# --- Rule helpers ------------------------------------------------------------

def _summary(rule_type: str, conditions: list[dict[str, Any]]) -> str:
    if not conditions:
        return ""
    c = conditions[0]
    if c["type"] == "path":
        return c.get("path", "")
    if c["type"] == "publisher":
        parts = [c.get("publisher") or "*", c.get("product") or "*", c.get("binary") or "*"]
        return " \\ ".join(parts)
    if c["type"] == "hash":
        hashes = c.get("hashes") or []
        if hashes:
            h = hashes[0]
            return f"{h.get('source_file', '')} ({h.get('algorithm', '')})"
    return ""


def _stable_id(*, collection: str, rule_type: str, action: str, sid: str,
               conditions: list[dict[str, Any]], exceptions: list[dict[str, Any]]) -> str:
    canonical = json.dumps(
        {"c": collection, "t": rule_type, "a": action, "s": sid,
         "cond": conditions, "exc": exceptions},
        sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha1(canonical.encode("utf-8")).hexdigest()[:16]


def _resolve_sid(sid: str) -> str | None:
    return WELL_KNOWN_SIDS.get(sid)


def _parse_rule(elem: ET.Element, collection_type: str) -> dict[str, Any] | None:
    rule_type = RULE_TAG_TO_TYPE.get(elem.tag)
    if rule_type is None:
        return None
    sid = elem.get("UserOrGroupSid", "")
    action = elem.get("Action", "")
    conditions = _parse_conditions(elem.find("Conditions"))
    exceptions = _parse_conditions(elem.find("Exceptions"))
    return {
        "id": _stable_id(
            collection=collection_type, rule_type=rule_type, action=action,
            sid=sid, conditions=conditions, exceptions=exceptions,
        ),
        "collection": collection_type,
        "rule_type": rule_type,
        "action": action,
        "name": elem.get("Name", ""),
        "description": elem.get("Description", ""),
        "user_or_group_sid": sid,
        "user_or_group_name": _resolve_sid(sid),
        "conditions": conditions,
        "exceptions": exceptions,
        "summary": _summary(rule_type, conditions),
    }


# --- Public API --------------------------------------------------------------

def parse_policy(source: bytes | str, source_file: str | None = None) -> dict[str, Any]:
    raw = source.encode("utf-8") if isinstance(source, str) else source
    _check_xxe(raw)
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as e:
        raise ParseError(f"Invalid XML: {e}") from e

    if root.tag != "AppLockerPolicy":
        raise ParseError(f"Root element is {root.tag!r}, expected 'AppLockerPolicy'.")

    collections: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []

    for coll_elem in root.findall("RuleCollection"):
        coll_type = coll_elem.get("Type", "")
        if coll_type not in VALID_COLLECTIONS:
            continue
        enforcement = coll_elem.get("EnforcementMode", "NotConfigured")
        coll_rule_count = 0
        for child in coll_elem:
            if child.tag in RULE_TAG_TO_TYPE:
                rule = _parse_rule(child, coll_type)
                if rule is not None:
                    rules.append(rule)
                    coll_rule_count += 1
        collections.append({
            "type": coll_type,
            "enforcement_mode": enforcement,
            "rule_count": coll_rule_count,
        })

    return {
        "metadata": {
            "schema_version": SCHEMA_VERSION,
            "source_file": source_file,
            "parsed_at": datetime.now(timezone.utc).isoformat(),
        },
        "collections": collections,
        "rules": rules,
    }


# --- Risk analysis (atomic flags) --------------------------------------------

USER_WRITABLE_SUBSTRINGS = (
    "\\windows\\temp",
    "\\windows\\tasks",
    "\\windows\\tracing",
    "\\windows\\system32\\spool\\drivers\\color",
    "\\windows\\system32\\spool\\printers",
    "\\windows\\system32\\spool\\servers",
    "\\windows\\system32\\tasks",
    "\\windows\\system32\\fxstmp",
    "\\windows\\system32\\com\\dmp",
    "\\windows\\registration\\crmlog",
    "\\windows\\debug\\wia",
    "%temp%",
    "%tmp%",
    "%appdata%",
    "%localappdata%",
    "\\appdata\\local",
    "\\appdata\\roaming",
    "\\appdata\\locallow",
    "%programdata%",
    "\\programdata\\",
    "\\users\\public",
)

LOLBIN_BASENAMES = frozenset({
    "atbroker.exe", "bash.exe", "cdb.exe", "cmstp.exe", "control.exe",
    "cscript.exe", "dnscmd.exe", "forfiles.exe", "hh.exe", "ieexec.exe",
    "installutil.exe", "mavinject.exe", "msbuild.exe", "msdt.exe", "mshta.exe",
    "odbcconf.exe", "pcwrun.exe", "presentationhost.exe", "regasm.exe",
    "regsvcs.exe", "regsvr32.exe", "rundll32.exe", "scriptrunner.exe",
    "syncappvpublishingserver.exe", "te.exe", "verclsid.exe", "wmic.exe",
    "wscript.exe", "wsl.exe", "xwizard.exe",
})

KNOWN_RISK_FLAGS = frozenset({
    "audit_only", "user_writable_path", "broad_wildcard_path", "wildcard_path",
    "wildcard_publisher", "lolbin_path", "has_exceptions", "non_everyone_sid",
})

EVERYONE_SID = "S-1-1-0"


def _normalize_path_for_match(path: str) -> str:
    """Lowercase and expand the `%WINDIR%`/`%SYSTEMROOT%` envvars to a literal
    path so substring checks against `\\windows\\...` work consistently."""
    p = path.lower()
    p = p.replace("%systemroot%", "\\windows")
    p = p.replace("%windir%", "\\windows")
    return p


def _is_user_writable_path(path: str) -> bool:
    if not path:
        return False
    p = _normalize_path_for_match(path)
    return any(sub in p for sub in USER_WRITABLE_SUBSTRINGS)


def _is_broad_wildcard_path(path: str) -> bool:
    if not path:
        return False
    if path.startswith("*"):
        return True
    return "\\*\\" in path


def _is_wildcard_path(path: str) -> bool:
    return bool(path) and "*" in path


def _is_lolbin_path(path: str) -> bool:
    if not path:
        return False
    sep = max(path.rfind("\\"), path.rfind("/"))
    basename = (path[sep + 1:] if sep != -1 else path).lower()
    return basename in LOLBIN_BASENAMES


def _flags_for_rule(rule: dict[str, Any], coll_mode: dict[str, str]) -> list[str]:
    flags: set[str] = set()

    if coll_mode.get(rule.get("collection", "")) == "AuditOnly":
        flags.add("audit_only")
    if rule.get("exceptions"):
        flags.add("has_exceptions")
    if rule.get("user_or_group_sid") and rule["user_or_group_sid"] != EVERYONE_SID:
        flags.add("non_everyone_sid")

    for cond in rule.get("conditions", []):
        ctype = cond.get("type")
        if ctype == "path":
            p = cond.get("path", "")
            if _is_user_writable_path(p):
                flags.add("user_writable_path")
            if _is_broad_wildcard_path(p):
                flags.add("broad_wildcard_path")
            if _is_wildcard_path(p):
                flags.add("wildcard_path")
            if _is_lolbin_path(p):
                flags.add("lolbin_path")
        elif ctype == "publisher":
            pub = (cond.get("publisher") or "").strip()
            if pub == "" or pub == "*":
                flags.add("wildcard_publisher")

    return sorted(flags)


def enrich_with_risk_flags(policy: dict[str, Any]) -> dict[str, Any]:
    coll_mode = {c["type"]: c["enforcement_mode"] for c in policy.get("collections", [])}
    coll_rule_counts = {c["type"]: c.get("rule_count", 0) for c in policy.get("collections", [])}

    policy_flags: list[str] = []
    if coll_rule_counts.get("Dll", 0) == 0:
        policy_flags.append("missing_dll_collection")

    policy.setdefault("metadata", {})["policy_flags"] = policy_flags

    for rule in policy.get("rules", []):
        rule["risk_flags"] = _flags_for_rule(rule, coll_mode)

    return policy


def analyze_summary(policy: dict[str, Any]) -> str:
    """Human-readable analyzer report."""
    enrich_with_risk_flags(policy)
    lines: list[str] = []
    lines.append("=== AppLocker risk analysis ===")
    src = policy.get("metadata", {}).get("source_file") or "<stdin>"
    lines.append(f"source: {src}")
    lines.append("")

    lines.append("Collections:")
    for c in policy.get("collections", []):
        marker = ""
        if c["enforcement_mode"] == "AuditOnly":
            marker = "  [audit_only]"
        elif c["enforcement_mode"] == "NotConfigured":
            marker = "  [not_configured]"
        lines.append(f"  {c['type']:<6} {c['enforcement_mode']:<14} rules={c['rule_count']}{marker}")
    lines.append("")

    pflags = policy.get("metadata", {}).get("policy_flags") or []
    lines.append("Policy-level flags:")
    if pflags:
        for f in pflags:
            lines.append(f"  - {f}")
    else:
        lines.append("  (none)")
    lines.append("")

    by_flag: dict[str, list[dict[str, Any]]] = {}
    for r in policy.get("rules", []):
        for flag in r.get("risk_flags", []):
            by_flag.setdefault(flag, []).append(r)

    lines.append("Rules grouped by risk flag:")
    if not by_flag:
        lines.append("  (no flagged rules)")
    else:
        for flag in sorted(by_flag):
            rules = by_flag[flag]
            lines.append(f"  [{flag}]  {len(rules)} rule(s)")
            for r in rules:
                principal = r.get("user_or_group_name") or r.get("user_or_group_sid", "")
                lines.append(
                    f"    - {r['collection']}/{r['rule_type']} "
                    f"{r['action']} {principal}: {r.get('summary', '')}"
                )
    lines.append("")

    flagged = [r for r in policy.get("rules", []) if r.get("risk_flags")]
    total = len(policy.get("rules", []))
    lines.append(f"Summary: {len(flagged)}/{total} rules flagged.")
    return "\n".join(lines) + "\n"


# --- Filtering ---------------------------------------------------------------

_RULE_TYPE_ALIASES = {
    "path": "FilePath",
    "filepath": "FilePath",
    "publisher": "FilePublisher",
    "filepublisher": "FilePublisher",
    "hash": "FileHash",
    "filehash": "FileHash",
}


def _searchable_blob(rule: dict[str, Any]) -> str:
    parts = [
        rule.get("name", ""),
        rule.get("description", ""),
        rule.get("summary", ""),
        rule.get("user_or_group_sid", ""),
        rule.get("user_or_group_name") or "",
        json.dumps(rule.get("conditions", []), ensure_ascii=False),
        json.dumps(rule.get("exceptions", []), ensure_ascii=False),
    ]
    return "\n".join(parts).lower()


def apply_filters(
    rules: Iterable[dict[str, Any]],
    *,
    action: str | None = None,
    collection: str | None = None,
    rule_type: str | None = None,
    sid: str | None = None,
    search: str | None = None,
    has_exceptions: bool | None = None,
    risky: bool = False,
    flag: str | None = None,
) -> list[dict[str, Any]]:
    norm_action = action.lower() if action else None
    norm_collection = collection.capitalize() if collection else None
    norm_rule_type = _RULE_TYPE_ALIASES.get(rule_type.lower()) if rule_type else None
    norm_search = search.lower() if search else None

    out: list[dict[str, Any]] = []
    for r in rules:
        if norm_action is not None and r.get("action", "").lower() != norm_action:
            continue
        if norm_collection is not None and r.get("collection") != norm_collection:
            continue
        if norm_rule_type is not None and r.get("rule_type") != norm_rule_type:
            continue
        if sid is not None and r.get("user_or_group_sid") != sid:
            continue
        if has_exceptions is True and not r.get("exceptions"):
            continue
        if has_exceptions is False and r.get("exceptions"):
            continue
        if risky and not r.get("risk_flags"):
            continue
        if flag is not None and flag not in (r.get("risk_flags") or []):
            continue
        if norm_search is not None and norm_search not in _searchable_blob(r):
            continue
        out.append(r)
    return out


# --- Emitters ----------------------------------------------------------------

_CSV_COLUMNS = [
    "id", "collection", "action", "rule_type", "name",
    "user_or_group_sid", "user_or_group_name", "summary",
    "exception_count",
]


def emit_json(rules: list[dict[str, Any]]) -> str:
    return json.dumps(rules, indent=2, ensure_ascii=False)


def emit_csv(rules: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for r in rules:
        writer.writerow({
            "id": r.get("id", ""),
            "collection": r.get("collection", ""),
            "action": r.get("action", ""),
            "rule_type": r.get("rule_type", ""),
            "name": r.get("name", ""),
            "user_or_group_sid": r.get("user_or_group_sid", ""),
            "user_or_group_name": r.get("user_or_group_name") or "",
            "summary": r.get("summary", ""),
            "exception_count": len(r.get("exceptions") or []),
        })
    return buf.getvalue()


def _truncate(s: str, width: int) -> str:
    if len(s) <= width:
        return s
    if width <= 2:
        return s[:width]
    return s[: width - 2] + ".."


def emit_table(rules: list[dict[str, Any]]) -> str:
    cols = [
        ("collection", "COLLECTION", 10),
        ("action", "ACTION", 6),
        ("rule_type", "TYPE", 13),
        ("sid_short", "PRINCIPAL", 28),
        ("name", "NAME", 32),
        ("summary", "SUMMARY", 40),
        ("exc", "EXC", 3),
    ]

    def row_for(rule: dict[str, Any]) -> dict[str, str]:
        principal = rule.get("user_or_group_name") or rule.get("user_or_group_sid", "")
        return {
            "collection": rule.get("collection", ""),
            "action": rule.get("action", ""),
            "rule_type": rule.get("rule_type", ""),
            "sid_short": principal,
            "name": rule.get("name", ""),
            "summary": rule.get("summary", ""),
            "exc": str(len(rule.get("exceptions") or []) or ""),
        }

    lines = []
    header = "  ".join(_truncate(label, w).ljust(w) for _, label, w in cols)
    lines.append(header)
    lines.append("  ".join("-" * w for _, _, w in cols))
    for r in rules:
        row = row_for(r)
        lines.append("  ".join(_truncate(row[k], w).ljust(w) for k, _, w in cols))
    return "\n".join(lines) + "\n"


# --- Diff --------------------------------------------------------------------

_RULE_COMPARE_FIELDS = ("action", "name", "description", "conditions", "exceptions")


def _identity_key(rule: dict[str, Any]) -> tuple:
    """Identity key that survives renames/description/action changes — picks
    the semantic anchor of the rule (collection + type + principal + first
    condition). Action is NOT part of identity: flipping a rule from Allow
    to Deny on the same target should be reported as modified, not as
    removed+added."""
    base = (rule["collection"], rule["rule_type"], rule["user_or_group_sid"])
    conds = rule.get("conditions") or []
    if not conds:
        return base + ("__no_condition__",)
    c = conds[0]
    if c["type"] == "path":
        return base + ("path", c.get("path", ""))
    if c["type"] == "publisher":
        return base + ("publisher", c.get("publisher", ""), c.get("product", ""), c.get("binary", ""))
    if c["type"] == "hash":
        hashes = c.get("hashes") or [{}]
        return base + ("hash", hashes[0].get("data", ""))
    return base + (c.get("type", "?"),)


def _rule_changes(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    return [f for f in _RULE_COMPARE_FIELDS if old.get(f) != new.get(f)]


def diff_policies(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Compare two parsed AppLocker policies. Returns added/removed/modified
    rule lists plus a per-collection summary of metadata changes."""
    old_groups: dict[tuple, list[dict[str, Any]]] = {}
    new_groups: dict[tuple, list[dict[str, Any]]] = {}
    for r in old.get("rules", []):
        old_groups.setdefault(_identity_key(r), []).append(r)
    for r in new.get("rules", []):
        new_groups.setdefault(_identity_key(r), []).append(r)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []

    for key in old_groups.keys() | new_groups.keys():
        olds = old_groups.get(key, [])
        news = new_groups.get(key, [])
        pairs = min(len(olds), len(news))
        for i in range(pairs):
            changes = _rule_changes(olds[i], news[i])
            if changes:
                modified.append({"old": olds[i], "new": news[i], "changes": changes})
        if len(olds) > pairs:
            removed.extend(olds[pairs:])
        if len(news) > pairs:
            added.extend(news[pairs:])

    old_coll = {c["type"]: c for c in old.get("collections", [])}
    new_coll = {c["type"]: c for c in new.get("collections", [])}
    collections_diff = []
    for t in sorted(old_coll.keys() | new_coll.keys()):
        o = old_coll.get(t, {"enforcement_mode": "absent", "rule_count": 0})
        n = new_coll.get(t, {"enforcement_mode": "absent", "rule_count": 0})
        collections_diff.append({
            "type": t,
            "enforcement_mode": {"old": o["enforcement_mode"], "new": n["enforcement_mode"]},
            "rule_count": {"old": o["rule_count"], "new": n["rule_count"]},
        })

    return {
        "added": added,
        "removed": removed,
        "modified": modified,
        "collections": collections_diff,
    }


def diff_summary(diff: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("=== AppLocker policy diff ===")
    lines.append(f"added:    {len(diff['added'])}")
    lines.append(f"removed:  {len(diff['removed'])}")
    lines.append(f"modified: {len(diff['modified'])}")
    lines.append("")

    lines.append("Collections:")
    for c in diff["collections"]:
        em_old, em_new = c["enforcement_mode"]["old"], c["enforcement_mode"]["new"]
        rc_old, rc_new = c["rule_count"]["old"], c["rule_count"]["new"]
        marker = "  <-- changed" if (em_old != em_new or rc_old != rc_new) else ""
        lines.append(f"  {c['type']:<6} {em_old} -> {em_new}    rules {rc_old} -> {rc_new}{marker}")
    lines.append("")

    if diff["added"]:
        lines.append("Added:")
        for r in diff["added"]:
            lines.append(f"  + {r['collection']}/{r['rule_type']} {r['action']} "
                         f"{r.get('user_or_group_name') or r['user_or_group_sid']}: "
                         f"{r['name']} :: {r.get('summary', '')}")
        lines.append("")
    if diff["removed"]:
        lines.append("Removed:")
        for r in diff["removed"]:
            lines.append(f"  - {r['collection']}/{r['rule_type']} {r['action']} "
                         f"{r.get('user_or_group_name') or r['user_or_group_sid']}: "
                         f"{r['name']} :: {r.get('summary', '')}")
        lines.append("")
    if diff["modified"]:
        lines.append("Modified:")
        for m in diff["modified"]:
            o, n = m["old"], m["new"]
            lines.append(f"  ~ {o['collection']}/{o['rule_type']} {o['action']} "
                         f"{o.get('user_or_group_name') or o['user_or_group_sid']}: "
                         f"{o['name']!r} -> {n['name']!r}  changes: {', '.join(m['changes'])}")
    return "\n".join(lines) + "\n"


# --- CLI ---------------------------------------------------------------------

def _read_source(path: str) -> tuple[bytes, str | None]:
    if path == "-":
        return sys.stdin.buffer.read(), None
    p = Path(path)
    return p.read_bytes(), str(p)


def cmd_parse(args: argparse.Namespace) -> int:
    raw, name = _read_source(args.xml)
    try:
        policy = parse_policy(raw, source_file=name)
    except ParseError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    indent = 2 if args.pretty else None
    json.dump(policy, sys.stdout, indent=indent, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


def cmd_filter(args: argparse.Namespace) -> int:
    raw, name = _read_source(args.xml)
    try:
        policy = parse_policy(raw, source_file=name)
    except ParseError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    enrich_with_risk_flags(policy)

    has_exc: bool | None
    if args.has_exceptions:
        has_exc = True
    elif args.no_exceptions:
        has_exc = False
    else:
        has_exc = None

    rules = apply_filters(
        policy["rules"],
        action=args.action,
        collection=args.collection,
        rule_type=args.type,
        sid=args.sid,
        search=args.search,
        has_exceptions=has_exc,
        risky=args.risky,
        flag=args.flag,
    )

    if args.format == "json":
        sys.stdout.write(emit_json(rules) + "\n")
    elif args.format == "csv":
        sys.stdout.write(emit_csv(rules))
    else:
        sys.stdout.write(emit_table(rules))
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    raw, name = _read_source(args.xml)
    try:
        policy = parse_policy(raw, source_file=name)
    except ParseError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    sys.stdout.write(analyze_summary(policy))
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    try:
        old = parse_policy(Path(args.old).read_bytes(), source_file=args.old)
        new = parse_policy(Path(args.new).read_bytes(), source_file=args.new)
    except ParseError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    diff = diff_policies(old, new)
    if args.format == "json":
        json.dump(diff, sys.stdout, indent=2, ensure_ascii=False, default=str)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(diff_summary(diff))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="applocker",
        description="AppLocker policy XML viewer / analyzer.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_parse = sub.add_parser("parse", help="Parse XML and emit normalized JSON.")
    p_parse.add_argument("xml", help="Path to XML file, or '-' for stdin.")
    p_parse.add_argument("--pretty", action="store_true", help="Pretty-print JSON.")
    p_parse.set_defaults(func=cmd_parse)

    p_filter = sub.add_parser("filter", help="Filter rules and emit table/json/csv.")
    p_filter.add_argument("xml", help="Path to XML file, or '-' for stdin.")
    p_filter.add_argument("--action", choices=["allow", "deny"], help="Filter by action.")
    p_filter.add_argument("--collection", choices=["exe", "msi", "script", "dll", "appx"],
                          help="Filter by rule collection.")
    p_filter.add_argument("--type", choices=["path", "publisher", "hash"],
                          help="Filter by rule type.")
    p_filter.add_argument("--sid", help="Filter by exact UserOrGroupSid.")
    p_filter.add_argument("--search", help="Case-insensitive substring search "
                          "across name, description, summary, conditions, exceptions.")
    p_filter.add_argument("--has-exceptions", action="store_true",
                          help="Keep only rules that have exceptions.")
    p_filter.add_argument("--no-exceptions", action="store_true",
                          help="Keep only rules without exceptions.")
    p_filter.add_argument("--risky", action="store_true",
                          help="Keep only rules with at least one risk flag.")
    p_filter.add_argument("--flag", choices=sorted(KNOWN_RISK_FLAGS),
                          help="Keep only rules carrying this specific risk flag.")
    p_filter.add_argument("--format", choices=["table", "json", "csv"], default="table",
                          help="Output format (default: table).")
    p_filter.set_defaults(func=cmd_filter)

    p_analyze = sub.add_parser("analyze", help="Print risk analysis report.")
    p_analyze.add_argument("xml", help="Path to XML file, or '-' for stdin.")
    p_analyze.set_defaults(func=cmd_analyze)

    p_diff = sub.add_parser("diff", help="Diff two AppLocker policies.")
    p_diff.add_argument("old", help="Old policy XML file.")
    p_diff.add_argument("new", help="New policy XML file.")
    p_diff.add_argument("--format", choices=["text", "json"], default="text",
                        help="Output format (default: text).")
    p_diff.set_defaults(func=cmd_diff)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
