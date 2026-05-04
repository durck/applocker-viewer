"""Phase 3 tests: analyzer with atomic risk_flags."""
from pathlib import Path

import pytest

from applocker import enrich_with_risk_flags, parse_policy

FIXTURES = Path(__file__).parent / "fixtures"


def _parse(name: str) -> dict:
    return enrich_with_risk_flags(parse_policy((FIXTURES / name).read_bytes()))


def _rule(policy: dict, name: str) -> dict:
    return next(r for r in policy["rules"] if r["name"] == name)


# --- audit_only (inherited from collection) ----------------------------------

def test_audit_only_flag_inherited_from_collection():
    policy = _parse("risky_policy.xml")
    # All rules in risky_policy.xml are in AuditOnly Exe collection
    for r in policy["rules"]:
        if r["collection"] == "Exe":
            assert "audit_only" in r["risk_flags"]


def test_audit_only_not_set_when_collection_enabled():
    policy = _parse("safe_policy.xml")
    for r in policy["rules"]:
        assert "audit_only" not in r["risk_flags"]


# --- user_writable_path ------------------------------------------------------

def test_user_writable_temp_detected():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "User-writable Temp")
    assert "user_writable_path" in r["risk_flags"]


def test_user_writable_appdata_detected():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "User-writable AppData")
    assert "user_writable_path" in r["risk_flags"]


def test_user_writable_not_set_for_program_files():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Plain safe path")
    assert "user_writable_path" not in r["risk_flags"]


# --- broad_wildcard_path -----------------------------------------------------

def test_broad_wildcard_when_path_starts_with_star():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Broad wildcard prefix")
    assert "broad_wildcard_path" in r["risk_flags"]


def test_broad_wildcard_when_path_has_star_in_middle():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Broad wildcard middle")
    assert "broad_wildcard_path" in r["risk_flags"]


def test_trailing_wildcard_alone_is_not_broad():
    """C:\\App\\* is a normal allow, only flagged if it's also user-writable."""
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Has exceptions")  # path is "C:\\App\\*"
    assert "broad_wildcard_path" not in r["risk_flags"]


def test_specific_path_not_broad():
    policy = _parse("safe_policy.xml")
    r = _rule(policy, "Vendor binary")
    assert "broad_wildcard_path" not in r["risk_flags"]


# --- wildcard_path (any '*') -------------------------------------------------

def test_wildcard_path_set_for_trailing_wildcard():
    """C:\\App\\* must trip wildcard_path (any '*'), but not broad_wildcard_path."""
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Has exceptions")  # path is "C:\\App\\*"
    assert "wildcard_path" in r["risk_flags"]
    assert "broad_wildcard_path" not in r["risk_flags"]


def test_wildcard_path_set_when_path_starts_with_star():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Broad wildcard prefix")
    assert "wildcard_path" in r["risk_flags"]


def test_wildcard_path_set_when_path_has_star_in_middle():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Broad wildcard middle")
    assert "wildcard_path" in r["risk_flags"]


def test_wildcard_path_not_set_for_specific_path():
    policy = _parse("safe_policy.xml")
    r = _rule(policy, "Vendor binary")
    assert "wildcard_path" not in r["risk_flags"]


def test_broad_paths_also_have_wildcard_path():
    """Every rule that's broad_wildcard_path is also wildcard_path."""
    policy = _parse("risky_policy.xml")
    for r in policy["rules"]:
        if "broad_wildcard_path" in r["risk_flags"]:
            assert "wildcard_path" in r["risk_flags"]


# --- lolbin_path -------------------------------------------------------------

def test_lolbin_mshta_detected():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "LOLBin mshta")
    assert "lolbin_path" in r["risk_flags"]


def test_non_lolbin_basename_not_flagged():
    policy = _parse("safe_policy.xml")
    r = _rule(policy, "Vendor binary")
    assert "lolbin_path" not in r["risk_flags"]


# --- wildcard_publisher ------------------------------------------------------

def test_wildcard_publisher_when_publisher_is_star():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Wildcard publisher")
    assert "wildcard_publisher" in r["risk_flags"]


def test_specific_publisher_no_wildcard_flag():
    policy = _parse("safe_policy.xml")
    r = _rule(policy, "Specific publisher")
    assert "wildcard_publisher" not in r["risk_flags"]


# --- has_exceptions ----------------------------------------------------------

def test_has_exceptions_flag_present():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Has exceptions")
    assert "has_exceptions" in r["risk_flags"]


def test_no_exceptions_no_flag():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Plain safe path")
    assert "has_exceptions" not in r["risk_flags"]


# --- non_everyone_sid --------------------------------------------------------

def test_non_everyone_sid_flagged_for_admins():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Non-everyone admin allow")
    assert "non_everyone_sid" in r["risk_flags"]


def test_everyone_sid_not_flagged():
    policy = _parse("risky_policy.xml")
    r = _rule(policy, "Plain safe path")
    assert "non_everyone_sid" not in r["risk_flags"]


# --- policy-level: missing_dll_collection ------------------------------------

def test_missing_dll_collection_when_no_dll_rules():
    policy = _parse("risky_policy.xml")
    assert "missing_dll_collection" in policy["metadata"]["policy_flags"]


def test_no_missing_dll_when_dll_rules_exist():
    policy = _parse("safe_policy.xml")
    assert "missing_dll_collection" not in policy["metadata"]["policy_flags"]


# --- atomicity contract ------------------------------------------------------

def test_no_combined_flag_names():
    """Atomicity: only the v2 atomic flag names exist, no '_allowed'/'_with_'/'_for_' combos."""
    policy = _parse("risky_policy.xml")
    forbidden_substrings = ["_allowed", "_with_exceptions_for", "_for_everyone"]
    for r in policy["rules"]:
        for flag in r["risk_flags"]:
            for bad in forbidden_substrings:
                assert bad not in flag, f"non-atomic flag found: {flag}"


def test_safe_rule_has_no_risk_flags():
    policy = _parse("safe_policy.xml")
    r = _rule(policy, "Vendor binary")
    assert r["risk_flags"] == []


def test_all_flag_names_are_in_known_set():
    """Lock down the flag vocabulary so we don't accidentally introduce new combos."""
    known = {
        "audit_only", "user_writable_path", "broad_wildcard_path", "wildcard_path",
        "wildcard_publisher", "lolbin_path", "has_exceptions", "non_everyone_sid",
    }
    policy = _parse("risky_policy.xml")
    for r in policy["rules"]:
        for flag in r["risk_flags"]:
            assert flag in known, f"unknown flag: {flag}"


# --- structure ---------------------------------------------------------------

def test_enrich_returns_same_policy_object():
    policy = parse_policy((FIXTURES / "minimal_exe_allow.xml").read_bytes())
    enriched = enrich_with_risk_flags(policy)
    assert enriched is policy
    assert "risk_flags" in policy["rules"][0]


def test_enrich_idempotent():
    """Running enrich twice produces the same flags."""
    policy = parse_policy((FIXTURES / "risky_policy.xml").read_bytes())
    enrich_with_risk_flags(policy)
    first = [list(r["risk_flags"]) for r in policy["rules"]]
    enrich_with_risk_flags(policy)
    second = [list(r["risk_flags"]) for r in policy["rules"]]
    assert first == second
