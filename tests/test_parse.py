"""Phase 1 tests: parse XML -> normalized JSON."""
from pathlib import Path

import pytest

from applocker import ParseError, parse_policy

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


# --- Schema and metadata -----------------------------------------------------

def test_returns_schema_version_1():
    result = parse_policy(load("minimal_exe_allow.xml"))
    assert result["metadata"]["schema_version"] == 1


def test_metadata_has_parsed_at():
    result = parse_policy(load("minimal_exe_allow.xml"))
    assert result["metadata"]["parsed_at"]


def test_metadata_includes_source_file_when_provided():
    result = parse_policy(load("minimal_exe_allow.xml"), source_file="x.xml")
    assert result["metadata"]["source_file"] == "x.xml"


# --- Collection parsing ------------------------------------------------------

def test_minimal_has_one_exe_collection_enabled():
    result = parse_policy(load("minimal_exe_allow.xml"))
    assert len(result["collections"]) == 1
    coll = result["collections"][0]
    assert coll["type"] == "Exe"
    assert coll["enforcement_mode"] == "Enabled"
    assert coll["rule_count"] == 1


def test_full_policy_has_all_five_collections():
    result = parse_policy(load("full_policy.xml"))
    types = {c["type"] for c in result["collections"]}
    assert types == {"Exe", "Msi", "Script", "Dll", "Appx"}


def test_full_policy_preserves_enforcement_modes():
    result = parse_policy(load("full_policy.xml"))
    by_type = {c["type"]: c["enforcement_mode"] for c in result["collections"]}
    assert by_type["Exe"] == "Enabled"
    assert by_type["Script"] == "AuditOnly"
    assert by_type["Dll"] == "NotConfigured"


def test_not_configured_collection_with_no_rules():
    result = parse_policy(load("not_configured.xml"))
    assert all(c["enforcement_mode"] == "NotConfigured" for c in result["collections"])
    assert all(c["rule_count"] == 0 for c in result["collections"])
    assert result["rules"] == []


# --- Rule fields -------------------------------------------------------------

def test_minimal_rule_core_fields():
    rule = parse_policy(load("minimal_exe_allow.xml"))["rules"][0]
    assert rule["collection"] == "Exe"
    assert rule["rule_type"] == "FilePath"
    assert rule["action"] == "Allow"
    assert rule["user_or_group_sid"] == "S-1-1-0"
    assert rule["name"] == "(Default Rule) All files"


def test_minimal_rule_id_is_stable_string():
    r1 = parse_policy(load("minimal_exe_allow.xml"))["rules"][0]
    r2 = parse_policy(load("minimal_exe_allow.xml"))["rules"][0]
    assert isinstance(r1["id"], str)
    assert r1["id"] == r2["id"]


def test_path_condition_normalized():
    rule = parse_policy(load("minimal_exe_allow.xml"))["rules"][0]
    assert rule["conditions"] == [{"type": "path", "path": "*"}]
    assert rule["exceptions"] == []


def test_publisher_condition_normalized():
    rules = parse_policy(load("full_policy.xml"))["rules"]
    pub_rules = [r for r in rules if r["rule_type"] == "FilePublisher"]
    assert pub_rules
    cond = pub_rules[0]["conditions"][0]
    assert cond["type"] == "publisher"
    assert "publisher" in cond
    assert "product" in cond
    assert "binary" in cond
    assert "version_min" in cond
    assert "version_max" in cond


def test_hash_condition_normalized():
    rules = parse_policy(load("full_policy.xml"))["rules"]
    hash_rules = [r for r in rules if r["rule_type"] == "FileHash"]
    assert hash_rules
    cond = hash_rules[0]["conditions"][0]
    assert cond["type"] == "hash"
    assert cond["hashes"]
    h0 = cond["hashes"][0]
    assert h0["algorithm"] == "SHA256"
    assert h0["data"].startswith("0x")
    assert h0["source_file"] == "evil.exe"
    assert h0["source_length"] == 123456


def test_summary_present_for_each_rule_type():
    rules = parse_policy(load("full_policy.xml"))["rules"]
    by_type = {r["rule_type"]: r for r in rules}
    assert by_type["FilePath"]["summary"]
    assert by_type["FilePublisher"]["summary"]
    assert by_type["FileHash"]["summary"]


# --- Exceptions --------------------------------------------------------------

def test_path_rule_with_path_exception():
    rules = parse_policy(load("full_policy.xml"))["rules"]
    target = next(r for r in rules if r["name"] == "All files in Program Files")
    assert target["exceptions"] == [{"type": "path", "path": "%PROGRAMFILES%\\BadVendor\\*"}]


def test_mixed_type_exceptions_supported():
    rules = parse_policy(load("with_exceptions.xml"))["rules"]
    target = next(r for r in rules if r["name"] == "Allow with mixed exceptions")
    types = [e["type"] for e in target["exceptions"]]
    assert "path" in types
    assert "hash" in types


def test_deny_rule_can_have_exceptions():
    rules = parse_policy(load("with_exceptions.xml"))["rules"]
    deny = next(r for r in rules if r["action"] == "Deny")
    assert deny["exceptions"]


# --- SID resolution ----------------------------------------------------------

def test_well_known_sid_everyone_resolves():
    rule = parse_policy(load("minimal_exe_allow.xml"))["rules"][0]
    assert rule["user_or_group_name"] == "Everyone"


def test_well_known_sid_admins_resolves():
    rules = parse_policy(load("full_policy.xml"))["rules"]
    admin_rule = next(r for r in rules if r["user_or_group_sid"] == "S-1-5-32-544")
    assert admin_rule["user_or_group_name"] == "BUILTIN\\Administrators"


def test_unknown_sid_resolves_to_none():
    rules = parse_policy(load("full_policy.xml"))["rules"]
    custom = next(r for r in rules if r["user_or_group_sid"].startswith("S-1-5-21"))
    assert custom["user_or_group_name"] is None


# --- Security ----------------------------------------------------------------

def test_doctype_xml_is_rejected():
    with pytest.raises(ParseError):
        parse_policy(load("with_doctype.xml"))


def test_invalid_xml_raises_parse_error():
    with pytest.raises(ParseError):
        parse_policy(b"<not-xml")


def test_wrong_root_element_raises_parse_error():
    with pytest.raises(ParseError):
        parse_policy(b"<NotAppLocker/>")


# --- Rule count consistency --------------------------------------------------

def test_rule_count_matches_collection_metadata():
    result = parse_policy(load("full_policy.xml"))
    by_type_meta = {c["type"]: c["rule_count"] for c in result["collections"]}
    by_type_actual = {}
    for r in result["rules"]:
        by_type_actual[r["collection"]] = by_type_actual.get(r["collection"], 0) + 1
    for t, count in by_type_actual.items():
        assert by_type_meta[t] == count
