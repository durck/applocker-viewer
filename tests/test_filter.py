"""Phase 2 tests: filter rules + emit formats."""
import csv
import io
import json
from pathlib import Path

import pytest

from applocker import (
    apply_filters,
    emit_csv,
    emit_json,
    emit_table,
    parse_policy,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def full_rules():
    return parse_policy((FIXTURES / "full_policy.xml").read_bytes())["rules"]


@pytest.fixture
def exc_rules():
    return parse_policy((FIXTURES / "with_exceptions.xml").read_bytes())["rules"]


# --- Single-axis filters -----------------------------------------------------

def test_filter_by_action_allow(full_rules):
    result = apply_filters(full_rules, action="allow")
    assert result
    assert all(r["action"] == "Allow" for r in result)


def test_filter_by_action_deny(full_rules):
    result = apply_filters(full_rules, action="deny")
    assert result
    assert all(r["action"] == "Deny" for r in result)


def test_filter_action_case_insensitive(full_rules):
    a = apply_filters(full_rules, action="Allow")
    b = apply_filters(full_rules, action="allow")
    assert [r["id"] for r in a] == [r["id"] for r in b]


def test_filter_by_collection(full_rules):
    result = apply_filters(full_rules, collection="exe")
    assert result
    assert all(r["collection"] == "Exe" for r in result)


def test_filter_by_collection_appx(full_rules):
    result = apply_filters(full_rules, collection="appx")
    assert result
    assert all(r["collection"] == "Appx" for r in result)


def test_filter_by_rule_type_path(full_rules):
    result = apply_filters(full_rules, rule_type="path")
    assert result
    assert all(r["rule_type"] == "FilePath" for r in result)


def test_filter_by_rule_type_publisher(full_rules):
    result = apply_filters(full_rules, rule_type="publisher")
    assert result
    assert all(r["rule_type"] == "FilePublisher" for r in result)


def test_filter_by_rule_type_hash(full_rules):
    result = apply_filters(full_rules, rule_type="hash")
    assert result
    assert all(r["rule_type"] == "FileHash" for r in result)


def test_filter_by_sid(full_rules):
    result = apply_filters(full_rules, sid="S-1-5-32-544")
    assert result
    assert all(r["user_or_group_sid"] == "S-1-5-32-544" for r in result)


def test_filter_by_sid_no_match(full_rules):
    assert apply_filters(full_rules, sid="S-1-5-21-0-0-0-9999") == []


def test_filter_search_in_name(full_rules):
    result = apply_filters(full_rules, search="Program Files")
    assert result
    assert any("Program Files" in r["name"] for r in result)


def test_filter_search_in_summary(full_rules):
    result = apply_filters(full_rules, search="evil.exe")
    assert result


def test_filter_search_case_insensitive(full_rules):
    a = apply_filters(full_rules, search="PROGRAM")
    b = apply_filters(full_rules, search="program")
    assert {r["id"] for r in a} == {r["id"] for r in b}


def test_filter_has_exceptions_true(exc_rules):
    result = apply_filters(exc_rules, has_exceptions=True)
    assert result
    assert all(r["exceptions"] for r in result)


def test_filter_has_exceptions_false_keeps_only_no_exceptions(full_rules):
    result = apply_filters(full_rules, has_exceptions=False)
    assert all(not r["exceptions"] for r in result)


# --- Combined filters --------------------------------------------------------

def test_filter_combined_action_and_collection(full_rules):
    result = apply_filters(full_rules, action="allow", collection="exe")
    assert result
    for r in result:
        assert r["action"] == "Allow"
        assert r["collection"] == "Exe"


def test_filter_no_match_combined(full_rules):
    result = apply_filters(full_rules, action="deny", collection="appx")
    assert result == []


def test_filter_empty_kwargs_returns_all(full_rules):
    assert apply_filters(full_rules) == full_rules


# --- Emit formats ------------------------------------------------------------

def test_emit_json_is_valid_json_array(full_rules):
    out = emit_json(full_rules)
    parsed = json.loads(out)
    assert isinstance(parsed, list)
    assert len(parsed) == len(full_rules)
    assert parsed[0]["id"] == full_rules[0]["id"]


def test_emit_csv_has_header_row(full_rules):
    out = emit_csv(full_rules)
    reader = csv.reader(io.StringIO(out))
    rows = list(reader)
    assert rows
    header = rows[0]
    for col in ("id", "collection", "action", "rule_type", "name", "user_or_group_sid", "summary"):
        assert col in header


def test_emit_csv_row_count_matches(full_rules):
    out = emit_csv(full_rules)
    rows = list(csv.reader(io.StringIO(out)))
    assert len(rows) - 1 == len(full_rules)


def test_emit_csv_handles_empty_list():
    out = emit_csv([])
    rows = list(csv.reader(io.StringIO(out)))
    assert len(rows) == 1


def test_emit_table_contains_actions(full_rules):
    out = emit_table(full_rules)
    assert "Allow" in out
    assert "Deny" in out


def test_emit_table_handles_empty():
    out = emit_table([])
    assert out  # produces header even when empty


def test_emit_json_empty():
    assert json.loads(emit_json([])) == []
