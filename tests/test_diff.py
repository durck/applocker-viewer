"""Phase 5 tests: diff between two AppLocker policies."""
from pathlib import Path

import pytest

from applocker import diff_policies, parse_policy

FIXTURES = Path(__file__).parent / "fixtures"


def _load(name: str) -> dict:
    return parse_policy((FIXTURES / name).read_bytes(), source_file=name)


# --- structural shape --------------------------------------------------------

def test_diff_returns_three_sections():
    d = diff_policies(_load("policy_v1.xml"), _load("policy_v2.xml"))
    assert "added" in d and "removed" in d and "modified" in d


def test_diff_same_policy_is_empty():
    p = _load("policy_v1.xml")
    d = diff_policies(p, p)
    assert d["added"] == []
    assert d["removed"] == []
    assert d["modified"] == []


# --- added / removed ---------------------------------------------------------

def test_diff_detects_added_rule():
    d = diff_policies(_load("policy_v1.xml"), _load("policy_v2.xml"))
    added_names = [r["name"] for r in d["added"]]
    assert "Newly added" in added_names


def test_diff_detects_removed_rule():
    d = diff_policies(_load("policy_v1.xml"), _load("policy_v2.xml"))
    removed_names = [r["name"] for r in d["removed"]]
    assert "Will be removed" in removed_names


def test_diff_does_not_double_count_rename_as_added():
    """A renamed rule with same identity must show up as 'modified', not 'added'."""
    d = diff_policies(_load("policy_v1.xml"), _load("policy_v2.xml"))
    added_names = [r["name"] for r in d["added"]]
    assert "Allow PF (renamed)" not in added_names


# --- modified ----------------------------------------------------------------

def test_diff_detects_renamed_path_rule_as_modified():
    d = diff_policies(_load("policy_v1.xml"), _load("policy_v2.xml"))
    mod_old_names = [m["old"]["name"] for m in d["modified"]]
    assert "Allow PF" in mod_old_names


def test_modified_entry_has_old_and_new_and_changes():
    d = diff_policies(_load("policy_v1.xml"), _load("policy_v2.xml"))
    assert d["modified"]
    m = d["modified"][0]
    assert "old" in m and "new" in m and "changes" in m
    assert isinstance(m["changes"], list)
    assert m["changes"]


def test_modified_changes_list_includes_field_names():
    d = diff_policies(_load("policy_v1.xml"), _load("policy_v2.xml"))
    pf = next(m for m in d["modified"] if m["old"]["name"] == "Allow PF")
    assert "name" in pf["changes"]
    assert "description" in pf["changes"]


def test_modified_publisher_rule_with_version_change():
    d = diff_policies(_load("policy_v1.xml"), _load("policy_v2.xml"))
    pub = next(m for m in d["modified"] if m["old"]["rule_type"] == "FilePublisher")
    assert "conditions" in pub["changes"]


# --- action flip is modified, not removed+added -----------------------------

def test_action_flip_is_modified_not_removed_added():
    """Flipping Allow -> Deny on the same target must be 'modified',
    not 'removed' + 'added'. Action is excluded from the identity key."""
    d = diff_policies(_load("action_only_v1.xml"), _load("action_only_v2.xml"))
    assert d["added"] == []
    assert d["removed"] == []
    assert len(d["modified"]) == 1
    m = d["modified"][0]
    assert "action" in m["changes"]
    assert m["old"]["action"] == "Allow"
    assert m["new"]["action"] == "Deny"


# --- collection-level changes -------------------------------------------------

def test_diff_reports_enforcement_changes():
    d = diff_policies(_load("policy_v1.xml"), _load("policy_v2.xml"))
    assert "collections" in d
    exe = next(c for c in d["collections"] if c["type"] == "Exe")
    assert exe["enforcement_mode"]["old"] == "Enabled"
    assert exe["enforcement_mode"]["new"] == "AuditOnly"


def test_diff_no_enforcement_change_for_unchanged_collection():
    d = diff_policies(_load("policy_v1.xml"), _load("policy_v2.xml"))
    dll = next((c for c in d["collections"] if c["type"] == "Dll"), None)
    if dll is not None:
        assert dll["enforcement_mode"]["old"] == dll["enforcement_mode"]["new"]
