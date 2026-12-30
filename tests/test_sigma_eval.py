"""Testy jednostkowe silnika dopasowania.

Pilnują, żeby testy reguł miały sens: silnik, który zawsze zwraca True,
też "przechodziłby" testy pozytywne, więc każdy przypadek sprawdza też brak trafienia.
"""
import sys
from pathlib import Path

import pytest
from sigma.collection import SigmaCollection

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from sigma_eval import UnsupportedSigmaFeature, matches  # noqa: E402

WIN_PROC = "category: process_creation\n  product: windows"
WIN_SEC = "product: windows\n  service: security"
LNX_AUDIT = "product: linux\n  service: auditd"
LNX_SSHD = "product: linux\n  service: sshd"


def rule(detection: str, logsource: str = WIN_PROC):
    """Buduje minimalną regułę z podanego bloku detection (wcięcie 2 spacje)."""
    text = f"title: t\nlogsource:\n  {logsource}\ndetection:\n{detection}\n"
    return SigmaCollection.from_yaml(text).rules[0]


# --- łańcuchy, wielkość liter, brak pola ----------------------------------------

def test_endswith_ignores_case():
    r = rule("  sel:\n    Image|endswith: '\\cmd.exe'\n  condition: sel")
    assert matches(r, {"Image": "C:\\WINDOWS\\System32\\CMD.EXE"})
    assert not matches(r, {"Image": "C:\\Windows\\System32\\cmd.exe.bak"})


def test_missing_field_does_not_match():
    r = rule("  sel:\n    Image|endswith: '\\cmd.exe'\n  condition: sel")
    assert not matches(r, {"CommandLine": "cmd.exe"})


def test_cased_modifier_respects_case():
    r = rule("  sel:\n    CommandLine|cased|contains: 'Secret'\n  condition: sel")
    assert matches(r, {"CommandLine": "x Secret y"})
    assert not matches(r, {"CommandLine": "x secret y"})


@pytest.mark.parametrize("pattern,value,expected", [
    ("C:\\x*.exe", "C:\\x123.exe", True),
    ("C:\\x?.exe", "C:\\x1.exe", True),
    ("C:\\x?.exe", "C:\\x12.exe", False),
])
def test_wildcards(pattern, value, expected):
    r = rule(f"  sel:\n    Image: '{pattern}'\n  condition: sel")
    assert matches(r, {"Image": value}) is expected


# --- modyfikatory ----------------------------------------------------------------

def test_contains_all_requires_every_value():
    r = rule("  sel:\n    CommandLine|contains|all:\n      - a1\n      - b2\n  condition: sel")
    assert matches(r, {"CommandLine": "x b2 y a1"})
    assert not matches(r, {"CommandLine": "x a1"})


def test_windash_expands_slash_and_dash():
    r = rule("  sel:\n    CommandLine|windash|contains: ' -add'\n  condition: sel")
    assert matches(r, {"CommandLine": "net user x /add"})
    assert matches(r, {"CommandLine": "net user x -add"})
    assert not matches(r, {"CommandLine": "net user x add"})


def test_regex_is_case_sensitive_by_default():
    r = rule("  sel:\n    CommandLine|re: 'MiniDump'\n  condition: sel")
    assert matches(r, {"CommandLine": "comsvcs.dll, MiniDump 624"})
    assert not matches(r, {"CommandLine": "comsvcs.dll, minidump 624"})


def test_regex_with_i_flag_ignores_case():
    r = rule("  sel:\n    CommandLine|re|i: 'minidump'\n  condition: sel")
    assert matches(r, {"CommandLine": "comsvcs.dll, MiniDump 624"})
    assert not matches(r, {"CommandLine": "comsvcs.dll, DllRegisterServer"})


# --- warunki ---------------------------------------------------------------------

def test_not_filter():
    r = rule("  sel:\n    a1|re: '^[2-7][0-7]{3}$'\n  filter:\n    a2: /tmp/ok\n"
             "  condition: sel and not filter", LNX_AUDIT)
    assert matches(r, {"a1": "4755", "a2": "/tmp/x"})
    assert not matches(r, {"a1": "4755", "a2": "/tmp/ok"})
    assert not matches(r, {"a1": "0755", "a2": "/tmp/x"})


def test_one_of_selector():
    r = rule("  sel_a:\n    EventID: 4732\n  sel_b:\n    EventID: 1102\n  condition: 1 of sel_*", WIN_SEC)
    assert matches(r, {"EventID": 4732})
    assert matches(r, {"EventID": 1102})
    assert not matches(r, {"EventID": 4733})


@pytest.mark.parametrize("value", [1102, "1102"])
def test_event_id_as_number_or_text(value):
    r = rule("  sel:\n    EventID: 1102\n  condition: sel", WIN_SEC)
    assert matches(r, {"EventID": value})


def test_null_means_missing_or_null():
    r = rule("  sel:\n    Image|endswith: '\\a.exe'\n  f:\n    ParentImage: null\n  condition: sel and not f")
    assert matches(r, {"Image": "c:\\a.exe", "ParentImage": "c:\\p.exe"})
    assert not matches(r, {"Image": "c:\\a.exe"})
    assert not matches(r, {"Image": "c:\\a.exe", "ParentImage": None})


# --- keywords i metadane ---------------------------------------------------------

def test_keywords_match_substring_in_any_field():
    r = rule("  keywords:\n    - 'Accepted password for root'\n  condition: keywords", LNX_SSHD)
    assert matches(r, {"message": "sshd[1]: Accepted password for root from 1.2.3.4"})
    assert not matches(r, {"message": "Failed password for root from 1.2.3.4"})


def test_keywords_ignore_metadata_fields():
    r = rule("  keywords:\n    - 'Accepted password for root'\n  condition: keywords", LNX_SSHD)
    event = {"_comment": "Accepted password for root - opis przypadku",
             "message": "Failed password for root from 1.2.3.4"}
    assert not matches(r, event)


def test_metadata_fields_are_ignored_for_field_conditions():
    r = rule("  sel:\n    Image|endswith: '\\cmd.exe'\n  condition: sel")
    assert matches(r, {"_source": "lab:manual:x", "Image": "C:\\cmd.exe"})


# --- nieznane konstrukcje ---------------------------------------------------------

def test_unsupported_value_type_raises():
    r = rule("  sel:\n    Image|expand: '%path%'\n  condition: sel")
    with pytest.raises(UnsupportedSigmaFeature):
        matches(r, {"Image": "x"})
