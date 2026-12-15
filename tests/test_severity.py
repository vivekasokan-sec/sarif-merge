import pytest

from sarif_merge.errors import InputError
from sarif_merge.model import Severity
from sarif_merge.severity import (
    band_for_score,
    classify,
    parse_severity_name,
    scale_security_severity,
)


def test_github_bands() -> None:
    assert band_for_score(9.0) is Severity.CRITICAL
    assert band_for_score(8.9) is Severity.HIGH
    assert band_for_score(7.0) is Severity.HIGH
    assert band_for_score(6.9) is Severity.MEDIUM
    assert band_for_score(4.0) is Severity.MEDIUM
    assert band_for_score(3.9) is Severity.LOW
    assert band_for_score(0.1) is Severity.LOW
    assert band_for_score(0.0) is Severity.NONE


def test_scale_out_of_range() -> None:
    assert scale_security_severity(90) == 9.0
    assert scale_security_severity(8.2) == 8.2
    assert scale_security_severity(150) == 10.0
    assert scale_security_severity(-3) == 0.0


def test_numeric_score_beats_level_and_hint() -> None:
    rank, score, hint = classify(
        result_properties={"security-severity": "9.1", "issue_severity": "LOW"},
        rule_properties={},
        level="note",
        rule_default_level="warning",
    )
    assert rank is Severity.CRITICAL
    assert score == 9.1
    assert hint is None


def test_hint_beats_sarif_level() -> None:
    rank, score, hint = classify(
        result_properties={"issue_severity": "LOW"},
        rule_properties={},
        level="error",
        rule_default_level=None,
    )
    assert rank is Severity.LOW
    assert score is None
    assert hint == "low"


def test_unknown_hint_falls_through_to_level() -> None:
    rank, _, hint = classify(
        result_properties={"severity": "purple"},
        rule_properties={},
        level="warning",
        rule_default_level=None,
    )
    assert rank is Severity.MEDIUM
    assert hint is None


def test_level_note_is_below_low() -> None:
    rank, _, _ = classify(
        result_properties={},
        rule_properties={},
        level="note",
        rule_default_level=None,
    )
    assert rank is Severity.NOTE


def test_missing_level_defaults_to_warning() -> None:
    rank, _, _ = classify(
        result_properties={},
        rule_properties={},
        level=None,
        rule_default_level=None,
    )
    assert rank is Severity.MEDIUM


def test_rule_score_used_when_result_has_none() -> None:
    rank, score, _ = classify(
        result_properties={},
        rule_properties={"security-severity": 8},
        level="note",
        rule_default_level=None,
    )
    assert rank is Severity.HIGH
    assert score == 8.0


def test_parse_severity_name() -> None:
    assert parse_severity_name("High") is Severity.HIGH
    with pytest.raises(InputError):
        parse_severity_name("severe")
