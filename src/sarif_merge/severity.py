"""Map tool-specific severity onto one scale.

Precedence, first hit wins:

1. Numeric ``properties.security-severity`` on the result, else on the rule.
   Values from 0 through 10 are GitHub's scale. Values above 10 and through 100
   are treated as a 0-100 score and divided by 10. Values above 100 clamp to 10.
   Negative values clamp to 0.
2. A recognised severity word on the result, then the rule, in this key order:
   ``security-severity`` (only when it was not numeric), ``issue_severity``,
   ``severity``, ``priority``.
3. The result's SARIF ``level``.
4. The rule's ``defaultConfiguration.level``.
5. SARIF's default level, ``warning``, which is medium.
"""

from __future__ import annotations

from sarif_merge.errors import InputError
from sarif_merge.model import Severity

_STRINGS: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "important": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "low": Severity.LOW,
    "note": Severity.NOTE,
    "notes": Severity.NOTE,
    "info": Severity.NOTE,
    "informational": Severity.NOTE,
    "information": Severity.NOTE,
    "none": Severity.NONE,
    "negligible": Severity.NONE,
    "unknown": Severity.NONE,
}

_LEVELS: dict[str, Severity] = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.NOTE,
    "none": Severity.NONE,
}

# Used only when a result has no numeric security-severity of its own.
BAND_SCORE: dict[Severity, float] = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 8.0,
    Severity.MEDIUM: 5.5,
    Severity.LOW: 2.0,
    Severity.NOTE: 0.0,
    Severity.NONE: 0.0,
}

_HINT_KEYS = ("security-severity", "issue_severity", "severity", "priority")
_NAMES = {item.label: item for item in Severity}


def parse_severity_name(text: str) -> Severity:
    key = text.strip().casefold()
    try:
        return _NAMES[key]
    except KeyError as exc:
        names = ", ".join(item.label for item in Severity)
        raise InputError(f"unknown severity {text!r}; expected one of: {names}") from exc


def scale_security_severity(value: float) -> float:
    if value > 100.0:
        return 10.0
    if value > 10.0:
        return value / 10.0
    if value < 0.0:
        return 0.0
    return value


def band_for_score(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score >= 0.1:
        return Severity.LOW
    return Severity.NONE


def parse_score(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return scale_security_severity(float(value))
    if isinstance(value, str):
        try:
            return scale_security_severity(float(value.strip()))
        except ValueError:
            return None
    return None


def _hint(properties: object) -> str | None:
    if not isinstance(properties, dict):
        return None
    for key in _HINT_KEYS:
        value = properties.get(key)
        if isinstance(value, str):
            word = value.strip().casefold()
            if word in _STRINGS:
                return word
    return None


def classify(
    *,
    result_properties: object,
    rule_properties: object,
    level: str | None,
    rule_default_level: str | None,
) -> tuple[Severity, float | None, str | None]:
    """Return rank, numeric score if one was present, and the hint word if used."""
    score = None
    if isinstance(result_properties, dict):
        score = parse_score(result_properties.get("security-severity"))
    if score is None and isinstance(rule_properties, dict):
        score = parse_score(rule_properties.get("security-severity"))
    if score is not None:
        return band_for_score(score), score, None

    for properties in (result_properties, rule_properties):
        word = _hint(properties)
        if word is not None:
            return _STRINGS[word], None, word

    for candidate in (level, rule_default_level, "warning"):
        if candidate is None:
            continue
        mapped = _LEVELS.get(candidate.casefold())
        if mapped is not None:
            return mapped, None, None
    return Severity.MEDIUM, None, None
