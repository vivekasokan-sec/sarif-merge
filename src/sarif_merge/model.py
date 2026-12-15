"""In-memory findings. Raw SARIF stays at the loader boundary."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    """Common scale used for filtering, dedup winners, and GitHub ranking.

    Numeric bands match GitHub code scanning's reading of ``security-severity``:
    critical >= 9.0, high >= 7.0, medium >= 4.0, low >= 0.1, otherwise none.
    ``note`` is below ``low`` and comes from SARIF level ``note`` or an
    informational severity string, not from the numeric scale.
    """

    NONE = 0
    NOTE = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Region:
    start_line: int | None = None
    start_column: int | None = None
    end_line: int | None = None
    end_column: int | None = None
    snippet: str | None = None


@dataclass(frozen=True)
class Finding:
    """One SARIF result, plus the fields dedup and reporting need."""

    ordinal: int
    source_name: str
    source_path: str
    run_index: int
    result_index: int
    tool_name: str
    tool_version: str | None
    tool_information_uri: str | None
    rule_id: str
    rule_short_description: str | None
    rule_help_uri: str | None
    rule_help_text: str | None
    rule_tags: tuple[str, ...]
    rule_default_level: str | None
    level: str
    message: str
    uri: str
    uri_base_id: str | None
    region: Region
    partial_fingerprints: tuple[tuple[str, str], ...]
    fingerprints: tuple[tuple[str, str], ...]
    correlation_guid: str | None
    cwes: tuple[str, ...]
    security_severity: float | None
    severity_hint: str | None
    rank: Severity
    code_flows_json: str | None

    def member_id(self) -> str:
        """Stable id used by the labelled eval manifest. Basenames must be unique."""
        return f"{self.source_name}:{self.run_index}:{self.result_index}"


@dataclass(frozen=True)
class Cluster:
    members: tuple[Finding, ...]
    keys: frozenset[str]
    winner: Finding
    primary_key: str


class BaselineState(IntEnum):
    """Order is unused; the value is the SARIF ``baselineState`` name, except fixed.

    Reports say ``fixed``. SARIF's enum value for that case is ``absent``.
    """

    NEW = 1
    UNCHANGED = 2
    UPDATED = 3
    ABSENT = 4

    @property
    def sarif_value(self) -> str:
        if self is BaselineState.ABSENT:
            return "absent"
        return self.name.lower()

    @property
    def report_label(self) -> str:
        if self is BaselineState.ABSENT:
            return "fixed"
        return self.name.lower()
