from sarif_merge.model import Severity
from sarif_merge.pipeline import MergeRequest, merge
from tests.conftest import PRODUCERS


def test_min_severity_and_tool_and_path() -> None:
    high = merge(MergeRequest(inputs=PRODUCERS, min_severity=Severity.HIGH))
    assert high.report.rows
    assert all(row.severity in {"high", "critical"} for row in high.report.rows)

    gitleaks = merge(MergeRequest(inputs=PRODUCERS, tools=frozenset({"gitleaks"})))
    assert gitleaks.report.rows
    assert {row.tool for row in gitleaks.report.rows} == {"Gitleaks"}

    infra = merge(MergeRequest(inputs=PRODUCERS, path_globs=("infra/**",)))
    assert infra.report.rows
    assert all(row.location.startswith("infra/") for row in infra.report.rows)

    excluded = merge(
        MergeRequest(inputs=PRODUCERS, path_globs=("**/*.py",), exclude_globs=("tests/**",))
    )
    assert excluded.report.rows
    assert all(
        row.location.endswith(".py") or ".py:" in row.location for row in excluded.report.rows
    )
    assert all(not row.location.startswith("tests/") for row in excluded.report.rows)


def test_path_filter_uses_canonical_relative_path() -> None:
    filtered = merge(MergeRequest(inputs=PRODUCERS, path_globs=("src/api/orders.py",)))
    assert len(filtered.report.rows) == 1
    assert filtered.report.rows[0].tool == "CodeQL"
    assert filtered.report.rows[0].location.startswith("src/api/orders.py:")
