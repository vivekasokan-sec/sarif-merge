from sarif_merge.model import BaselineState
from sarif_merge.pipeline import MergeRequest, merge
from tests.conftest import PRODUCERS, ROOT


def _by_location(outcome: object) -> dict[str, str]:
    from sarif_merge.pipeline import MergeOutcome

    assert isinstance(outcome, MergeOutcome)
    return {
        row.location.split(":")[0] + ":" + row.rule_id: row.state for row in outcome.report.rows
    }


def test_baseline_states() -> None:
    outcome = merge(
        MergeRequest(
            inputs=PRODUCERS,
            baseline=ROOT / "fixtures/baseline/previous.sarif",
            want_markdown=True,
        )
    )
    states = {row.state for row in outcome.report.rows}
    assert states == {"new", "unchanged", "updated", "fixed"}
    counts = {state: sum(row.state == state for row in outcome.report.rows) for state in states}
    assert counts == {"unchanged": 3, "updated": 1, "new": 17, "fixed": 1}

    by_key = {row.location: row for row in outcome.report.rows}
    orders = [row for row in outcome.report.rows if row.location.startswith("src/api/orders.py:")]
    assert len(orders) == 1
    assert orders[0].state == "unchanged"
    xss = [row for row in outcome.report.rows if "templates.py" in row.location]
    assert xss[0].state == "updated"
    fixed = [row for row in outcome.report.rows if row.state == "fixed"]
    assert fixed[0].location.startswith("src/legacy/migrate.py")
    assert "Compared with a baseline" in outcome.markdown
    assert by_key


def test_include_absent_sets_suppression(tmp_path: object) -> None:
    outcome = merge(
        MergeRequest(
            inputs=PRODUCERS,
            baseline=ROOT / "fixtures/baseline/previous.sarif",
            include_absent=True,
        )
    )
    import json

    document = json.loads(outcome.sarif_text)
    absent = [
        result
        for run in document["runs"]
        for result in run["results"]
        if result.get("baselineState") == BaselineState.ABSENT.sarif_value
    ]
    assert len(absent) == 1
    assert absent[0]["suppressions"][0]["kind"] == "external"
    assert absent[0]["suppressions"][0]["justification"]


def test_no_baseline_omits_baseline_state() -> None:
    import json

    outcome = merge(MergeRequest(inputs=PRODUCERS))
    document = json.loads(outcome.sarif_text)
    for run in document["runs"]:
        for result in run["results"]:
            assert "baselineState" not in result
    assert all(row.state == "n/a" for row in outcome.report.rows)
