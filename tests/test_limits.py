import json

from sarif_merge.limits import DISPLAY, LimitSettings, apply_limits, gzip_size
from sarif_merge.pipeline import MergeRequest, merge
from sarif_merge.validate import validate_log
from tests.conftest import PRODUCERS, ROOT


def test_default_merge_fits_display_limits_and_validates() -> None:
    outcome = merge(MergeRequest(inputs=PRODUCERS, want_html=True, want_markdown=True))
    document = json.loads(outcome.sarif_text)
    validate_log(document, "merged")
    assert outcome.omission.any is False
    assert outcome.omission.gzip_bytes <= DISPLAY.gzip_bytes
    assert len(document["runs"]) <= 20
    for run in document["runs"]:
        assert len(run["results"]) <= 5000
        for result in run["results"]:
            assert "codeFlows" not in result
            assert "sarif-merge/v1" in result["fingerprints"]
            assert result["correlationGuid"]
    summary = document["runs"][0]["properties"]["sarif-merge"]
    assert summary["limitsChecked"] == "2026-12-15"
    assert summary["githubProfile"] == "display"
    assert "gzipBytes" not in summary
    assert outcome.omission.gzip_bytes == gzip_size(document)
    assert "codeFlows" not in outcome.sarif_text


def test_keep_code_flows() -> None:
    outcome = merge(MergeRequest(inputs=PRODUCERS, keep_code_flows=True))
    document = json.loads(outcome.sarif_text)
    flows = [
        result for run in document["runs"] for result in run["results"] if "codeFlows" in result
    ]
    assert len(flows) == 1
    validate_log(document, "merged-with-flows")


def test_result_cap_drops_lowest_severity_first() -> None:
    outcome = merge(
        MergeRequest(
            inputs=(ROOT / "fixtures/producers/semgrep.sarif",),
            limit_settings=LimitSettings(
                gzip_bytes=10_000_000,
                max_runs=20,
                max_results_per_run=2,
                max_rules_per_run=25_000,
                max_locations=100,
                max_tags=10,
                max_thread_flow_locations=1000,
                enforce_gzip=False,
            ),
            want_markdown=True,
        )
    )
    document = json.loads(outcome.sarif_text)
    results = document["runs"][0]["results"]
    assert len(results) == 2
    scores = [float(result["properties"]["security-severity"]) for result in results]
    assert min(scores) >= 8.0
    assert outcome.omission.results > 0
    assert "omitted" in outcome.markdown
    assert len(outcome.report.rows) > len(results)


def test_tiny_gzip_budget_strips_and_stays_under_or_flags() -> None:
    document = json.loads(merge(MergeRequest(inputs=PRODUCERS)).sarif_text)
    settings = LimitSettings(
        gzip_bytes=400,
        max_runs=20,
        max_results_per_run=5000,
        max_rules_per_run=25_000,
        max_locations=100,
        max_tags=10,
        max_thread_flow_locations=1000,
        enforce_gzip=True,
    )
    omission = apply_limits(document, settings, profile="custom")
    assert omission.stripped_snippets or omission.results
    assert gzip_size(document) <= 400 or omission.still_over_gzip
    assert omission.gzip_bytes == gzip_size(document)
    validate_log(document, "shrunk")


def test_tag_cap_keeps_cwe() -> None:
    document = json.loads(merge(MergeRequest(inputs=PRODUCERS)).sarif_text)
    for run in document["runs"]:
        for rule in run["tool"]["driver"]["rules"]:
            tags = rule.get("properties", {}).get("tags", [])
            tags.extend(f"extra-{index}" for index in range(12))
            rule["properties"]["tags"] = tags
    settings = LimitSettings(
        gzip_bytes=10_000_000,
        max_runs=20,
        max_results_per_run=5000,
        max_rules_per_run=25_000,
        max_locations=100,
        max_tags=10,
        max_thread_flow_locations=1000,
        enforce_gzip=False,
    )
    omission = apply_limits(document, settings, profile="display")
    assert omission.tags > 0
    for run in document["runs"]:
        for rule in run["tool"]["driver"]["rules"]:
            tags = rule["properties"]["tags"]
            assert len(tags) <= 10
            if any(tag.upper().startswith("CWE-") for tag in tags):
                assert tags[0].upper().startswith("CWE-")
