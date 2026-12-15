import json

from sarif_merge.pipeline import MergeRequest, merge
from sarif_merge.report import MARKDOWN_ROW_CAP, Report, ReportRow, render_markdown
from tests.conftest import PRODUCERS, ROOT


def test_html_escapes_hostile_finding() -> None:
    outcome = merge(
        MergeRequest(
            inputs=(ROOT / "fixtures/good/hostile-message.sarif",),
            want_html=True,
            want_markdown=True,
        )
    )
    html = outcome.html
    assert "<script>alert(1)</script>" not in html
    assert "</script><script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;/script&gt;&lt;script&gt;alert(2)&lt;/script&gt;" in html
    assert 'data-tool="Acme &quot;SAST&quot; &lt;tool&gt;"' in html
    assert 'rule"&gt;&lt;b&gt;' in html
    assert "<b>" not in html
    assert "default-src 'none'" in html
    assert "<td" in outcome.markdown or "script" in outcome.markdown
    document = json.loads(outcome.sarif_text)
    assert document["runs"][0]["tool"]["driver"]["name"] == 'Acme "SAST" <tool>'


def test_html_csp_hashes_the_style_and_script() -> None:
    import base64
    import hashlib
    import re

    outcome = merge(
        MergeRequest(
            inputs=(ROOT / "fixtures/good/minimal.sarif",),
            want_html=True,
            lab_label="Vivek A · viveka-lab",
        )
    )
    page = outcome.html
    assert "unsafe-inline" not in page
    assert "Vivek A · viveka-lab" in page
    style = re.search(r"<style>(.*)</style>", page, re.S)
    script = re.search(r"<script>(.*)</script>", page, re.S)
    assert style is not None and script is not None

    def digest(content: str) -> str:
        return base64.b64encode(hashlib.sha256(content.encode("utf-8")).digest()).decode("ascii")

    assert f"style-src 'sha256-{digest(style.group(1))}'" in page
    assert f"script-src 'sha256-{digest(script.group(1))}'" in page


def test_markdown_row_cap() -> None:
    row = ReportRow(
        severity="low",
        state="n/a",
        tool="Example",
        rule_id="R",
        location="a.py:1",
        message="one",
        snippet=None,
        also_found_by=(),
        member_count=1,
        cwes=(),
    )
    report = Report(
        rows=tuple(row for _ in range(MARKDOWN_ROW_CAP + 5)),
        input_results=MARKDOWN_ROW_CAP + 5,
        input_files=("a.sarif",),
        baseline=False,
        profile="display",
        omitted_results=0,
        omitted_runs=(),
        stripped_snippets=False,
        stripped_help=False,
        truncated_messages=False,
        still_over_gzip=False,
        gzip_bytes=10,
        notices=(),
    )
    text = render_markdown(report)
    assert f"shows {MARKDOWN_ROW_CAP} of {MARKDOWN_ROW_CAP + 5}" in text


def test_merged_report_lists_also_found_by() -> None:
    outcome = merge(MergeRequest(inputs=PRODUCERS, want_markdown=True, want_html=True))
    orders = [row for row in outcome.report.rows if row.location.startswith("src/api/orders.py:")]
    assert len(orders) == 1
    blob = " ".join(orders[0].also_found_by)
    assert "Semgrep OSS" in blob
    assert "Bandit" in blob
    assert "CodeQL" not in blob
    assert "src/api/orders.py" in outcome.markdown
    assert "Also found by" in outcome.html
