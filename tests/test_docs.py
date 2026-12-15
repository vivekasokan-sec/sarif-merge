"""The measured numbers in the README have to match a fresh eval."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from sarif_merge.validate import validate_log
from tests.conftest import ROOT


def test_readme_quotes_the_eval_numbers() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "sarif_merge",
            "eval",
            str(ROOT / "fixtures/labelled/clusters.json"),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    for line in completed.stdout.splitlines():
        if line.startswith(
            ("precision ", "recall ", "f1 ", "exact_cluster_matches ", "gold_pairs ")
        ):
            assert line in readme, line
    assert "sarif-merge eval fixtures/labelled/clusters.json" in readme
    assert "Vivek Asokan" in readme
    assert (
        "Built with AI assistance; designed, reviewed and validated by "
        "Vivek Asokan, security researcher and red teamer."
    ) in readme
    assert "Vivek A built a 3-machine lab" in readme


def test_committed_samples_match_a_fresh_merge(tmp_path: Path) -> None:
    producers = sorted((ROOT / "fixtures/producers").glob("*.sarif"))
    output = tmp_path / "merged.sarif"
    markdown = tmp_path / "summary.md"
    html = tmp_path / "report.html"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "sarif_merge",
            "merge",
            *[str(path) for path in producers],
            "--baseline",
            str(ROOT / "fixtures/baseline/previous.sarif"),
            "-o",
            str(output),
            "--md",
            str(markdown),
            "--html",
            str(html),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    assert output.read_text(encoding="utf-8") == (ROOT / "samples/merged.sarif").read_text(
        encoding="utf-8"
    )
    assert markdown.read_text(encoding="utf-8") == (ROOT / "samples/summary.md").read_text(
        encoding="utf-8"
    )
    assert html.read_text(encoding="utf-8") == (ROOT / "samples/report.html").read_text(
        encoding="utf-8"
    )
    document = json.loads(output.read_text(encoding="utf-8"))
    validate_log(document, "samples/merged.sarif")
    assert sum(len(run["results"]) for run in document["runs"]) == 21
