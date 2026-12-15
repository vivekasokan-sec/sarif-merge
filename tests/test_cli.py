import json
import subprocess
import sys

import pytest

from sarif_merge.errors import InputError
from sarif_merge.metrics import evaluate_manifest
from tests.conftest import PRODUCERS, ROOT


def test_labelled_precision_recall() -> None:
    metrics = evaluate_manifest(ROOT / "fixtures/labelled/clusters.json")
    assert metrics.gold_pairs == 20
    assert metrics.predicted_pairs == 19
    assert metrics.true_positive_pairs == 18
    assert metrics.gold_clusters == 20
    assert metrics.predicted_clusters == 21
    assert metrics.exact_cluster_matches == 16
    assert metrics.precision == pytest.approx(18 / 19)
    assert metrics.recall == pytest.approx(18 / 20)
    assert metrics.f1 == pytest.approx(12 / 13)


def test_missing_member_manifest_is_rejected() -> None:
    with pytest.raises(InputError, match="not a partition"):
        evaluate_manifest(ROOT / "fixtures/labelled/missing-member.json")


def test_fixtures_match_generator(tmp_path: object) -> None:
    from pathlib import Path

    from fixtures.generate import write_all

    destination = Path("unused")
    assert destination
    root = tmp_path if isinstance(tmp_path, Path) else Path(str(tmp_path))
    write_all(root)
    for path in (root / "fixtures").rglob("*"):
        if not path.is_file() or path.name == "generate.py":
            continue
        committed = ROOT / path.relative_to(root)
        assert committed.read_text(encoding="utf-8") == path.read_text(encoding="utf-8")


def test_cli_eval_and_merge(tmp_path: object) -> None:
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    output = tmp_path / "merged.sarif"
    markdown = tmp_path / "summary.md"
    html = tmp_path / "report.html"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "sarif_merge",
            "merge",
            *[str(path) for path in PRODUCERS],
            "--baseline",
            str(ROOT / "fixtures/baseline/previous.sarif"),
            "-o",
            str(output),
            "--md",
            str(markdown),
            "--html",
            str(html),
            "--min-severity",
            "low",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["version"] == "2.1.0"
    assert markdown.read_text(encoding="utf-8").startswith("# sarif-merge summary")
    assert "sarif-merge report" in html.read_text(encoding="utf-8")

    refused = tmp_path / "semgrep.sarif"
    refused.write_text("{}", encoding="utf-8")
    blocked = subprocess.run(
        [sys.executable, "-m", "sarif_merge", "merge", str(refused), "-o", str(refused)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert blocked.returncode == 1
    assert "refusing to write" in blocked.stderr

    evaluated = subprocess.run(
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
    assert evaluated.returncode == 0, evaluated.stderr
    assert "precision 0.947368 (18/19)" in evaluated.stdout
    assert "recall 0.900000 (18/20)" in evaluated.stdout

    validated = subprocess.run(
        [
            sys.executable,
            "-m",
            "sarif_merge",
            "validate",
            str(ROOT / "fixtures/good/minimal.sarif"),
            str(ROOT / "fixtures/bad/not-json.sarif"),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert validated.returncode == 1
    assert "not JSON" in validated.stderr


def test_cli_limit_exit_code(tmp_path: object) -> None:
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    # The cap is exercised through the library in test_limits. Here, a bad
    # equivalence file is the CLI's input-error path.
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "sarif_merge",
            "merge",
            str(ROOT / "fixtures/good/minimal.sarif"),
            "--equivalence",
            str(bad),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 1
    assert "families" in completed.stderr
    limited = subprocess.run(
        [
            sys.executable,
            "-m",
            "sarif_merge",
            "merge",
            str(ROOT / "fixtures/producers/semgrep.sarif"),
            "--max-results",
            "1",
            "-o",
            str(tmp_path / "capped.sarif"),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert limited.returncode == 2, limited.stderr
    assert "omitted results" in limited.stderr
    allowed = subprocess.run(
        [
            sys.executable,
            "-m",
            "sarif_merge",
            "merge",
            str(ROOT / "fixtures/producers/semgrep.sarif"),
            "--max-results",
            "1",
            "--allow-omission",
            "-o",
            str(tmp_path / "capped-ok.sarif"),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert allowed.returncode == 0, allowed.stderr
