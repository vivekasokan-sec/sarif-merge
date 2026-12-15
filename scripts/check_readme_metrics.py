"""Fail when the README or VALIDATION.md drifts from the measured numbers."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    validation = (ROOT / "VALIDATION.md").read_text(encoding="utf-8")
    missing: list[str] = []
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
    if completed.returncode != 0:
        print(completed.stderr, file=sys.stderr)
        return completed.returncode
    for line in completed.stdout.splitlines():
        if line.startswith(
            ("precision ", "recall ", "f1 ", "exact_cluster_matches ", "gold_pairs ")
        ):
            _need(readme, line, missing, "README")
    summary = (ROOT / "samples/summary.md").read_text(encoding="utf-8")
    intro = next(line for line in summary.splitlines() if line.startswith("32 input results"))
    _need(readme, intro, missing, "README")
    _need(
        readme,
        "Built with AI assistance; designed, reviewed and validated by "
        "Vivek Asokan, security researcher and red teamer.",
        missing,
        "README",
    )
    _need(readme, "Vivek A built a 3-machine lab", missing, "README")
    _need(validation, "Vivek A built a 3-machine lab", missing, "VALIDATION.md")
    expected = json.loads((ROOT / "validation/lab-expected.json").read_text(encoding="utf-8"))
    for block in (expected["default"], expected["starter"]):
        precision = (
            f"{block['precision']} ({block['true_positive_pairs']}/{block['predicted_pairs']})"
        )
        recall_denom = block["true_positive_pairs"] + block["false_negative_pairs"]
        recall = f"{block['recall']} ({block['true_positive_pairs']}/{recall_denom})"
        for text, where in ((readme, "README"), (validation, "VALIDATION.md")):
            _need(text, precision, missing, where)
            _need(text, recall, missing, where)
    for host in expected["hosts"]:
        _need(validation, host, missing, "VALIDATION.md")
    if missing:
        print("\n".join(missing), file=sys.stderr)
        return 1
    return 0


def _need(text: str, phrase: str, missing: list[str], where: str) -> None:
    if phrase not in text:
        missing.append(f"{where} is missing: {phrase}")


if __name__ == "__main__":
    raise SystemExit(main())
