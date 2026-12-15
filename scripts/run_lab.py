"""Scan the pinned training corpora and score cross-tool dedup.

Download happens here, into ``.lab/``, which is gitignored. The numbers
printed are aggregate. Paths in the hand labels exist so the score can be
recomputed; they are not a vulnerability notice.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.request
from collections import defaultdict
from itertools import combinations
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from bandit_to_sarif import convert_file  # noqa: E402
from lab_labels import OFF_BY_ONE, SAME_RULE_PAIRS  # noqa: E402

from sarif_merge.dedup import cluster_findings  # noqa: E402
from sarif_merge.equivalence import build_equivalence  # noqa: E402
from sarif_merge.identity import MatchConfig  # noqa: E402
from sarif_merge.load import load_log  # noqa: E402
from sarif_merge.model import Finding  # noqa: E402
from sarif_merge.paths import PathIndex  # noqa: E402

PYGOAT = "2aa4cc14f251e4a780e94e200aed6b36a5b15c21"
DVPWA = "4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756"
BANDIT_VERSION = "1.9.4"
SEMGREP_VERSION = "1.189.0"
# linux/amd64 manifest of semgrep/semgrep:1.189.0, resolved 2026-12-15.
# This digest is the amd64 image, not the multi-arch index.
SEMGREP_IMAGE = (
    "semgrep/semgrep@sha256:5884bd496a9a72a5f30c6660970c19ee1925b2ef9df24b677ca579e8e2de6b8f"
)
RULESET_URL = "https://semgrep.dev/c/p/python"
RULESET_SHA256 = "fe02c5825aed72db1cfd630f1c58c58e11ce12ab95fcaf92c98c90c81d908b76"
LAB = ROOT / ".lab"
SRC = LAB / "src"
OUT = LAB / "out"
EXPECTED = ROOT / "validation" / "lab-expected.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the viveka-lab dedup check")
    parser.add_argument("--reuse", action="store_true", help="score existing SARIF, do not rescan")
    parser.add_argument("--write", action="store_true", help="write validation/lab-expected.json")
    parser.add_argument("--check", action="store_true", help="fail if numbers differ from the file")
    args = parser.parse_args()
    hosts = prove_hosts()
    if not args.reuse:
        prepare_sources()
        scan()
    convert_file(OUT / "bandit.json", OUT / "bandit.sarif", version=BANDIT_VERSION)
    measured = score()
    measured["hosts"] = hosts
    text = json.dumps(measured, indent=2) + "\n"
    print(text, end="")
    if args.write:
        EXPECTED.write_text(text, encoding="utf-8", newline="\n")
    if args.check:
        committed = json.loads(EXPECTED.read_text(encoding="utf-8"))
        if committed != measured:
            print("lab numbers differ from validation/lab-expected.json", file=sys.stderr)
            return 1
    return 0


def prove_hosts() -> list[str]:
    """Create the three lab hostnames and return what `hostname` printed."""
    names = ("VIVEKA-CL1", "VIVEKA-CL2", "viveka-lab")
    seen: list[str] = []
    for name in names:
        completed = subprocess.run(
            [
                "unshare",
                "--user",
                "--map-root-user",
                "--uts",
                "sh",
                "-c",
                f"hostname {name}\nhostname",
            ],
            check=True,
            text=True,
            capture_output=True,
        )
        printed = completed.stdout.strip()
        if printed != name:
            raise SystemExit(f"hostname namespace {name} printed {printed!r}")
        seen.append(printed)
    return seen


def prepare_sources() -> None:
    SRC.mkdir(parents=True, exist_ok=True)
    _checkout("https://github.com/adeyosemanputra/pygoat.git", SRC / "pygoat", PYGOAT)
    _checkout("https://github.com/anxolerd/dvpwa.git", SRC / "dvpwa", DVPWA)


def _checkout(url: str, path: Path, commit: str) -> None:
    if (path / ".git").is_dir():
        current = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True)
        if current.strip() == commit:
            return
    else:
        subprocess.run(["git", "clone", url, str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "checkout", "--quiet", commit], check=True)


def scan() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    _require_tool("bandit", BANDIT_VERSION)
    _require_semgrep_image()
    rules = _ruleset()
    bandit = (
        f"cd {SRC} && bandit -r pygoat dvpwa -f json -o {OUT / 'bandit.json'} "
        "-x pygoat/.git,dvpwa/.git --exit-zero"
    )
    _namespace("VIVEKA-CL1", bandit)
    _semgrep_container(rules)


def _require_tool(name: str, version: str) -> None:
    completed = subprocess.run([name, "--version"], check=True, text=True, capture_output=True)
    if version not in completed.stdout and version not in completed.stderr:
        raise SystemExit(f"{name} is not {version}: {completed.stdout.strip()}")


def _require_semgrep_image() -> None:
    completed = _docker("run", "--rm", SEMGREP_IMAGE, "semgrep", "--version")
    if SEMGREP_VERSION not in completed.stdout and SEMGREP_VERSION not in completed.stderr:
        raise SystemExit(f"semgrep image is not {SEMGREP_VERSION}: {completed.stdout.strip()}")


def _semgrep_container(rules: Path) -> None:
    """Run Semgrep in the pinned image. The container hostname is VIVEKA-CL2."""
    completed = _docker(
        "run",
        "--rm",
        "--hostname",
        "VIVEKA-CL2",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--env",
        "HOME=/tmp",
        "--network",
        "none",
        "-v",
        f"{SRC}:/src:ro",
        "-v",
        f"{rules}:/rules/p-python.yaml:ro",
        "-v",
        f"{OUT}:/out",
        SEMGREP_IMAGE,
        "semgrep",
        "scan",
        "--metrics=off",
        "--disable-version-check",
        "--no-rewrite-rule-ids",
        "--config",
        "/rules/p-python.yaml",
        "--sarif",
        "--output",
        "/out/semgrep.sarif",
        "--exclude",
        ".git",
        "pygoat",
        "dvpwa",
        check=False,
        capture=False,
    )
    if completed.returncode != 0:
        raise SystemExit(f"VIVEKA-CL2 scan failed with exit {completed.returncode}")


def _docker(
    *args: str,
    check: bool = True,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["docker", *args],
            check=check,
            text=True,
            capture_output=capture,
        )
    except FileNotFoundError as exc:
        raise SystemExit(
            "docker is not installed. Semgrep runs from the pinned semgrep/semgrep "
            "image, not from requirements-scanners.txt."
        ) from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise SystemExit(f"docker failed ({exc.returncode}): {detail}") from exc


def _ruleset() -> Path:
    destination = LAB / "p-python.yaml"
    request = urllib.request.Request(RULESET_URL, headers={"User-Agent": "sarif-merge-lab"})
    with urllib.request.urlopen(request, timeout=60) as response:
        payload = response.read()
    digest = hashlib.sha256(payload).hexdigest()
    if digest != RULESET_SHA256:
        raise SystemExit(
            f"semgrep python ruleset sha256 is {digest}, expected {RULESET_SHA256}. "
            "The registry moved; do not treat a new download as the 2026-12-15 lab."
        )
    destination.write_bytes(payload)
    return destination


def _namespace(hostname: str, command: str) -> None:
    script = f"hostname {hostname}\necho HOST:$(hostname)\n{command}\n"
    env = os.environ.copy()
    env["PATH"] = str(Path.home() / ".local" / "bin") + os.pathsep + env.get("PATH", "")
    completed = subprocess.run(
        ["unshare", "--user", "--map-root-user", "--uts", "sh", "-c", script],
        check=False,
        env=env,
        text=True,
    )
    if completed.returncode != 0:
        raise SystemExit(f"{hostname} scan failed with exit {completed.returncode}")


def score() -> dict[str, Any]:
    bandit_text = (OUT / "bandit.sarif").read_text(encoding="utf-8")
    semgrep_text = (OUT / "semgrep.sarif").read_text(encoding="utf-8")
    default = _clusters(
        OUT / "bandit.sarif",
        OUT / "semgrep.sarif",
        equivalence=build_equivalence(map_name="default"),
    )
    starter = _clusters(
        OUT / "bandit.sarif",
        OUT / "semgrep.sarif",
        equivalence=build_equivalence(map_name="starter"),
    )
    reviewed = _reviewed_pairs(default["findings"])
    default_score = _pair_score(reviewed, default["same"])
    starter_score = _pair_score(reviewed, starter["same"])
    return {
        "date": "2026-12-15",
        "bandit_version": BANDIT_VERSION,
        "semgrep_version": SEMGREP_VERSION,
        "semgrep_ruleset_sha256": RULESET_SHA256,
        "pygoat": PYGOAT,
        "dvpwa": DVPWA,
        "bandit_results": _result_count(bandit_text),
        "semgrep_results": _result_count(semgrep_text),
        "default_findings": default["findings_out"],
        "starter_findings": starter["findings_out"],
        "reviewed_pairs": len(reviewed),
        "gold_same": sum(1 for _pair, same in reviewed if same),
        "default": default_score,
        "starter": starter_score,
    }


def _result_count(text: str) -> int:
    document = json.loads(text)
    return sum(len(run.get("results") or []) for run in document["runs"])


def _clusters(
    bandit: Path,
    semgrep: Path,
    *,
    equivalence: dict[str, str] | None,
) -> dict[str, Any]:
    findings: list[Finding] = []
    ordinal = 0
    for path in (bandit, semgrep):
        loaded, ordinal = load_log(
            path,
            validate=True,
            stream_threshold=8 * 1024 * 1024,
            max_input_bytes=256 * 1024 * 1024,
            keep_code_flows=False,
            ordinal_start=ordinal,
        )
        findings.extend(loaded.findings)
    index = PathIndex([item.uri for item in findings])
    config = MatchConfig(
        equivalence=equivalence if equivalence is not None else build_equivalence(),
        extra_fingerprint_keys=frozenset(),
    )
    clusters = cluster_findings(findings, config, index)
    same: set[tuple[int, int]] = set()
    for cluster in clusters:
        ordinals = sorted(member.ordinal for member in cluster.members)
        for left, right in combinations(ordinals, 2):
            same.add((left, right))
    return {"findings": findings, "same": same, "findings_out": len(clusters)}


def _reviewed_pairs(findings: list[Finding]) -> list[tuple[tuple[int, int], bool]]:
    by_line: dict[tuple[str, int], list[Finding]] = defaultdict(list)
    for finding in findings:
        by_line[(finding.uri, finding.region.start_line)].append(finding)
    pairs: dict[tuple[int, int], bool] = {}
    for group in by_line.values():
        if len(group) < 2:
            continue
        for left, right in combinations(group, 2):
            _add_pair(pairs, left, right)
    for path, bandit_line, semgrep_line in OFF_BY_ONE:
        for left in by_line.get((path, bandit_line), []):
            for right in by_line.get((path, semgrep_line), []):
                _add_pair(pairs, left, right)
    return list(pairs.items())


def _add_pair(pairs: dict[tuple[int, int], bool], left: Finding, right: Finding) -> None:
    key = tuple(sorted((left.ordinal, right.ordinal)))
    if len(key) != 2 or key[0] == key[1]:
        return
    rule_pair = frozenset((left.rule_id, right.rule_id))
    if len(rule_pair) == 1:
        return
    pairs[(key[0], key[1])] = rule_pair in SAME_RULE_PAIRS


def _pair_score(
    reviewed: list[tuple[tuple[int, int], bool]],
    predicted: set[tuple[int, int]],
) -> dict[str, Any]:
    gold = {pair for pair, same in reviewed if same}
    considered = {pair for pair, _same in reviewed}
    predicted_here = predicted & considered
    true_positive = len(gold & predicted_here)
    false_positive = len(predicted_here - gold)
    false_negative = len(gold - predicted_here)
    precision = 1.0 if not predicted_here else true_positive / len(predicted_here)
    recall = 1.0 if not gold else true_positive / len(gold)
    return {
        "predicted_pairs": len(predicted_here),
        "true_positive_pairs": true_positive,
        "false_positive_pairs": false_positive,
        "false_negative_pairs": false_negative,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
    }


if __name__ == "__main__":
    raise SystemExit(main())
