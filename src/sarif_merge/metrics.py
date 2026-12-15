"""Pairwise precision and recall for a labelled dedup manifest.

A gold cluster is one underlying issue. Pairwise scores compare unordered
pairs inside clusters, which is why a singleton never contributes a pair.
Precision is 1 when the tool predicts no pairs. The manifest must mention
every result in the inputs exactly once.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path

from sarif_merge.dedup import cluster_findings
from sarif_merge.equivalence import build_equivalence
from sarif_merge.errors import InputError
from sarif_merge.identity import MatchConfig
from sarif_merge.load import DEFAULT_MAX_INPUT_BYTES, DEFAULT_STREAM_THRESHOLD, load_log
from sarif_merge.model import Finding
from sarif_merge.paths import PathIndex


@dataclass(frozen=True)
class PairMetrics:
    gold_pairs: int
    predicted_pairs: int
    true_positive_pairs: int
    gold_clusters: int
    predicted_clusters: int
    exact_cluster_matches: int

    @property
    def precision(self) -> float:
        if self.predicted_pairs == 0:
            return 1.0
        return self.true_positive_pairs / self.predicted_pairs

    @property
    def recall(self) -> float:
        if self.gold_pairs == 0:
            return 1.0
        return self.true_positive_pairs / self.gold_pairs

    @property
    def f1(self) -> float:
        total = self.precision + self.recall
        if total == 0:
            return 0.0
        return 2 * self.precision * self.recall / total


def format_metrics(metrics: PairMetrics) -> str:
    if metrics.predicted_pairs == 0:
        precision = f"{metrics.precision:.6f} (n/a)"
    else:
        precision = (
            f"{metrics.precision:.6f} ({metrics.true_positive_pairs}/{metrics.predicted_pairs})"
        )
    if metrics.gold_pairs == 0:
        recall = f"{metrics.recall:.6f} (n/a)"
    else:
        recall = f"{metrics.recall:.6f} ({metrics.true_positive_pairs}/{metrics.gold_pairs})"
    lines = [
        f"gold_pairs {metrics.gold_pairs}",
        f"predicted_pairs {metrics.predicted_pairs}",
        f"true_positive_pairs {metrics.true_positive_pairs}",
        f"precision {precision}",
        f"recall {recall}",
        f"f1 {metrics.f1:.6f}",
        f"gold_clusters {metrics.gold_clusters}",
        f"predicted_clusters {metrics.predicted_clusters}",
        f"exact_cluster_matches {metrics.exact_cluster_matches}",
    ]
    return "\n".join(lines) + "\n"


def evaluate_manifest(path: Path, *, map_name: str = "default") -> PairMetrics:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"{path} is not JSON: {exc.msg}") from exc
    if not isinstance(payload, dict):
        raise InputError(f"{path} must be a JSON object")
    inputs = payload.get("inputs")
    clusters = payload.get("clusters")
    if not isinstance(inputs, list) or not inputs:
        raise InputError(f"{path} needs an inputs array")
    if not isinstance(clusters, list) or not clusters:
        raise InputError(f"{path} needs a clusters array")

    root = path.parent
    files = [root / str(item) for item in inputs]
    findings: list[Finding] = []
    ordinal = 0
    for file_path in files:
        if not file_path.is_file():
            raise InputError(f"labelled input does not exist: {file_path}")
        loaded, ordinal = load_log(
            file_path,
            validate=True,
            stream_threshold=DEFAULT_STREAM_THRESHOLD,
            max_input_bytes=DEFAULT_MAX_INPUT_BYTES,
            keep_code_flows=False,
            ordinal_start=ordinal,
        )
        findings.extend(loaded.findings)

    gold = _gold_clusters(clusters, path)
    loaded_ids = {finding.member_id() for finding in findings}
    labelled = {member for cluster in gold for member in cluster}
    missing = sorted(loaded_ids - labelled)
    unknown = sorted(labelled - loaded_ids)
    if missing or unknown:
        detail = []
        if missing:
            detail.append("unlabelled results: " + ", ".join(missing))
        if unknown:
            detail.append("unknown labels: " + ", ".join(unknown))
        raise InputError(f"{path} is not a partition of its inputs; " + "; ".join(detail))

    paths = PathIndex(tuple(finding.uri for finding in findings))
    config = MatchConfig(
        equivalence=build_equivalence(map_name=map_name),
        extra_fingerprint_keys=frozenset(),
    )
    predicted = [
        frozenset(member.member_id() for member in cluster.members)
        for cluster in cluster_findings(findings, config, paths)
    ]
    return score_clusters(gold, predicted)


def score_clusters(gold: list[frozenset[str]], predicted: list[frozenset[str]]) -> PairMetrics:
    gold_pairs = _pairs(gold)
    predicted_pairs = _pairs(predicted)
    true_positive = gold_pairs & predicted_pairs
    exact = sum(1 for cluster in gold if cluster in predicted)
    return PairMetrics(
        gold_pairs=len(gold_pairs),
        predicted_pairs=len(predicted_pairs),
        true_positive_pairs=len(true_positive),
        gold_clusters=len(gold),
        predicted_clusters=len(predicted),
        exact_cluster_matches=exact,
    )


def _gold_clusters(clusters: object, path: Path) -> list[frozenset[str]]:
    if not isinstance(clusters, list):
        raise InputError(f"{path} clusters must be an array")
    parsed: list[frozenset[str]] = []
    seen: set[str] = set()
    for cluster in clusters:
        if not isinstance(cluster, dict) or not isinstance(cluster.get("members"), list):
            raise InputError(f"{path} has a cluster without members")
        members: list[str] = []
        for member in cluster["members"]:
            if not isinstance(member, dict):
                raise InputError(f"{path} has a member that is not an object")
            file_name = member.get("file")
            run_index = member.get("runIndex")
            result_index = member.get("resultIndex")
            if not isinstance(file_name, str) or not isinstance(run_index, int):
                raise InputError(f"{path} has a member without file and runIndex")
            if isinstance(result_index, bool) or not isinstance(result_index, int):
                raise InputError(f"{path} has a member without resultIndex")
            member_id = f"{file_name}:{run_index}:{result_index}"
            if member_id in seen:
                raise InputError(f"{path} labels {member_id} more than once")
            seen.add(member_id)
            members.append(member_id)
        if not members:
            raise InputError(f"{path} has an empty cluster")
        parsed.append(frozenset(members))
    return parsed


def _pairs(clusters: list[frozenset[str]]) -> set[frozenset[str]]:
    pairs: set[frozenset[str]] = set()
    for cluster in clusters:
        for left, right in combinations(sorted(cluster), 2):
            pairs.add(frozenset((left, right)))
    return pairs
