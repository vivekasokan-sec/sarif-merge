"""Cluster findings whose identity keys intersect."""

from __future__ import annotations

from sarif_merge.identity import (
    MatchConfig,
    identity_keys,
    non_identifying_fingerprints,
    select_primary,
)
from sarif_merge.model import Cluster, Finding
from sarif_merge.paths import PathIndex


def winner_key(finding: Finding) -> tuple[int, float, int, int, int]:
    """Higher rank, then higher score, then a richer location, then earlier input.

    Input order is the last tie-break. Put the tool that should own the merged
    result first. Within one severity band a higher ``security-severity`` wins,
    so a 8.5 does beat an 8.2. A missing score is below every real score.
    """
    score = finding.security_severity if finding.security_severity is not None else -1.0
    snippet = 1 if finding.region.snippet else 0
    column = 1 if finding.region.start_column else 0
    return (int(finding.rank), score, snippet, column, -finding.ordinal)


def cluster_findings(
    findings: list[Finding],
    config: MatchConfig,
    paths: PathIndex,
) -> list[Cluster]:
    ignored = non_identifying_fingerprints(findings)
    keyed = [
        (finding, identity_keys(finding, config, paths, ignored_fingerprints=ignored))
        for finding in findings
    ]
    parent = list(range(len(keyed)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root = find(left)
        right_root = find(right)
        if left_root == right_root:
            return
        if left_root < right_root:
            parent[right_root] = left_root
        else:
            parent[left_root] = right_root

    first_seen: dict[str, int] = {}
    for index, (_, keys) in enumerate(keyed):
        for key in keys:
            previous = first_seen.get(key)
            if previous is None:
                first_seen[key] = index
            else:
                union(index, previous)

    groups: dict[int, list[int]] = {}
    for index in range(len(keyed)):
        groups.setdefault(find(index), []).append(index)

    clusters: list[Cluster] = []
    for indexes in groups.values():
        members = tuple(
            sorted((keyed[index][0] for index in indexes), key=lambda item: item.ordinal)
        )
        collected: set[str] = set()
        for index in indexes:
            collected.update(keyed[index][1])
        frozen = frozenset(collected)
        winner = max(members, key=winner_key)
        clusters.append(
            Cluster(
                members=members,
                keys=frozen,
                winner=winner,
                primary_key=select_primary(frozen),
            )
        )
    clusters.sort(key=lambda cluster: (-int(cluster.winner.rank), cluster.winner.ordinal))
    return clusters
