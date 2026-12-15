"""Baseline diff. Match clusters by any shared identity key.

A current cluster is unchanged when every matched baseline cluster has the
same severity rank, and, if the winning tool is the same, the same message
after whitespace is collapsed. Message text from a different tool does not
count as an update: the winner's wording is not stable across tool order.

A baseline cluster that shares no key with any current cluster is fixed.
Reports call that state fixed. The SARIF field is ``baselineState: absent``.
"""

from __future__ import annotations

from dataclasses import dataclass

from sarif_merge.model import BaselineState, Cluster


@dataclass(frozen=True)
class Classified:
    cluster: Cluster
    state: BaselineState | None


@dataclass(frozen=True)
class Diff:
    classified: tuple[Classified, ...]
    absent: tuple[Cluster, ...]


def classify_without_baseline(clusters: list[Cluster]) -> Diff:
    return Diff(
        classified=tuple(Classified(cluster, None) for cluster in clusters),
        absent=(),
    )


def diff_clusters(current: list[Cluster], baseline: list[Cluster]) -> Diff:
    index_by_key: dict[str, int] = {}
    for index, cluster in enumerate(baseline):
        for key in cluster.keys:
            index_by_key.setdefault(key, index)

    used: set[int] = set()
    classified: list[Classified] = []
    for cluster in current:
        hits: list[int] = []
        for key in cluster.keys:
            hit = index_by_key.get(key)
            if hit is not None and hit not in hits:
                hits.append(hit)
        if not hits:
            classified.append(Classified(cluster, BaselineState.NEW))
            continue
        used.update(hits)
        state = BaselineState.UNCHANGED
        for hit in hits:
            if _changed(cluster, baseline[hit]):
                state = BaselineState.UPDATED
                break
        classified.append(Classified(cluster, state))
    absent = tuple(cluster for index, cluster in enumerate(baseline) if index not in used)
    return Diff(classified=tuple(classified), absent=absent)


def _changed(current: Cluster, previous: Cluster) -> bool:
    if current.winner.rank != previous.winner.rank:
        return True
    same_tool = current.winner.tool_name.casefold() == previous.winner.tool_name.casefold()
    return bool(same_tool and _message(current.winner.message) != _message(previous.winner.message))


def _message(text: str) -> str:
    return " ".join(text.split())
