"""Build a SARIF 2.1.0 log from merged clusters.

One run per winning tool, so GitHub code scanning keeps the tool name.
Duplicate members are not copied into the run. Their tool and rule are listed
on ``properties.sarif-merge.alsoFoundBy``. Code flows are omitted unless the
caller kept them at load time. Related locations, graphs, and fixes are not
copied: they dominate file size and rarely survive a cross-tool merge.

``fingerprints["sarif-merge/v1"]`` is the SHA-256 of the cluster's primary
key. ``correlationGuid`` is a UUIDv5 of that same key. The winner's own
partial fingerprints are preserved, including ``primaryLocationLineHash``,
because GitHub's tracker reads that entry.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any
from urllib.parse import quote

from sarif_merge import __version__
from sarif_merge.baseline import Classified
from sarif_merge.model import Cluster, Finding
from sarif_merge.paths import PathIndex
from sarif_merge.severity import BAND_SCORE
from sarif_merge.validate import SCHEMA_URL

_NAMESPACE = uuid.UUID("a8b7c6d5-e4f3-4210-9abc-def012345678")
_LEVELS = {"none", "note", "warning", "error"}


def build_sarif(
    classified: list[Classified],
    *,
    absent: tuple[Cluster, ...],
    include_absent: bool,
    paths: PathIndex,
    profile: str,
) -> dict[str, Any]:
    grouped: dict[str, list[tuple[Cluster, str | None]]] = {}
    order: list[str] = []

    def add(tool_name: str, cluster: Cluster, state: str | None) -> None:
        if tool_name not in grouped:
            order.append(tool_name)
            grouped[tool_name] = []
        grouped[tool_name].append((cluster, state))

    for item in classified:
        state = item.state.sarif_value if item.state is not None else None
        add(item.cluster.winner.tool_name, item.cluster, state)
    if include_absent:
        for cluster in absent:
            add(cluster.winner.tool_name, cluster, "absent")

    runs: list[dict[str, Any]] = []
    for tool_name in order:
        runs.append(_run(tool_name, grouped[tool_name], paths, profile))
    return {
        "version": "2.1.0",
        "$schema": SCHEMA_URL,
        "runs": runs,
    }


def _run(
    tool_name: str,
    items: list[tuple[Cluster, str | None]],
    paths: PathIndex,
    profile: str,
) -> dict[str, Any]:
    items = sorted(items, key=_result_sort_key)
    sample = items[0][0].winner
    rules, rule_index = _rules(items)
    results = [_result(cluster, state, paths, rule_index) for cluster, state in items]
    driver: dict[str, Any] = {"name": tool_name, "rules": rules}
    if sample.tool_version:
        driver["version"] = sample.tool_version
    info = _absolute_uri(sample.tool_information_uri)
    if info:
        driver["informationUri"] = info
    return {
        "tool": {"driver": driver},
        "automationDetails": {
            "id": f"sarif-merge/{_slug(tool_name)}",
            "description": {"text": f"Merged by sarif-merge {__version__}."},
        },
        "results": results,
        "properties": {
            "sarif-merge": {
                "version": __version__,
                "githubProfile": profile,
            }
        },
    }


def _rules(items: list[tuple[Cluster, str | None]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    chosen: dict[str, Finding] = {}
    for cluster, _state in items:
        chosen.setdefault(cluster.winner.rule_id, cluster.winner)
    rule_ids = sorted(chosen)
    rules: list[dict[str, Any]] = []
    for rule_id in rule_ids:
        finding = chosen[rule_id]
        level = finding.rule_default_level if finding.rule_default_level in _LEVELS else None
        if level is None:
            level = finding.level if finding.level in _LEVELS else "warning"
        rule: dict[str, Any] = {
            "id": rule_id,
            "shortDescription": {"text": finding.rule_short_description or rule_id},
            "defaultConfiguration": {"level": level},
        }
        help_uri = _absolute_uri(finding.rule_help_uri)
        if help_uri:
            rule["helpUri"] = help_uri
        if finding.rule_help_text:
            rule["help"] = {"text": finding.rule_help_text}
        tags = _order_tags(finding.rule_tags)
        if tags:
            rule["properties"] = {"tags": tags}
        rules.append(rule)
    return rules, {rule_id: index for index, rule_id in enumerate(rule_ids)}


def _result(
    cluster: Cluster,
    state: str | None,
    paths: PathIndex,
    rule_index: dict[str, int],
) -> dict[str, Any]:
    winner = cluster.winner
    level = winner.level if winner.level in _LEVELS else "warning"
    score = winner.security_severity
    if score is None:
        score = BAND_SCORE[winner.rank]
    partial = dict(winner.partial_fingerprints)
    fingerprints = dict(winner.fingerprints)
    fingerprints["sarif-merge/v1"] = hashlib.sha256(cluster.primary_key.encode("utf-8")).hexdigest()
    body: dict[str, Any] = {
        "ruleId": winner.rule_id,
        "ruleIndex": rule_index[winner.rule_id],
        "level": level,
        "message": {"text": winner.message},
        "locations": [_location(winner, paths)],
        "fingerprints": fingerprints,
        "correlationGuid": str(uuid.uuid5(_NAMESPACE, cluster.primary_key)),
        "properties": {
            "security-severity": f"{score:.1f}",
            "sarif-merge": {
                "version": __version__,
                "severity": winner.rank.label,
                "primaryKey": cluster.primary_key,
                "memberCount": len(cluster.members),
                "alsoFoundBy": _also_found(cluster),
            },
        },
    }
    if partial:
        body["partialFingerprints"] = partial
    if state is not None:
        body["baselineState"] = state
    if state == "absent":
        body["suppressions"] = [
            {
                "kind": "external",
                "status": "accepted",
                "justification": "Present in the baseline and not in the current results.",
            }
        ]
    if winner.code_flows_json:
        parsed = json.loads(winner.code_flows_json)
        if isinstance(parsed, list) and parsed:
            body["codeFlows"] = parsed
    return body


def _location(finding: Finding, paths: PathIndex) -> dict[str, Any]:
    canonical = paths.canonical(finding.uri)
    uri = _emit_uri(canonical or finding.uri or "unknown")
    physical: dict[str, Any] = {"artifactLocation": {"uri": uri}}
    region: dict[str, Any] = {}
    if finding.region.start_line:
        region["startLine"] = finding.region.start_line
    if finding.region.start_column:
        region["startColumn"] = finding.region.start_column
    if finding.region.end_line:
        region["endLine"] = finding.region.end_line
    if finding.region.end_column:
        region["endColumn"] = finding.region.end_column
    if finding.region.snippet:
        region["snippet"] = {"text": finding.region.snippet}
    if "startLine" in region:
        physical["region"] = region
    return {"physicalLocation": physical}


def _also_found(cluster: Cluster) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for member in cluster.members:
        if member.ordinal == cluster.winner.ordinal:
            continue
        key = (member.tool_name, member.rule_id, member.result_index)
        if key in seen:
            continue
        seen.add(key)
        rows.append(
            {
                "tool": member.tool_name,
                "ruleId": member.rule_id,
                "file": member.source_name,
                "resultIndex": member.result_index,
            }
        )
        if len(rows) == 20:
            break
    return rows


def _result_sort_key(item: tuple[Cluster, str | None]) -> tuple[int, float, str, int, str]:
    winner = item[0].winner
    score = winner.security_severity if winner.security_severity is not None else -1.0
    return (-int(winner.rank), -score, winner.uri, winner.region.start_line or 0, winner.rule_id)


def _order_tags(tags: tuple[str, ...]) -> list[str]:
    cwe = [tag for tag in tags if tag.upper().startswith("CWE-")]
    other = [tag for tag in tags if not tag.upper().startswith("CWE-")]
    ordered: list[str] = []
    for tag in cwe + other:
        if tag not in ordered:
            ordered.append(tag)
    return ordered


def _emit_uri(uri: str) -> str:
    return quote(uri, safe="/:@")


def _absolute_uri(value: str | None) -> str | None:
    if not value:
        return None
    if value.startswith("https://") or value.startswith("http://"):
        return value
    return None


def _slug(name: str) -> str:
    chars: list[str] = []
    for char in name.casefold():
        if char.isalnum():
            chars.append(char)
        elif char in {" ", "_", "/", "."}:
            chars.append("-")
    slug = "".join(chars).strip("-")
    while "--" in slug:
        slug = slug.replace("--", "-")
    return slug or "tool"
