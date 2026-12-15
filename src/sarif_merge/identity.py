"""Identity keys for cross-tool dedup.

Two results are the same finding when their key sets intersect. The match is
transitive: if A shares a key with B and B shares one with C, all three
collapse. A chain of weak links can over-merge. That is a known limit.

Keys:

``fam|<family>|<canonical path>|<start line>``
    Cross-tool. Present only when the rule id is in the equivalence map.
``tool|<tool>|<rule id>|<canonical path>|<start line>``
    Same tool and rule at the same line. Tool and rule are case-folded.
``fp|<tool>|<name>|<value>``
    One ``partialFingerprints`` entry, scoped to that tool. Hashes such as
    ``primaryLocationLineHash`` are not compared across tools.
``ff|<tool>|<name>|<value>``
    Same rule, for ``fingerprints``. A value that is on every result from
    that tool, and those results are not all on one line, is not a key.
    It would otherwise pull the whole run into one cluster.
``pfp|<name>|<value>``
    A fingerprint whose name is portable. ``sarif-merge/id`` is portable.
    ``--fingerprint-key`` adds names, and those are compared across tools.
``guid|<correlationGuid>``
    SARIF's equivalence-class id. Trusted across tools when a producer set it.

The start column is not part of a key. A line that differs by one is a
different key.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from sarif_merge.equivalence import rule_tokens
from sarif_merge.model import Finding
from sarif_merge.paths import PathIndex, location_token

PORTABLE_FINGERPRINT_KEYS = frozenset({"sarif-merge/id"})


@dataclass(frozen=True)
class MatchConfig:
    equivalence: dict[str, str]
    extra_fingerprint_keys: frozenset[str]


def family_of(finding: Finding, config: MatchConfig) -> str | None:
    for token in rule_tokens(finding.rule_id):
        family = config.equivalence.get(token)
        if family is not None:
            return family
    return None


def non_identifying_fingerprints(findings: list[Finding]) -> frozenset[tuple[str, str, str]]:
    """Fingerprints stamped on every result of a tool across more than one line.

    The key is ``(tool casefold, name, value)``. Two results on the same line
    that share a fingerprint still use it: that is a real within-tool join.
    A value that covers every result and more than one line does not pick
    out a finding, so it is dropped.
    """
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        grouped[finding.tool_name.casefold()].append(finding)
    ignored: set[tuple[str, str, str]] = set()
    for tool, group in grouped.items():
        if len(group) < 2:
            continue
        locations = {(finding.uri, finding.region.start_line) for finding in group}
        if len(locations) < 2:
            continue
        counts: Counter[tuple[str, str]] = Counter()
        for finding in group:
            seen: set[tuple[str, str]] = set()
            seen.update(finding.partial_fingerprints)
            seen.update(finding.fingerprints)
            counts.update(seen)
        for (name, value), count in counts.items():
            if count == len(group):
                ignored.add((tool, name, value))
    return frozenset(ignored)


def identity_keys(
    finding: Finding,
    config: MatchConfig,
    paths: PathIndex,
    *,
    ignored_fingerprints: frozenset[tuple[str, str, str]] = frozenset(),
) -> frozenset[str]:
    keys: set[str] = set()
    location = location_token(finding.uri, finding.region.start_line, paths)
    tool = finding.tool_name.casefold()
    rule = finding.rule_id.casefold()
    family = family_of(finding, config)
    if family is not None:
        keys.add(f"fam|{family}|{location}")
    keys.add(f"tool|{tool}|{rule}|{location}")
    portable = PORTABLE_FINGERPRINT_KEYS | config.extra_fingerprint_keys
    for name, value in finding.partial_fingerprints:
        if (tool, name, value) in ignored_fingerprints:
            continue
        if name in portable:
            keys.add(f"pfp|{name}|{value}")
        else:
            keys.add(f"fp|{tool}|{name}|{value}")
    for name, value in finding.fingerprints:
        if (tool, name, value) in ignored_fingerprints:
            continue
        if name in portable:
            keys.add(f"pfp|{name}|{value}")
        else:
            keys.add(f"ff|{tool}|{name}|{value}")
    if finding.correlation_guid:
        keys.add(f"guid|{finding.correlation_guid.casefold()}")
    return frozenset(keys)


def select_primary(keys: frozenset[str]) -> str:
    """Family identity wins over a tool-scoped one when both exist."""
    families = sorted(key for key in keys if key.startswith("fam|"))
    if families:
        return families[0]
    tools = sorted(key for key in keys if key.startswith("tool|"))
    if tools:
        return tools[0]
    ordered = sorted(keys)
    if not ordered:
        return "empty"
    return ordered[0]
