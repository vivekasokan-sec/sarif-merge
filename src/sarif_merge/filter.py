"""Drop findings a filter excludes, before dedup.

Path globs are matched against the canonical path. ``*`` does not cross a
directory. ``**`` does. ``src/**/*.py`` also matches ``src/orders.py``.
"""

from __future__ import annotations

from dataclasses import dataclass

from sarif_merge.model import Finding, Severity
from sarif_merge.paths import PathIndex, compile_glob, glob_match


@dataclass(frozen=True)
class FindingFilter:
    min_severity: Severity | None = None
    tools: frozenset[str] = frozenset()
    path_globs: tuple[str, ...] = ()
    exclude_globs: tuple[str, ...] = ()


def check_globs(filt: FindingFilter) -> None:
    for pattern in filt.path_globs + filt.exclude_globs:
        compile_glob(pattern)


def apply_filter(
    findings: list[Finding],
    filt: FindingFilter,
    paths: PathIndex,
) -> list[Finding]:
    if (
        filt.min_severity is None
        and not filt.tools
        and not filt.path_globs
        and not filt.exclude_globs
    ):
        return list(findings)
    kept: list[Finding] = []
    for finding in findings:
        if filt.min_severity is not None and finding.rank < filt.min_severity:
            continue
        if filt.tools and finding.tool_name.casefold() not in filt.tools:
            continue
        path = paths.canonical(finding.uri)
        if filt.path_globs and not any(glob_match(pattern, path) for pattern in filt.path_globs):
            continue
        if filt.exclude_globs and any(glob_match(pattern, path) for pattern in filt.exclude_globs):
            continue
        kept.append(finding)
    return kept
