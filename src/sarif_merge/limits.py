"""Keep a merged log inside GitHub code scanning's SARIF limits.

Figures were read on 2026-12-15 from
https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support

The upload is rejected above the maximum. GitHub also truncates some objects
when it displays results, without failing the upload. The display profile
stays inside those truncation points. The hard profile stays inside the
reject limits only. ``off`` does not trim.

The documented size cap is 10 MB of gzip-compressed SARIF. This tool uses
10_000_000 bytes, which is under both a decimal 10 MB reading and a 10 MiB
reading. The repository alert ceiling (1,000,000) is not enforced: it is a
per-repository quota, and this tool cannot see the other uploads.

Size is measured on the same indented JSON this tool writes.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass
from typing import Any

from sarif_merge import __version__
from sarif_merge.errors import InputError

LIMITS_CHECKED = "2026-12-15"
LIMITS_DOCUMENT = (
    "https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support"
)
GZIP_BYTE_LIMIT = 10_000_000
REPOSITORY_ALERT_LIMIT = 1_000_000

_LEVEL_RANK = {"error": 3, "warning": 2, "note": 1, "none": 0}


@dataclass(frozen=True)
class LimitSettings:
    gzip_bytes: int
    max_runs: int
    max_results_per_run: int
    max_rules_per_run: int
    max_locations: int
    max_tags: int
    max_thread_flow_locations: int
    enforce_gzip: bool


DISPLAY = LimitSettings(
    gzip_bytes=GZIP_BYTE_LIMIT,
    max_runs=20,
    max_results_per_run=5_000,
    max_rules_per_run=25_000,
    max_locations=100,
    max_tags=10,
    max_thread_flow_locations=1_000,
    enforce_gzip=True,
)
HARD = LimitSettings(
    gzip_bytes=GZIP_BYTE_LIMIT,
    max_runs=20,
    max_results_per_run=25_000,
    max_rules_per_run=25_000,
    max_locations=1_000,
    max_tags=20,
    max_thread_flow_locations=10_000,
    enforce_gzip=True,
)
OFF = LimitSettings(
    gzip_bytes=GZIP_BYTE_LIMIT,
    max_runs=10**9,
    max_results_per_run=10**9,
    max_rules_per_run=10**9,
    max_locations=10**9,
    max_tags=10**9,
    max_thread_flow_locations=10**9,
    enforce_gzip=False,
)


def settings_for(profile: str) -> LimitSettings:
    if profile == "display":
        return DISPLAY
    if profile == "hard":
        return HARD
    if profile == "off":
        return OFF
    raise InputError("github profile must be display, hard, or off")


@dataclass
class Omission:
    results: int = 0
    runs: tuple[str, ...] = ()
    locations: int = 0
    tags: int = 0
    thread_flow_locations: int = 0
    stripped_snippets: bool = False
    stripped_help: bool = False
    truncated_messages: bool = False
    still_over_gzip: bool = False
    gzip_bytes: int = 0

    @property
    def any(self) -> bool:
        return bool(
            self.results
            or self.runs
            or self.locations
            or self.tags
            or self.thread_flow_locations
            or self.stripped_snippets
            or self.stripped_help
            or self.truncated_messages
            or self.still_over_gzip
        )


def dumps_sarif(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def gzip_size(document: dict[str, Any]) -> int:
    raw = dumps_sarif(document).encode("utf-8")
    return len(gzip.compress(raw, compresslevel=9))


def apply_limits(
    document: dict[str, Any],
    settings: LimitSettings,
    *,
    profile: str,
) -> Omission:
    """Trim ``document`` in place. Structural caps first, then gzip size."""
    omission = Omission()
    runs = document.get("runs")
    if not isinstance(runs, list):
        return omission
    _trim_structure(document, settings, omission)
    if settings.enforce_gzip:
        _fit_gzip(document, settings, omission)
    _write_summary(document, omission, profile)
    if settings.enforce_gzip and document.get("runs"):
        # The summary is part of the file. If it crossed the cap, drop results
        # and rewrite the counts. The gzip figure is not stored in the file:
        # writing it back changes the figure.
        for _ in range(8):
            size = gzip_size(document)
            omission.gzip_bytes = size
            if size <= settings.gzip_bytes:
                omission.still_over_gzip = False
                return omission
            if not _drop_lowest(document, omission):
                omission.still_over_gzip = True
                return omission
            _write_summary(document, omission, profile)
        omission.gzip_bytes = gzip_size(document)
        omission.still_over_gzip = omission.gzip_bytes > settings.gzip_bytes
        return omission
    omission.gzip_bytes = gzip_size(document) if document.get("runs") else 0
    return omission


def _trim_structure(
    document: dict[str, Any],
    settings: LimitSettings,
    omission: Omission,
) -> None:
    runs = document["runs"]
    if len(runs) > settings.max_runs:
        ranked = sorted(
            range(len(runs)),
            key=lambda index: (
                _run_priority(runs[index])[0],
                _run_priority(runs[index])[1],
                -index,
            ),
            reverse=True,
        )
        keep = set(ranked[: settings.max_runs])
        kept_runs: list[dict[str, Any]] = []
        dropped: list[str] = []
        dropped_results = 0
        for index, run in enumerate(runs):
            if index in keep:
                kept_runs.append(run)
                continue
            dropped.append(_tool_name(run))
            dropped_results += len(run.get("results") or [])
        document["runs"] = kept_runs
        omission.runs = tuple(dropped)
        omission.results += dropped_results

    for run in document["runs"]:
        results = run.get("results")
        if not isinstance(results, list):
            run["results"] = []
            continue
        kept, removed = _trim_results(results, settings.max_results_per_run)
        run["results"] = kept
        omission.results += removed
        for result in kept:
            omission.locations += _trim_locations(result, settings.max_locations)
            omission.thread_flow_locations += _trim_flows(
                result, settings.max_thread_flow_locations
            )
        rules = _rules(run)
        if len(rules) > settings.max_rules_per_run:
            # Prefer rules that still have results. Emit already drops unused
            # rules; this only fires if one run somehow carries more.
            referenced = _referenced_rules(run)
            ordered = [rule for rule in rules if _rule_id(rule) in referenced]
            ordered += [rule for rule in rules if _rule_id(rule) not in referenced]
            extra = ordered[settings.max_rules_per_run :]
            run["tool"]["driver"]["rules"] = ordered[: settings.max_rules_per_run]
            dropped_ids = {_rule_id(rule) for rule in extra}
            before = len(run["results"])
            run["results"] = [
                result for result in run["results"] if str(result.get("ruleId")) not in dropped_ids
            ]
            omission.results += before - len(run["results"])
        for rule in _rules(run):
            omission.tags += _trim_rule_tags(rule, settings.max_tags)


def _fit_gzip(document: dict[str, Any], settings: LimitSettings, omission: Omission) -> None:
    if gzip_size(document) <= settings.gzip_bytes:
        omission.gzip_bytes = gzip_size(document)
        return
    if _strip_snippets(document):
        omission.stripped_snippets = True
    if gzip_size(document) <= settings.gzip_bytes:
        omission.gzip_bytes = gzip_size(document)
        return
    if _strip_help(document):
        omission.stripped_help = True
        if gzip_size(document) <= settings.gzip_bytes:
            omission.gzip_bytes = gzip_size(document)
            return
    if _truncate_messages(document):
        omission.truncated_messages = True
    guard = 0
    while gzip_size(document) > settings.gzip_bytes and guard < 10000:
        guard += 1
        if not _drop_lowest(document, omission):
            break
    omission.gzip_bytes = gzip_size(document)
    omission.still_over_gzip = omission.gzip_bytes > settings.gzip_bytes


def _write_summary(document: dict[str, Any], omission: Omission, profile: str) -> None:
    runs = document.get("runs")
    if not isinstance(runs, list) or not runs:
        return
    properties = runs[0].get("properties")
    if not isinstance(properties, dict):
        properties = {}
        runs[0]["properties"] = properties
    properties["sarif-merge"] = {
        "version": __version__,
        "githubProfile": profile,
        "omittedResults": omission.results,
        "omittedRuns": list(omission.runs),
        "trimmedLocations": omission.locations,
        "trimmedTags": omission.tags,
        "trimmedThreadFlowLocations": omission.thread_flow_locations,
        "strippedSnippets": omission.stripped_snippets,
        "strippedHelp": omission.stripped_help,
        "truncatedMessages": omission.truncated_messages,
        "stillOverGzipLimit": omission.still_over_gzip,
        "limitsChecked": LIMITS_CHECKED,
        "limitsDocument": LIMITS_DOCUMENT,
    }


def _priority(result: dict[str, Any]) -> tuple[float, int]:
    properties = result.get("properties")
    score = -1.0
    if isinstance(properties, dict):
        raw = properties.get("security-severity")
        if isinstance(raw, bool):
            score = -1.0
        elif isinstance(raw, (int, float)):
            score = float(raw)
        elif isinstance(raw, str):
            try:
                score = float(raw)
            except ValueError:
                score = -1.0
    level = _LEVEL_RANK.get(str(result.get("level") or ""), 2)
    return score, level


def _run_priority(run: dict[str, Any]) -> tuple[float, int]:
    results = run.get("results")
    if not isinstance(results, list) or not results:
        return -1.0, 0
    scores = [_priority(result)[0] for result in results if isinstance(result, dict)]
    best = max(scores) if scores else -1.0
    return best, len(results)


def _trim_results(results: list[Any], cap: int) -> tuple[list[Any], int]:
    usable = [result for result in results if isinstance(result, dict)]
    if len(usable) <= cap:
        return usable, len(results) - len(usable)
    ranked = sorted(
        range(len(usable)),
        key=lambda index: (_priority(usable[index])[0], _priority(usable[index])[1], -index),
        reverse=True,
    )
    keep = set(ranked[:cap])
    kept = [result for index, result in enumerate(usable) if index in keep]
    return kept, len(results) - len(kept)


def _trim_locations(result: dict[str, Any], cap: int) -> int:
    locations = result.get("locations")
    if not isinstance(locations, list) or len(locations) <= cap:
        return 0
    result["locations"] = locations[:cap]
    return len(locations) - cap


def _trim_flows(result: dict[str, Any], cap: int) -> int:
    flows = result.get("codeFlows")
    original = _count_flow_locations(flows)
    if original == 0:
        if isinstance(flows, list):
            result.pop("codeFlows", None)
        return 0
    if cap <= 0:
        result.pop("codeFlows", None)
        return original
    kept = 0
    for flow in flows if isinstance(flows, list) else []:
        if not isinstance(flow, dict):
            continue
        threads = flow.get("threadFlows")
        if not isinstance(threads, list):
            continue
        for thread in threads:
            if not isinstance(thread, dict):
                continue
            locations = thread.get("locations")
            if not isinstance(locations, list):
                continue
            room = max(cap - kept, 0)
            if len(locations) > room:
                thread["locations"] = locations[:room]
            kept += len(thread.get("locations") or [])
    _drop_empty_flows(result)
    return original - _count_flow_locations(result.get("codeFlows"))


def _drop_empty_flows(result: dict[str, Any]) -> None:
    flows = result.get("codeFlows")
    if not isinstance(flows, list):
        return
    kept_flows: list[dict[str, Any]] = []
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        threads = [
            thread
            for thread in flow.get("threadFlows") or []
            if isinstance(thread, dict)
            and isinstance(thread.get("locations"), list)
            and thread["locations"]
        ]
        if threads:
            flow["threadFlows"] = threads
            kept_flows.append(flow)
    if kept_flows:
        result["codeFlows"] = kept_flows
    else:
        result.pop("codeFlows", None)


def _count_flow_locations(flows: object) -> int:
    if not isinstance(flows, list):
        return 0
    total = 0
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        for thread in flow.get("threadFlows") or []:
            if isinstance(thread, dict) and isinstance(thread.get("locations"), list):
                total += len(thread["locations"])
    return total


def _trim_rule_tags(rule: dict[str, Any], cap: int) -> int:
    properties = rule.get("properties")
    if not isinstance(properties, dict):
        return 0
    tags = properties.get("tags")
    if not isinstance(tags, list):
        return 0
    cwe = [tag for tag in tags if isinstance(tag, str) and tag.upper().startswith("CWE-")]
    other = [tag for tag in tags if isinstance(tag, str) and not tag.upper().startswith("CWE-")]
    ordered: list[str] = []
    for tag in cwe + other:
        if tag not in ordered:
            ordered.append(tag)
    if len(ordered) <= cap:
        properties["tags"] = ordered
        return 0
    properties["tags"] = ordered[:cap]
    return len(ordered) - cap


def _strip_snippets(document: dict[str, Any]) -> bool:
    changed = False
    for run in document.get("runs") or []:
        for result in run.get("results") or []:
            for location in result.get("locations") or []:
                physical = location.get("physicalLocation") if isinstance(location, dict) else None
                region = physical.get("region") if isinstance(physical, dict) else None
                if isinstance(region, dict) and "snippet" in region:
                    del region["snippet"]
                    changed = True
    return changed


def _strip_help(document: dict[str, Any]) -> bool:
    changed = False
    for run in document.get("runs") or []:
        for rule in _rules(run):
            if "help" in rule:
                del rule["help"]
                changed = True
    return changed


def _truncate_messages(document: dict[str, Any], limit: int = 240) -> bool:
    changed = False
    for run in document.get("runs") or []:
        for result in run.get("results") or []:
            message = result.get("message") if isinstance(result, dict) else None
            if not isinstance(message, dict):
                continue
            text = message.get("text")
            if isinstance(text, str) and len(text) > limit:
                message["text"] = text[: limit - 3] + "..."
                changed = True
    return changed


def _drop_lowest(document: dict[str, Any], omission: Omission) -> bool:
    runs = document.get("runs")
    if not isinstance(runs, list):
        return False
    host: dict[str, Any] | None = None
    best_len = 0
    for run in runs:
        results = run.get("results")
        if isinstance(results, list) and len(results) > best_len:
            best_len = len(results)
            host = run
    if host is None or best_len == 0:
        return False
    results = host["results"]
    drop_n = max(1, len(results) // 10)
    ranked = sorted(
        range(len(results)),
        key=lambda index: (_priority(results[index])[0], _priority(results[index])[1], -index),
    )
    # Lowest priority first. ``ranked`` is ascending, so the head is dropped.
    drop = set(ranked[:drop_n])
    host["results"] = [result for index, result in enumerate(results) if index not in drop]
    omission.results += drop_n
    return True


def _rules(run: dict[str, Any]) -> list[dict[str, Any]]:
    tool = run.get("tool")
    if not isinstance(tool, dict):
        return []
    driver = tool.get("driver")
    if not isinstance(driver, dict):
        return []
    rules = driver.get("rules")
    if not isinstance(rules, list):
        return []
    return [rule for rule in rules if isinstance(rule, dict)]


def _referenced_rules(run: dict[str, Any]) -> set[str]:
    found: set[str] = set()
    for result in run.get("results") or []:
        if isinstance(result, dict) and isinstance(result.get("ruleId"), str):
            found.add(result["ruleId"])
    return found


def _rule_id(rule: dict[str, Any]) -> str:
    rule_id = rule.get("id")
    return rule_id if isinstance(rule_id, str) else ""


def _tool_name(run: dict[str, Any]) -> str:
    tool = run.get("tool")
    if isinstance(tool, dict):
        driver = tool.get("driver")
        if isinstance(driver, dict) and isinstance(driver.get("name"), str):
            return str(driver["name"])
    return "unknown"
