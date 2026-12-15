"""Load, filter, dedup, diff, and render one merge."""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

from sarif_merge.baseline import Classified, classify_without_baseline, diff_clusters
from sarif_merge.dedup import cluster_findings
from sarif_merge.emit import build_sarif
from sarif_merge.equivalence import build_equivalence
from sarif_merge.errors import InputError
from sarif_merge.filter import FindingFilter, apply_filter, check_globs
from sarif_merge.identity import MatchConfig
from sarif_merge.limits import LimitSettings, Omission, apply_limits, dumps_sarif, settings_for
from sarif_merge.load import DEFAULT_MAX_INPUT_BYTES, DEFAULT_STREAM_THRESHOLD, load_log
from sarif_merge.model import Cluster, Finding, Severity
from sarif_merge.paths import PathIndex
from sarif_merge.report import Report, ReportRow, render_html, render_markdown


@dataclass(frozen=True)
class MergeRequest:
    inputs: tuple[Path, ...]
    baseline: Path | None = None
    min_severity: Severity | None = None
    tools: frozenset[str] = frozenset()
    path_globs: tuple[str, ...] = ()
    exclude_globs: tuple[str, ...] = ()
    equivalence: dict[str, str] | None = None
    extra_fingerprint_keys: frozenset[str] = frozenset()
    strip_prefixes: tuple[str, ...] = ()
    ignore_path_case: bool = False
    keep_code_flows: bool = False
    include_absent: bool = False
    profile: str = "display"
    validate: bool = True
    stream_threshold: int = DEFAULT_STREAM_THRESHOLD
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES
    limit_settings: LimitSettings | None = None
    max_results_per_run: int | None = None
    want_markdown: bool = False
    want_html: bool = False
    lab_label: str = ""


@dataclass(frozen=True)
class MergeOutcome:
    sarif_text: str
    markdown: str
    html: str
    report: Report
    omission: Omission
    notices: tuple[str, ...]


def merge(request: MergeRequest) -> MergeOutcome:
    if not request.inputs:
        raise InputError("provide at least one SARIF file")
    names = [path.name for path in request.inputs]
    if len(names) != len(set(names)):
        raise InputError("input file names must be unique; dedup labels use the basename")
    paths_to_check = list(request.inputs)
    if request.baseline is not None:
        paths_to_check.append(request.baseline)
    for path in paths_to_check:
        if not path.is_file():
            raise InputError(f"not a file: {path}")

    filt = FindingFilter(
        min_severity=request.min_severity,
        tools=request.tools,
        path_globs=request.path_globs,
        exclude_globs=request.exclude_globs,
    )
    check_globs(filt)
    settings = request.limit_settings or settings_for(request.profile)
    if request.max_results_per_run is not None:
        if request.max_results_per_run < 1:
            raise InputError("--max-results must be at least 1")
        settings = replace(settings, max_results_per_run=request.max_results_per_run)
    profile_label = request.profile if request.limit_settings is None else "custom"

    current, notices = _load_many(
        request.inputs,
        validate=request.validate,
        stream_threshold=request.stream_threshold,
        max_input_bytes=request.max_input_bytes,
        keep_code_flows=request.keep_code_flows,
    )
    baseline_findings: list[Finding] = []
    if request.baseline is not None:
        loaded, _ordinal = load_log(
            request.baseline,
            validate=request.validate,
            stream_threshold=request.stream_threshold,
            max_input_bytes=request.max_input_bytes,
            keep_code_flows=False,
            ordinal_start=0,
        )
        baseline_findings = loaded.findings
        notices.extend(loaded.notices)

    index = PathIndex(
        [finding.uri for finding in current + baseline_findings],
        strip_prefixes=request.strip_prefixes,
        ignore_case=request.ignore_path_case,
    )
    current = apply_filter(current, filt, index)
    baseline_findings = apply_filter(baseline_findings, filt, index)
    config = MatchConfig(
        equivalence=request.equivalence if request.equivalence is not None else build_equivalence(),
        extra_fingerprint_keys=request.extra_fingerprint_keys,
    )
    current_clusters = cluster_findings(current, config, index)
    if request.baseline is None:
        diff = classify_without_baseline(current_clusters)
    else:
        diff = diff_clusters(current_clusters, cluster_findings(baseline_findings, config, index))

    document = build_sarif(
        list(diff.classified),
        absent=diff.absent,
        include_absent=request.include_absent,
        paths=index,
        profile=profile_label,
    )
    omission = apply_limits(document, settings, profile=profile_label)
    report = Report(
        rows=tuple(_rows(diff.classified, diff.absent, index)),
        input_results=len(current),
        input_files=tuple(path.name for path in request.inputs),
        baseline=request.baseline is not None,
        profile=profile_label,
        omitted_results=omission.results,
        omitted_runs=omission.runs,
        stripped_snippets=omission.stripped_snippets,
        stripped_help=omission.stripped_help,
        truncated_messages=omission.truncated_messages,
        still_over_gzip=omission.still_over_gzip,
        gzip_bytes=omission.gzip_bytes,
        notices=tuple(notices),
        lab_label=request.lab_label,
    )
    return MergeOutcome(
        sarif_text=dumps_sarif(document),
        markdown=render_markdown(report) if request.want_markdown else "",
        html=render_html(report) if request.want_html else "",
        report=report,
        omission=omission,
        notices=tuple(notices),
    )


def _load_many(
    inputs: tuple[Path, ...],
    *,
    validate: bool,
    stream_threshold: int,
    max_input_bytes: int,
    keep_code_flows: bool,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    notices: list[str] = []
    ordinal = 0
    for path in inputs:
        loaded, ordinal = load_log(
            path,
            validate=validate,
            stream_threshold=stream_threshold,
            max_input_bytes=max_input_bytes,
            keep_code_flows=keep_code_flows,
            ordinal_start=ordinal,
        )
        findings.extend(loaded.findings)
        notices.extend(loaded.notices)
    return findings, notices


def _rows(
    classified: tuple[Classified, ...],
    absent: tuple[Cluster, ...],
    index: PathIndex,
) -> list[ReportRow]:
    rows = [
        _row(item.cluster, item.state.report_label if item.state else "n/a", index)
        for item in classified
    ]
    rows.extend(_row(cluster, "fixed", index) for cluster in absent)
    rows.sort(key=lambda row: (-_severity_rank(row.severity), row.location, row.rule_id))
    return rows


def _row(cluster: Cluster, state: str, index: PathIndex) -> ReportRow:
    winner = cluster.winner
    uri = index.canonical(winner.uri) or winner.uri or "<no-path>"
    if winner.region.start_line and winner.region.start_column:
        location = f"{uri}:{winner.region.start_line}:{winner.region.start_column}"
    elif winner.region.start_line:
        location = f"{uri}:{winner.region.start_line}"
    else:
        location = uri
    also: list[str] = []
    seen: set[str] = set()
    for member in cluster.members:
        if member.ordinal == winner.ordinal:
            continue
        if (
            member.tool_name.casefold() == winner.tool_name.casefold()
            and member.rule_id == winner.rule_id
        ):
            label = f"{member.tool_name} (duplicate)"
        else:
            label = f"{member.tool_name} {member.rule_id}"
        if label not in seen:
            seen.add(label)
            also.append(label)
    return ReportRow(
        severity=winner.rank.label,
        state=state,
        tool=winner.tool_name,
        rule_id=winner.rule_id,
        location=location,
        message=winner.message,
        snippet=winner.region.snippet,
        also_found_by=tuple(also),
        member_count=len(cluster.members),
        cwes=winner.cwes,
    )


def _severity_rank(label: str) -> int:
    order = {"none": 0, "note": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    return order.get(label, 0)
