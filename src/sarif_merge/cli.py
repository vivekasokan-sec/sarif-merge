"""Command line for sarif-merge."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sarif_merge import __version__
from sarif_merge.equivalence import build_equivalence, load_equivalence_file
from sarif_merge.errors import InputError, SarifMergeError
from sarif_merge.load import DEFAULT_MAX_INPUT_BYTES, DEFAULT_STREAM_THRESHOLD, load_log
from sarif_merge.metrics import evaluate_manifest, format_metrics
from sarif_merge.pipeline import MergeRequest, merge
from sarif_merge.severity import parse_severity_name

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_LIMITS = 2


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "merge":
            return _merge(args)
        if args.command == "validate":
            return _validate(args)
        if args.command == "eval":
            return _eval(args)
    except SarifMergeError as exc:
        print(f"sarif-merge: {exc}", file=sys.stderr)
        return EXIT_ERROR
    parser.error(f"unknown command {args.command}")
    return EXIT_ERROR


def _merge(args: argparse.Namespace) -> int:
    outputs = [path for path in (args.output, args.markdown, args.html) if path is not None]
    inputs = tuple(args.inputs)
    baseline = args.baseline
    resolved = {path.resolve() for path in inputs}
    if baseline is not None:
        resolved.add(baseline.resolve())
    for output in outputs:
        if output.exists() and output.is_dir():
            raise InputError(f"{output} is a directory")
        if not output.parent.exists():
            raise InputError(f"directory does not exist: {output.parent}")
        if output.resolve() in resolved:
            raise InputError(f"refusing to write {output}; it is also an input")
    equivalence = _selected_map(args)
    outcome = merge(
        MergeRequest(
            inputs=inputs,
            baseline=baseline,
            min_severity=parse_severity_name(args.min_severity) if args.min_severity else None,
            tools=frozenset(name.casefold() for name in args.tool),
            path_globs=tuple(args.path),
            exclude_globs=tuple(args.exclude_path),
            equivalence=equivalence,
            extra_fingerprint_keys=frozenset(args.fingerprint_key),
            strip_prefixes=tuple(args.strip_prefix),
            ignore_path_case=args.ignore_path_case,
            keep_code_flows=args.keep_code_flows,
            include_absent=args.include_absent,
            profile=args.github_profile,
            validate=not args.no_validate,
            stream_threshold=args.stream_threshold,
            max_input_bytes=args.max_input_bytes,
            max_results_per_run=args.max_results,
            want_markdown=args.markdown is not None,
            want_html=args.html is not None,
            lab_label=args.lab_label,
        )
    )
    if args.output is not None:
        args.output.write_text(outcome.sarif_text, encoding="utf-8", newline="\n")
    elif args.markdown is None and args.html is None:
        sys.stdout.write(outcome.sarif_text)
    if args.markdown is not None:
        args.markdown.write_text(outcome.markdown, encoding="utf-8", newline="\n")
    if args.html is not None:
        args.html.write_text(outcome.html, encoding="utf-8", newline="\n")
    if not args.quiet:
        for notice in outcome.notices:
            print(f"sarif-merge: {notice}", file=sys.stderr)
        if outcome.omission.any:
            print(_omission_line(outcome.omission), file=sys.stderr)
    if outcome.omission.any and not args.allow_omission:
        return EXIT_LIMITS
    return EXIT_OK


def _omission_line(omission: object) -> str:
    from sarif_merge.limits import Omission

    if not isinstance(omission, Omission):
        return "sarif-merge: output was trimmed"
    parts = []
    if omission.results:
        parts.append(f"omitted results: {omission.results}")
    if omission.runs:
        parts.append("omitted runs: " + ", ".join(omission.runs))
    if omission.stripped_snippets:
        parts.append("stripped snippets")
    if omission.stripped_help:
        parts.append("stripped rule help")
    if omission.truncated_messages:
        parts.append("truncated messages")
    if omission.locations:
        parts.append(f"trimmed locations: {omission.locations}")
    if omission.tags:
        parts.append(f"trimmed tags: {omission.tags}")
    if omission.still_over_gzip:
        parts.append("still over the gzip cap")
    detail = "; ".join(parts) if parts else "trimmed"
    return f"sarif-merge: output changed to fit GitHub limits ({detail})"


def _validate(args: argparse.Namespace) -> int:
    for path in args.inputs:
        loaded, _ordinal = load_log(
            path,
            validate=True,
            stream_threshold=args.stream_threshold,
            max_input_bytes=args.max_input_bytes,
            keep_code_flows=False,
            ordinal_start=0,
        )
        print(f"{path}: ok ({len(loaded.findings)} results, {loaded.mode})")
    return EXIT_OK


def _selected_map(args: argparse.Namespace) -> dict[str, str] | None:
    map_name = getattr(args, "map_name", "default")
    equivalence_path = getattr(args, "equivalence", None)
    if equivalence_path is None and map_name == "default":
        return None
    extra = load_equivalence_file(equivalence_path) if equivalence_path is not None else None
    return build_equivalence(extra, map_name=map_name)


def _eval(args: argparse.Namespace) -> int:
    metrics = evaluate_manifest(args.manifest, map_name=args.map_name)
    if args.json:
        payload = {
            "gold_pairs": metrics.gold_pairs,
            "predicted_pairs": metrics.predicted_pairs,
            "true_positive_pairs": metrics.true_positive_pairs,
            "precision": metrics.precision,
            "recall": metrics.recall,
            "f1": metrics.f1,
            "gold_clusters": metrics.gold_clusters,
            "predicted_clusters": metrics.predicted_clusters,
            "exact_cluster_matches": metrics.exact_cluster_matches,
        }
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_metrics(metrics))
    return EXIT_OK


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sarif-merge",
        description=(
            "Merge SARIF 2.1.0 files from several tools, drop cross-tool duplicates, "
            "and diff the result against a baseline."
        ),
    )
    parser.add_argument("--version", action="version", version=f"sarif-merge {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    merge_parser = sub.add_parser("merge", help="merge SARIF files and write a report")
    merge_parser.add_argument("inputs", nargs="+", type=Path, help="SARIF files, one tool or more")
    merge_parser.add_argument(
        "-o", "--output", type=Path, help="merged SARIF path; stdout if omitted"
    )
    merge_parser.add_argument(
        "--md", "--markdown", dest="markdown", type=Path, help="Markdown summary"
    )
    merge_parser.add_argument("--html", type=Path, help="self-contained HTML report")
    merge_parser.add_argument("--baseline", type=Path, help="previous SARIF to diff against")
    merge_parser.add_argument("--min-severity", help="keep this severity and above")
    merge_parser.add_argument(
        "--tool", action="append", default=[], help="keep this tool name; repeatable"
    )
    merge_parser.add_argument(
        "--path", action="append", default=[], help="glob matched against canonical paths"
    )
    merge_parser.add_argument("--exclude-path", action="append", default=[], help="glob to drop")
    merge_parser.add_argument("--equivalence", type=Path, help="JSON file of extra rule families")
    _add_map_argument(merge_parser)
    merge_parser.add_argument(
        "--fingerprint-key",
        action="append",
        default=[],
        help="treat this partial fingerprint name as portable across tools",
    )
    merge_parser.add_argument(
        "--strip-prefix", action="append", default=[], help="prefix removed from paths"
    )
    merge_parser.add_argument("--ignore-path-case", action="store_true")
    merge_parser.add_argument("--keep-code-flows", action="store_true")
    merge_parser.add_argument(
        "--include-absent",
        action="store_true",
        help="put fixed findings in the SARIF with baselineState absent and a suppression",
    )
    merge_parser.add_argument(
        "--github-profile",
        choices=("display", "hard", "off"),
        default="display",
        help="display stays inside what GitHub shows; hard stays inside what it accepts",
    )
    merge_parser.add_argument(
        "--allow-omission",
        action="store_true",
        help="exit 0 even if results were dropped to fit GitHub limits",
    )
    merge_parser.add_argument("--no-validate", action="store_true")
    merge_parser.add_argument("--stream-threshold", type=int, default=DEFAULT_STREAM_THRESHOLD)
    merge_parser.add_argument("--max-input-bytes", type=int, default=DEFAULT_MAX_INPUT_BYTES)
    merge_parser.add_argument(
        "--max-results",
        type=int,
        default=None,
        help="cap results kept per tool run; default comes from the GitHub profile",
    )
    merge_parser.add_argument("--quiet", action="store_true")
    merge_parser.add_argument(
        "--lab-label",
        default="",
        help="line printed at the top of the Markdown and HTML reports",
    )

    validate_parser = sub.add_parser("validate", help="check files against the OASIS schema")
    validate_parser.add_argument("inputs", nargs="+", type=Path)
    validate_parser.add_argument("--stream-threshold", type=int, default=DEFAULT_STREAM_THRESHOLD)
    validate_parser.add_argument("--max-input-bytes", type=int, default=DEFAULT_MAX_INPUT_BYTES)

    eval_parser = sub.add_parser("eval", help="precision and recall for a labelled manifest")
    eval_parser.add_argument("manifest", type=Path)
    eval_parser.add_argument("--json", action="store_true")
    _add_map_argument(eval_parser)
    return parser


def _add_map_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--map",
        dest="map_name",
        choices=("default", "starter"),
        default="default",
        help="default is the reviewed Bandit and Semgrep map; starter is the short original list",
    )
