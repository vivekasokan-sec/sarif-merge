"""Load SARIF logs. Large files are read run by run so one run is in memory at a time.

A single run still has to fit in memory. Streaming uses the pure-Python ``ijson``
backend so the tool does not need a native JSON library. Numbers are normalised
back to ``int`` and ``float`` before schema validation.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

from sarif_merge.errors import InputError, ValidationFailed
from sarif_merge.model import Finding
from sarif_merge.parse import parse_run
from sarif_merge.validate import validate_log

DEFAULT_STREAM_THRESHOLD = 8 * 1024 * 1024
DEFAULT_MAX_INPUT_BYTES = 256 * 1024 * 1024


@dataclass
class LoadedLog:
    path: Path
    mode: str
    findings: list[Finding] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)


def load_log(
    path: Path,
    *,
    validate: bool,
    stream_threshold: int,
    max_input_bytes: int,
    keep_code_flows: bool,
    ordinal_start: int,
) -> tuple[LoadedLog, int]:
    if stream_threshold < 0 or max_input_bytes < 1:
        raise InputError("stream threshold and max input size must be positive")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror}") from exc
    if size > max_input_bytes:
        raise InputError(
            f"{path} is {size} bytes, over the {max_input_bytes} byte input cap. "
            "Raise --max-input-bytes if this file is trusted."
        )
    source_name = path.name
    if size >= stream_threshold:
        return _load_stream(
            path,
            validate=validate,
            keep_code_flows=keep_code_flows,
            ordinal_start=ordinal_start,
            source_name=source_name,
        )
    return _load_buffer(
        path,
        validate=validate,
        keep_code_flows=keep_code_flows,
        ordinal_start=ordinal_start,
        source_name=source_name,
    )


def _load_buffer(
    path: Path,
    *,
    validate: bool,
    keep_code_flows: bool,
    ordinal_start: int,
    source_name: str,
) -> tuple[LoadedLog, int]:
    try:
        text = path.read_text(encoding="utf-8-sig")
        document = json.loads(text)
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"{path} is not JSON: {exc.msg} (line {exc.lineno})") from exc
    if validate:
        validate_log(document, str(path))
    loaded = LoadedLog(path=path, mode="buffer")
    if not isinstance(document, dict):
        raise InputError(f"{path} is not a SARIF object")
    runs = document.get("runs")
    if runs is None:
        runs = []
    if not isinstance(runs, list):
        raise InputError(f"{path} has a runs value that is not an array")
    ordinal = ordinal_start
    for run_index, run in enumerate(runs):
        findings, notices, ordinal = parse_run(
            run,
            source_name=source_name,
            source_path=str(path),
            run_index=run_index,
            ordinal_start=ordinal,
            keep_code_flows=keep_code_flows,
        )
        loaded.findings.extend(findings)
        loaded.notices.extend(notices)
    return loaded, ordinal


def _load_stream(
    path: Path,
    *,
    validate: bool,
    keep_code_flows: bool,
    ordinal_start: int,
    source_name: str,
) -> tuple[LoadedLog, int]:
    version, saw_runs = _scan_header(path)
    if version != "2.1.0":
        shown = "<missing>" if version is None else version
        raise ValidationFailed(str(path), [f"version: expected 2.1.0, found {shown}"])
    if not saw_runs:
        if validate:
            raise ValidationFailed(str(path), ["runs: required property is missing"])
        loaded = LoadedLog(path=path, mode="stream")
        loaded.notices.append(f"{source_name}: no runs array")
        return loaded, ordinal_start
    loaded = LoadedLog(path=path, mode="stream")
    ordinal = ordinal_start
    for run_index, run in enumerate(_iter_runs(path)):
        normalised = _normalise_numbers(run)
        if not isinstance(normalised, dict):
            raise InputError(f"{path} run {run_index} is not an object")
        if validate:
            validate_log({"version": "2.1.0", "runs": [normalised]}, f"{path} run {run_index}")
        findings, notices, ordinal = parse_run(
            normalised,
            source_name=source_name,
            source_path=str(path),
            run_index=run_index,
            ordinal_start=ordinal,
            keep_code_flows=keep_code_flows,
        )
        loaded.findings.extend(findings)
        loaded.notices.extend(notices)
    return loaded, ordinal


def _backend() -> Any:
    try:
        import ijson.backends.python as backend
    except ImportError as exc:  # pragma: no cover - dependency is required
        raise InputError("ijson is required to read large SARIF files") from exc
    return backend


def _scan_header(path: Path) -> tuple[str | None, bool]:
    """Read the top-level version and whether ``runs`` is present.

    Stops once both are known so a file that follows the spec (version, then
    runs) is not parsed twice in full before the run iterator starts.
    """
    backend = _backend()
    version: str | None = None
    saw_runs = False
    expect_version = False
    try:
        with path.open("rb") as handle:
            for prefix, event, value in backend.parse(handle):
                if event == "map_key" and prefix == "":
                    expect_version = value == "version"
                    if value == "runs":
                        saw_runs = True
                    if version is not None and saw_runs:
                        break
                    continue
                if expect_version and prefix == "version":
                    version = value if isinstance(value, str) else None
                    expect_version = False
                    if saw_runs:
                        break
    except Exception as exc:
        if _is_json_error(backend, exc):
            raise InputError(f"{path} is not JSON: {exc}") from exc
        raise
    return version, saw_runs


def _iter_runs(path: Path) -> Iterator[object]:
    backend = _backend()
    try:
        with path.open("rb") as handle:
            yield from backend.items(handle, "runs.item")
    except Exception as exc:
        if _is_json_error(backend, exc):
            raise InputError(f"{path} is not JSON: {exc}") from exc
        raise


def _is_json_error(backend: Any, exc: Exception) -> bool:
    if isinstance(exc, (ValueError, UnicodeError)):
        return True
    for name in ("JSONError", "IncompleteJSONError"):
        kind = getattr(backend, name, None)
        if isinstance(kind, type) and isinstance(exc, kind):
            return True
    return False


def _normalise_numbers(value: object) -> object:
    if isinstance(value, Decimal):
        integral = value.to_integral_value()
        if value == integral:
            return int(integral)
        return float(value)
    if isinstance(value, dict):
        return {str(key): _normalise_numbers(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_normalise_numbers(item) for item in value]
    return value
