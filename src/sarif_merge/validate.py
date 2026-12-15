"""Validate a log against the vendored OASIS SARIF 2.1.0 schema.

The schema is loaded from disk. ``$ref`` targets inside it are internal, so
validation does not fetch the schema URI. Format checks (URI, date-time) use
``jsonschema``'s format extra.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft4Validator, FormatChecker
from jsonschema.exceptions import SchemaError

from sarif_merge.errors import InputError, ValidationFailed

SCHEMA_PATH = Path(__file__).resolve().parent / "data" / "sarif-schema-2.1.0.json"
SCHEMA_URL = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)


@lru_cache(maxsize=1)
def validator() -> Draft4Validator:
    if not SCHEMA_PATH.is_file():
        raise InputError(f"vendored SARIF schema is missing: {SCHEMA_PATH}")
    import json

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    try:
        Draft4Validator.check_schema(schema)
    except SchemaError as exc:
        raise InputError(f"vendored SARIF schema is unusable: {exc.message}") from exc
    return Draft4Validator(schema, format_checker=FormatChecker())


def validate_log(document: object, source: str) -> None:
    problems: list[str] = []
    for error in sorted(validator().iter_errors(document), key=_sort_key):
        location = "/".join(str(part) for part in error.absolute_path) or "<root>"
        message = error.message.replace("\n", " ")
        if len(message) > 400:
            message = message[:400] + "..."
        problems.append(f"{location}: {message}")
        if len(problems) >= 50:
            break
    if problems:
        raise ValidationFailed(source, problems)


def _sort_key(error: Any) -> list[object]:
    return list(error.absolute_path)
