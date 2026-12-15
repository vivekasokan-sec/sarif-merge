"""Rule-equivalence maps.

The default map is the reviewed set: the original short list, plus the Bandit
and Semgrep rule ids that named the same issue on the 2026-12-15 lab. The
starter map is that short list alone, selected with ``--map starter``.

Ids that start with ``fixture.`` are the hand-written sample logs. They are
not Semgrep rules. The published Semgrep ids stay in the map because the lab
logs use those names.

Neither map is a vulnerability database. Ids that are absent stay
tool-scoped, which keeps a wrong guess from collapsing unrelated results.
A JSON file passed to ``--equivalence`` adds ids or reassigns them; for any
id it mentions, the file wins over the selected map.

The shape of that file is::

    {"families": {"sql-injection": ["B608", "py/sql-injection"]}}
"""

from __future__ import annotations

import json
from pathlib import Path

from sarif_merge.errors import InputError

STARTER_GROUPS: dict[str, tuple[str, ...]] = {
    "sql-injection": (
        "B608",
        "py/sql-injection",
        "fixture.sql-injection",
        "python.lang.security.audit.formatted-sql-query.formatted-sql-query",
    ),
    "reflected-xss": (
        "py/reflective-xss",
        "fixture.reflected-xss",
        "python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2",
    ),
    "weak-hash": (
        "B303",
        "py/weak-sensitive-data-hashing",
        "fixture.weak-hash",
        "python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-md5",
    ),
    "command-injection": (
        "B602",
        "py/command-line-injection",
        "fixture.command-injection",
        "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true",
    ),
    "public-bucket": (
        "AVD-AWS-0086",
        "CKV_AWS_20",
    ),
}

# Reviewed on the lab: same issue, same line, and not a second bug on that line.
# validation/equivalence-lab.json is the same list. A test keeps them aligned.
_LAB_ADDITIONS: dict[str, tuple[str, ...]] = {
    "weak-hash": (
        "B324",
        "python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5",
        "python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1",
        "python.lang.security.audit.md5-used-as-password.md5-used-as-password",
    ),
    "flask-debug": (
        "B201",
        "python.flask.security.audit.debug-enabled.debug-enabled",
    ),
    "bind-all-interfaces": (
        "B104",
        "python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host",
    ),
    "unsafe-yaml": (
        "B506",
        "python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load",
    ),
    "command-injection": (
        "python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use",
        "python.flask.security.injection.subprocess-injection.subprocess-injection",
    ),
    "code-eval": (
        "B307",
        "python.flask.security.injection.user-eval.eval-injection",
        "python.django.security.injection.code.user-eval.user-eval",
    ),
    "sql-injection": ("python.flask.security.injection.tainted-sql-string.tainted-sql-string",),
}


def _merge_groups(*parts: dict[str, tuple[str, ...]]) -> dict[str, tuple[str, ...]]:
    merged: dict[str, list[str]] = {}
    for part in parts:
        for family, rule_ids in part.items():
            bucket = merged.setdefault(family, [])
            for rule_id in rule_ids:
                if rule_id not in bucket:
                    bucket.append(rule_id)
    return {family: tuple(rule_ids) for family, rule_ids in merged.items()}


DEFAULT_GROUPS = _merge_groups(STARTER_GROUPS, _LAB_ADDITIONS)
GROUPS = DEFAULT_GROUPS


def rule_tokens(rule_id: str) -> tuple[str, ...]:
    """Full id, plus the segment after a ``/`` or ``:`` when there is one.

    Dotted semgrep-style ids are not split. The last dotted word is too coarse
    (``formatted-sql-query`` would collide with unrelated rules).
    """
    raw = rule_id.strip()
    if not raw:
        return ()
    tokens = [raw.casefold()]
    for separator in ("/", ":"):
        if separator in raw:
            tokens.append(raw.rsplit(separator, 1)[-1].casefold())
    # Preserve order, drop duplicates.
    seen: list[str] = []
    for token in tokens:
        if token and token not in seen:
            seen.append(token)
    return tuple(seen)


def _groups(map_name: str) -> dict[str, tuple[str, ...]]:
    if map_name == "default":
        return DEFAULT_GROUPS
    if map_name == "starter":
        return STARTER_GROUPS
    raise InputError(f"unknown map {map_name!r}; choose default or starter")


def builtin_equivalence(*, map_name: str = "default") -> dict[str, str]:
    table: dict[str, str] = {}
    for family, rule_ids in _groups(map_name).items():
        for rule_id in rule_ids:
            for token in rule_tokens(rule_id):
                table[token] = family
    return table


def load_equivalence_file(path: Path) -> dict[str, tuple[str, ...]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InputError(f"cannot read equivalence file {path}: {exc.strerror}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"{path} is not JSON: {exc.msg}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("families"), dict):
        raise InputError(f'{path} must be an object with a "families" object')
    families = payload["families"]
    parsed: dict[str, tuple[str, ...]] = {}
    for family, rule_ids in families.items():
        if not isinstance(family, str) or not family.strip():
            raise InputError(f"{path} has a family name that is empty")
        if not isinstance(rule_ids, list) or not rule_ids:
            raise InputError(f"{path} family {family!r} must be a non-empty list of rule ids")
        cleaned: list[str] = []
        for rule_id in rule_ids:
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise InputError(
                    f"{path} family {family!r} contains a rule id that is not a string"
                )
            cleaned.append(rule_id.strip())
        parsed[family.strip()] = tuple(cleaned)
    if not parsed:
        raise InputError(f"{path} does not define any families")
    return parsed


def build_equivalence(
    extra: dict[str, tuple[str, ...]] | None = None,
    *,
    map_name: str = "default",
) -> dict[str, str]:
    table = builtin_equivalence(map_name=map_name)
    if not extra:
        return table
    for family, rule_ids in extra.items():
        for rule_id in rule_ids:
            for token in rule_tokens(rule_id):
                table[token] = family
    return table
