"""Turn one SARIF run object into findings. Unknown shapes are skipped."""

from __future__ import annotations

import json
import re
from typing import Any

from sarif_merge.model import Finding, Region
from sarif_merge.severity import classify

_CWE = re.compile(r"cwe[-_/ ]0*(\d+)", re.IGNORECASE)
_LEVELS = {"none", "note", "warning", "error"}


def parse_run(
    run: object,
    *,
    source_name: str,
    source_path: str,
    run_index: int,
    ordinal_start: int,
    keep_code_flows: bool,
) -> tuple[list[Finding], list[str], int]:
    """Return findings, notices, and the next ordinal."""
    notices: list[str] = []
    if not isinstance(run, dict):
        notices.append(f"{source_name}: run {run_index} is not an object")
        return [], notices, ordinal_start
    driver = _driver(run)
    raw_name = driver.get("name")
    tool_name = raw_name if isinstance(raw_name, str) else ""
    if not tool_name.strip():
        tool_name = "unknown"
        notices.append(f"{source_name}: run {run_index} has no tool.driver.name")
    tool_version = driver.get("version") if isinstance(driver.get("version"), str) else None
    info = driver.get("informationUri") if isinstance(driver.get("informationUri"), str) else None
    rules = _rules(driver)
    results = run.get("results")
    if results is None:
        results = []
    if not isinstance(results, list):
        notices.append(f"{source_name}: run {run_index} results is not an array")
        return [], notices, ordinal_start

    findings: list[Finding] = []
    ordinal = ordinal_start
    skipped = 0
    for result_index, result in enumerate(results):
        parsed = _parse_result(
            result,
            rules=rules,
            source_name=source_name,
            source_path=source_path,
            run_index=run_index,
            result_index=result_index,
            ordinal=ordinal,
            tool_name=tool_name,
            tool_version=tool_version,
            tool_information_uri=info,
            keep_code_flows=keep_code_flows,
        )
        if parsed is None:
            skipped += 1
            continue
        findings.append(parsed)
        ordinal += 1
    if skipped:
        notices.append(
            f"{source_name}: skipped {skipped} results in run {run_index} with no message"
        )
    return findings, notices, ordinal


def _driver(run: dict[str, Any]) -> dict[str, Any]:
    tool = run.get("tool")
    if not isinstance(tool, dict):
        return {}
    driver = tool.get("driver")
    if not isinstance(driver, dict):
        return {}
    return driver


def _rules(driver: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw = driver.get("rules")
    found: dict[str, dict[str, Any]] = {}
    if not isinstance(raw, list):
        return found
    for index, rule in enumerate(raw):
        if isinstance(rule, dict) and isinstance(rule.get("id"), str):
            found[rule["id"]] = rule
            found[f"#{index}"] = rule
    return found


def _parse_result(
    result: object,
    *,
    rules: dict[str, dict[str, Any]],
    source_name: str,
    source_path: str,
    run_index: int,
    result_index: int,
    ordinal: int,
    tool_name: str,
    tool_version: str | None,
    tool_information_uri: str | None,
    keep_code_flows: bool,
) -> Finding | None:
    if not isinstance(result, dict):
        return None
    message = _message(result.get("message"))
    if message is None:
        return None
    rule, rule_id = _resolve_rule(result, rules)
    rule_props = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
    result_props = result.get("properties") if isinstance(result.get("properties"), dict) else {}
    default_level = _default_level(rule)
    level = result.get("level") if isinstance(result.get("level"), str) else None
    if level is not None and level not in _LEVELS:
        level = None
    rank, score, hint = classify(
        result_properties=result_props,
        rule_properties=rule_props,
        level=level,
        rule_default_level=default_level,
    )
    tags = _tags(rule_props) + _tags(result_props)
    uri, uri_base, region = _primary_location(result.get("locations"))
    code_flows = None
    if keep_code_flows and isinstance(result.get("codeFlows"), list):
        code_flows = json.dumps(result["codeFlows"], separators=(",", ":"), ensure_ascii=False)
    return Finding(
        ordinal=ordinal,
        source_name=source_name,
        source_path=source_path,
        run_index=run_index,
        result_index=result_index,
        tool_name=tool_name,
        tool_version=tool_version,
        tool_information_uri=tool_information_uri,
        rule_id=rule_id,
        rule_short_description=_short_text(rule.get("shortDescription")),
        rule_help_uri=rule.get("helpUri") if isinstance(rule.get("helpUri"), str) else None,
        rule_help_text=_help_text(rule.get("help")),
        rule_tags=tuple(dict.fromkeys(tags)),
        rule_default_level=default_level,
        level=level or default_level or "warning",
        message=message,
        uri=uri,
        uri_base_id=uri_base,
        region=region,
        partial_fingerprints=_string_map(result.get("partialFingerprints")),
        fingerprints=_string_map(result.get("fingerprints")),
        correlation_guid=_guid(result.get("correlationGuid")),
        cwes=_cwes(tags),
        security_severity=score,
        severity_hint=hint,
        rank=rank,
        code_flows_json=code_flows,
    )


def _resolve_rule(
    result: dict[str, Any], rules: dict[str, dict[str, Any]]
) -> tuple[dict[str, Any], str]:
    rule_id = result.get("ruleId") if isinstance(result.get("ruleId"), str) else None
    if rule_id is None:
        reference = result.get("rule")
        if isinstance(reference, dict) and isinstance(reference.get("id"), str):
            rule_id = reference["id"]
    if rule_id and rule_id in rules:
        return rules[rule_id], rule_id
    index = result.get("ruleIndex")
    if isinstance(index, int) and not isinstance(index, bool) and f"#{index}" in rules:
        rule = rules[f"#{index}"]
        return rule, rule_id or str(rule.get("id"))
    return {}, rule_id or "<unspecified>"


def _message(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    if not isinstance(value, dict):
        return None
    for key in ("text", "markdown"):
        text = value.get(key)
        if isinstance(text, str) and text.strip():
            return text.strip()
    identifier = value.get("id")
    if isinstance(identifier, str) and identifier.strip():
        return identifier.strip()
    return None


def _short_text(value: object) -> str | None:
    return _message(value)


def _help_text(value: object) -> str | None:
    text = _message(value)
    if text is None:
        return None
    if len(text) > 500:
        return text[:500]
    return text


def _default_level(rule: dict[str, Any]) -> str | None:
    config = rule.get("defaultConfiguration")
    if not isinstance(config, dict):
        return None
    level = config.get("level")
    if isinstance(level, str) and level in _LEVELS:
        return level
    return None


def _tags(properties: object) -> list[str]:
    if not isinstance(properties, dict):
        return []
    tags = properties.get("tags")
    if not isinstance(tags, list):
        return []
    return [item.strip() for item in tags if isinstance(item, str) and item.strip()]


def _cwes(tags: list[str]) -> tuple[str, ...]:
    found: list[str] = []
    for tag in tags:
        for match in _CWE.finditer(tag):
            name = f"CWE-{int(match.group(1))}"
            if name not in found:
                found.append(name)
    return tuple(sorted(found, key=lambda item: int(item.split("-", 1)[1])))


def _string_map(value: object) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, dict):
        return ()
    pairs: list[tuple[str, str]] = []
    for key, item in value.items():
        if isinstance(key, str) and isinstance(item, str) and item.strip():
            pairs.append((key, item.strip()))
    return tuple(sorted(pairs))


def _guid(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _primary_location(value: object) -> tuple[str, str | None, Region]:
    if not isinstance(value, list):
        return "", None, Region()
    for location in value:
        if not isinstance(location, dict):
            continue
        physical = location.get("physicalLocation")
        if not isinstance(physical, dict):
            continue
        artifact = physical.get("artifactLocation")
        uri = ""
        uri_base = None
        if isinstance(artifact, dict):
            if isinstance(artifact.get("uri"), str):
                uri = artifact["uri"]
            if isinstance(artifact.get("uriBaseId"), str):
                uri_base = artifact["uriBaseId"]
        region = _region(physical.get("region"))
        if uri or region.start_line is not None:
            return uri, uri_base, region
    return "", None, Region()


def _region(value: object) -> Region:
    if not isinstance(value, dict):
        return Region()
    snippet = None
    raw_snippet = value.get("snippet")
    if isinstance(raw_snippet, dict) and isinstance(raw_snippet.get("text"), str):
        snippet = raw_snippet["text"]
    return Region(
        start_line=_positive_int(value.get("startLine")),
        start_column=_positive_int(value.get("startColumn")),
        end_line=_positive_int(value.get("endLine")),
        end_column=_positive_int(value.get("endColumn")),
        snippet=snippet,
    )


def _positive_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 1:
        return None
    return value
