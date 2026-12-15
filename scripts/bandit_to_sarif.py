"""Turn Bandit's JSON report into a small SARIF 2.1.0 log.

Bandit 1.9.4 has no SARIF formatter. This converter is lab glue. It is not a
general Bandit integration, and it does not come from another project's code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)

_LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note", "UNDEFINED": "warning"}


def convert(document: dict[str, Any], *, version: str) -> dict[str, Any]:
    results_in = document.get("results")
    if not isinstance(results_in, list):
        raise ValueError("Bandit JSON has no results array")
    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for item in results_in:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("test_id") or "bandit")
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            rules.append(_rule(item, rule_id))
        results.append(_result(item, rule_id, rule_index[rule_id]))
    return {
        "version": "2.1.0",
        "$schema": SCHEMA,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Bandit",
                        "version": version,
                        "informationUri": "https://viveka.lab/tools/bandit",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def convert_file(source: Path, destination: Path, *, version: str) -> None:
    document = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError("Bandit JSON root is not an object")
    payload = convert(document, version=version)
    destination.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _rule(item: dict[str, Any], rule_id: str) -> dict[str, Any]:
    name = str(item.get("test_name") or rule_id)
    severity = str(item.get("issue_severity") or "MEDIUM").upper()
    rule: dict[str, Any] = {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": name.replace("_", " ")},
        "defaultConfiguration": {"level": _LEVEL.get(severity, "warning")},
    }
    cwe = item.get("issue_cwe")
    tags = ["security"]
    if isinstance(cwe, dict) and isinstance(cwe.get("id"), int):
        tags.insert(0, f"CWE-{cwe['id']}")
    rule["properties"] = {"tags": tags}
    return rule


def _result(item: dict[str, Any], rule_id: str, index: int) -> dict[str, Any]:
    severity = str(item.get("issue_severity") or "MEDIUM").upper()
    line = item.get("line_number")
    region: dict[str, Any] = {}
    if isinstance(line, int) and line >= 1:
        region["startLine"] = line
    column = item.get("col_offset")
    if isinstance(column, int) and column >= 1:
        region["startColumn"] = column
    code = item.get("code")
    if isinstance(code, str) and code.strip():
        region["snippet"] = {"text": code.splitlines()[0][:400]}
    message = str(item.get("issue_text") or rule_id)
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "ruleIndex": index,
        "level": _LEVEL.get(severity, "warning"),
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": str(item.get("filename") or "unknown")},
                    "region": region or {"startLine": 1},
                }
            }
        ],
        "properties": {
            "issue_severity": severity,
            "issue_confidence": str(item.get("issue_confidence") or ""),
        },
    }
    return result
