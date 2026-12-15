"""Bandit's JSON converter produces schema-valid SARIF."""

from __future__ import annotations

import sys

from sarif_merge.validate import validate_log
from tests.conftest import ROOT

sys.path.insert(0, str(ROOT / "scripts"))
from bandit_to_sarif import convert


def test_converter_maps_severity_and_validates() -> None:
    document = convert(
        {
            "results": [
                {
                    "test_id": "B608",
                    "test_name": "hardcoded_sql_expressions",
                    "issue_severity": "HIGH",
                    "issue_confidence": "MEDIUM",
                    "issue_text": "Possible SQL injection.",
                    "filename": "src/app.py",
                    "line_number": 10,
                    "col_offset": 4,
                    "code": 'query = "SELECT " + name\n',
                    "issue_cwe": {
                        "id": 89,
                        "link": "https://cwe.mitre.org/data/definitions/89.html",
                    },
                }
            ]
        },
        version="1.9.4",
    )
    validate_log(document, "bandit.sarif")
    result = document["runs"][0]["results"][0]
    assert result["ruleId"] == "B608"
    assert result["properties"]["issue_severity"] == "HIGH"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 10
    assert "CWE-89" in document["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
    assert document["runs"][0]["tool"]["driver"]["informationUri"].startswith("https://viveka.lab/")
