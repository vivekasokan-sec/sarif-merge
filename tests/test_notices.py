"""NOTICE and THIRD_PARTY travel with the vendored schema."""

from __future__ import annotations

from importlib.resources import files

from tests.conftest import ROOT

OASIS_SENTENCE = "this document itself may not be modified in any way"
CWE_DESIGNATION = "Copyright \u00a9 2006\u20132026, The MITRE Corporation."


def test_notice_includes_the_oasis_permission_section() -> None:
    root = (ROOT / "NOTICE").read_text(encoding="utf-8")
    packaged = (ROOT / "src/sarif_merge/data/NOTICE").read_text(encoding="utf-8")
    assert root == packaged
    assert "Copyright © OASIS Open 2023. All Rights Reserved." in root
    assert OASIS_SENTENCE in root
    assert CWE_DESIGNATION in root


def test_third_party_lists_runtime_dependencies() -> None:
    root = (ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8")
    packaged = (ROOT / "src/sarif_merge/data/THIRD_PARTY.md").read_text(encoding="utf-8")
    assert root == packaged
    assert "BSD-3-Clause AND ISC" in root
    assert "ijson" in root
    assert "jsonschema" in root
    assert "MIT" in root


def test_package_data_sits_beside_the_schema() -> None:
    names = {item.name for item in (files("sarif_merge") / "data").iterdir()}
    assert "sarif-schema-2.1.0.json" in names
    assert "NOTICE" in names
    assert "THIRD_PARTY.md" in names
