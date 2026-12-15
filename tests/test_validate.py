from pathlib import Path

import pytest

from sarif_merge.errors import InputError, ValidationFailed
from sarif_merge.load import load_log
from tests.conftest import ROOT

BAD = sorted((ROOT / "fixtures/bad").glob("*.sarif"))
GOOD = sorted((ROOT / "fixtures/good").glob("*.sarif"))


@pytest.mark.parametrize("path", GOOD, ids=lambda path: path.name)
def test_good_fixtures_validate(path: Path) -> None:
    loaded, _ordinal = load_log(
        path,
        validate=True,
        stream_threshold=8 * 1024 * 1024,
        max_input_bytes=1024 * 1024,
        keep_code_flows=False,
        ordinal_start=0,
    )
    assert loaded.mode == "buffer"


@pytest.mark.parametrize("path", BAD, ids=lambda path: path.name)
def test_bad_fixtures_fail(path: Path) -> None:
    with pytest.raises((ValidationFailed, InputError)):
        load_log(
            path,
            validate=True,
            stream_threshold=8 * 1024 * 1024,
            max_input_bytes=1024 * 1024,
            keep_code_flows=False,
            ordinal_start=0,
        )


def test_stream_mode_matches_buffer_and_rejects_bad_level(tmp_path: Path) -> None:
    source = ROOT / "fixtures/producers/semgrep.sarif"
    streamed, _ = load_log(
        source,
        validate=True,
        stream_threshold=0,
        max_input_bytes=1024 * 1024,
        keep_code_flows=True,
        ordinal_start=0,
    )
    buffered, _ = load_log(
        source,
        validate=True,
        stream_threshold=8 * 1024 * 1024,
        max_input_bytes=1024 * 1024,
        keep_code_flows=True,
        ordinal_start=0,
    )
    assert streamed.mode == "stream"
    assert [(item.member_id(), item.message, item.rank) for item in streamed.findings] == [
        (item.member_id(), item.message, item.rank) for item in buffered.findings
    ]
    bad = ROOT / "fixtures/bad/bad-level.sarif"
    with pytest.raises(ValidationFailed):
        load_log(
            bad,
            validate=True,
            stream_threshold=0,
            max_input_bytes=1024 * 1024,
            keep_code_flows=False,
            ordinal_start=0,
        )


def test_input_cap_refuses_before_parse(tmp_path: Path) -> None:
    target = tmp_path / "wide.sarif"
    target.write_text('{"version":"2.1.0","runs":[]}\n', encoding="utf-8")
    with pytest.raises(InputError, match="input cap"):
        load_log(
            target,
            validate=True,
            stream_threshold=0,
            max_input_bytes=8,
            keep_code_flows=False,
            ordinal_start=0,
        )
