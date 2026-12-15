import json
from pathlib import Path

from sarif_merge.dedup import cluster_findings
from sarif_merge.equivalence import build_equivalence, load_equivalence_file
from sarif_merge.identity import MatchConfig
from sarif_merge.load import load_log
from sarif_merge.metrics import evaluate_manifest
from sarif_merge.model import Cluster
from sarif_merge.paths import PathIndex
from tests.conftest import PRODUCERS, ROOT


def _clusters(
    extra: dict[str, str] | None = None, portable: frozenset[str] = frozenset()
) -> list[Cluster]:
    findings = []
    ordinal = 0
    for path in PRODUCERS:
        loaded, ordinal = load_log(
            path,
            validate=True,
            stream_threshold=8 * 1024 * 1024,
            max_input_bytes=1024 * 1024,
            keep_code_flows=False,
            ordinal_start=ordinal,
        )
        findings.extend(loaded.findings)
    index = PathIndex([finding.uri for finding in findings])
    config = MatchConfig(
        equivalence=extra if extra is not None else build_equivalence(),
        extra_fingerprint_keys=portable,
    )
    return cluster_findings(findings, config, index)


def _containing(clusters: list[Cluster], member_id: str) -> Cluster:
    matches = [
        cluster
        for cluster in clusters
        if member_id in {item.member_id() for item in cluster.members}
    ]
    assert len(matches) == 1
    return matches[0]


def test_labelled_true_positives() -> None:
    clusters = _clusters()
    sql = _containing(clusters, "semgrep.sarif:0:0")
    assert {item.member_id() for item in sql.members} == {
        "semgrep.sarif:0:0",
        "semgrep.sarif:0:9",
        "codeql.sarif:0:0",
        "bandit.sarif:0:0",
        "bandit.sarif:0:4",
    }
    assert sql.winner.tool_name == "CodeQL"
    assert sql.primary_key.startswith("fam|sql-injection|src/api/orders.py|42")

    xss = _containing(clusters, "semgrep.sarif:0:1")
    assert {item.member_id() for item in xss.members} == {"semgrep.sarif:0:1", "codeql.sarif:0:1"}
    assert xss.winner.tool_name == "Semgrep OSS"

    weak = _containing(clusters, "bandit.sarif:0:1")
    assert len(weak.members) == 3
    assert weak.winner.tool_name == "CodeQL"

    public = _containing(clusters, "trivy.sarif:0:0")
    assert {item.member_id() for item in public.members} == {"trivy.sarif:0:0", "checkov.sarif:0:0"}
    assert public.winner.tool_name == "Trivy"


def test_known_false_negative_and_false_positive() -> None:
    clusters = _clusters()
    reports_semgrep = _containing(clusters, "semgrep.sarif:0:6")
    reports_codeql = _containing(clusters, "codeql.sarif:0:5")
    assert reports_semgrep is not reports_codeql
    assert len(reports_semgrep.members) == 1
    assert len(reports_codeql.members) == 1

    dao_semgrep = _containing(clusters, "semgrep.sarif:0:5")
    dao_acme = _containing(clusters, "acme-sast.sarif:0:0")
    assert dao_semgrep is not dao_acme

    export = _containing(clusters, "semgrep.sarif:0:7")
    assert {item.member_id() for item in export.members} == {
        "semgrep.sarif:0:7",
        "codeql.sarif:0:6",
    }


def test_hash_collision_and_same_line_different_rules_stay_split() -> None:
    clusters = _clusters()
    codeql_hash = _containing(clusters, "codeql.sarif:0:7")
    bandit_hash = _containing(clusters, "bandit.sarif:0:5")
    assert codeql_hash is not bandit_hash
    assert_semgrep = _containing(clusters, "semgrep.sarif:0:4")
    assert_bandit = _containing(clusters, "bandit.sarif:0:3")
    assert assert_semgrep is not assert_bandit
    assert assert_semgrep.winner.rank.name == "NOTE"
    assert assert_bandit.winner.rank.name == "LOW"


def test_portable_fingerprint_key_is_opt_in() -> None:
    clusters = _clusters(portable=frozenset({"primaryLocationLineHash"}))
    merged = _containing(clusters, "codeql.sarif:0:7")
    assert {item.member_id() for item in merged.members} == {
        "codeql.sarif:0:7",
        "bandit.sarif:0:5",
    }


def test_default_map_includes_the_reviewed_lab_ids_and_starter_does_not() -> None:
    default = build_equivalence()
    starter = build_equivalence(map_name="starter")
    reviewed = load_equivalence_file(ROOT / "validation/equivalence-lab.json")
    assert default["b324"] == "weak-hash"
    assert "b324" not in starter
    assert starter["b602"] == "command-injection"
    for family, rule_ids in reviewed.items():
        for rule_id in rule_ids:
            assert default[rule_id.casefold()] == family


def test_starter_map_matches_the_default_on_the_labelled_fixtures() -> None:
    default = evaluate_manifest(ROOT / "fixtures/labelled/clusters.json")
    starter = evaluate_manifest(ROOT / "fixtures/labelled/clusters.json", map_name="starter")
    assert default.precision == starter.precision
    assert default.recall == starter.recall
    assert default.true_positive_pairs == 18
    assert default.predicted_pairs == 19


def test_equivalence_file_closes_the_dao_gap() -> None:
    table = build_equivalence(load_equivalence_file(ROOT / "fixtures/equivalence-dao.json"))
    clusters = _clusters(extra=table)
    dao = _containing(clusters, "semgrep.sarif:0:5")
    assert {item.member_id() for item in dao.members} == {
        "semgrep.sarif:0:5",
        "acme-sast.sarif:0:0",
    }
    orders = _containing(clusters, "semgrep.sarif:0:0")
    assert "acme-sast.sarif:0:0" not in {item.member_id() for item in orders.members}


def _write(path: Path, tool: str, results: list[dict[str, object]]) -> None:
    path.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": tool, "rules": []}},
                        "results": results,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


def _result(rule_id: str, uri: str, line: int, fingerprint: str | None = None) -> dict[str, object]:
    result: dict[str, object] = {
        "ruleId": rule_id,
        "message": {"text": rule_id},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        ],
    }
    if fingerprint is not None:
        result["fingerprints"] = {"matchBasedId/v1": fingerprint}
    return result


def test_fingerprint_stamped_on_every_result_is_not_an_identity(tmp_path: Path) -> None:
    semgrep = tmp_path / "semgrep.sarif"
    bandit = tmp_path / "bandit.sarif"
    _write(
        semgrep,
        "Semgrep OSS",
        [
            _result(
                "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true",
                "app.py",
                30,
                "requires login",
            ),
            _result(
                "python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5",
                "user.py",
                41,
                "requires login",
            ),
        ],
    )
    _write(bandit, "Bandit", [_result("B602", "app.py", 30)])
    findings = []
    ordinal = 0
    for path in (semgrep, bandit):
        loaded, ordinal = load_log(
            path,
            validate=False,
            stream_threshold=8 * 1024 * 1024,
            max_input_bytes=1024 * 1024,
            keep_code_flows=False,
            ordinal_start=ordinal,
        )
        findings.extend(loaded.findings)
    clusters = cluster_findings(
        findings,
        MatchConfig(equivalence=build_equivalence(), extra_fingerprint_keys=frozenset()),
        PathIndex([item.uri for item in findings]),
    )
    shell = _containing(clusters, "semgrep.sarif:0:0")
    assert {item.member_id() for item in shell.members} == {
        "semgrep.sarif:0:0",
        "bandit.sarif:0:0",
    }
    alone = _containing(clusters, "semgrep.sarif:0:1")
    assert {item.member_id() for item in alone.members} == {"semgrep.sarif:0:1"}
