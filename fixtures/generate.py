"""Write the hand-specified SARIF fixtures.

These logs are shaped like Semgrep, CodeQL, Bandit, Gitleaks, Trivy, Checkov,
and a fictional Acme SAST. The messages, paths, and rule pairings were written
for this repository. They are not captured output from those tools.

Run from the repo root: ``python fixtures/generate.py``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)

# Neutral ids. The Semgrep fixture does not copy Semgrep rules or their published ids.
SQL_RULE = "fixture.sql-injection"
XSS_RULE = "fixture.reflected-xss"
HASH_RULE = "fixture.weak-hash"
CMD_RULE = "fixture.command-injection"
ASSERT_RULE = "fixture.useless-assert"
DAO_RULE = "acme.custom.raw-query"
SECRET_RULE = "fixture.generic-api-key"

HASH_BANDIT = "33333333333333333333333333333333"
HASH_COLLISION = "deadbeefdeadbeefdeadbeefdeadbeef"


def write_all(root: Path) -> None:
    producers = root / "fixtures" / "producers"
    good = root / "fixtures" / "good"
    bad = root / "fixtures" / "bad"
    labelled = root / "fixtures" / "labelled"
    baseline = root / "fixtures" / "baseline"
    for directory in (producers, good, bad, labelled, baseline):
        directory.mkdir(parents=True, exist_ok=True)

    _dump(producers / "semgrep.sarif", _semgrep())
    _dump(producers / "codeql.sarif", _codeql())
    _dump(producers / "bandit.sarif", _bandit())
    _dump(producers / "gitleaks.sarif", _gitleaks())
    _dump(producers / "trivy.sarif", _trivy())
    _dump(producers / "checkov.sarif", _checkov())
    _dump(producers / "acme-sast.sarif", _acme())
    _dump(baseline / "previous.sarif", _baseline())
    _dump(good / "minimal.sarif", {"version": "2.1.0", "$schema": SCHEMA, "runs": []})
    _dump(good / "unknown-severity.sarif", _unknown_severity())
    _dump(good / "hostile-message.sarif", _hostile())
    _dump(bad / "wrong-version.sarif", {"version": "2.0.0", "$schema": SCHEMA, "runs": []})
    _dump(bad / "missing-version.sarif", {"$schema": SCHEMA, "runs": []})
    _dump(bad / "missing-runs.sarif", {"version": "2.1.0", "$schema": SCHEMA})
    _dump(
        bad / "extra-property.sarif",
        {"version": "2.1.0", "$schema": SCHEMA, "runs": [], "hello": True},
    )
    _dump(bad / "bad-level.sarif", _bad_level())
    _dump(bad / "missing-message.sarif", _missing_message())
    _dump(bad / "bad-fingerprint.sarif", _bad_fingerprint())
    _dump(bad / "start-line-zero.sarif", _start_line_zero())
    (bad / "not-json.sarif").write_text("this is not json {\n", encoding="utf-8")
    _dump(labelled / "clusters.json", _manifest())
    _dump(labelled / "missing-member.json", _missing_member())
    _dump(
        root / "fixtures" / "equivalence-dao.json",
        {"families": {"sql-injection": ["CUSTOM-SQL-1", DAO_RULE]}},
    )


def _semgrep() -> dict[str, Any]:
    rules = [
        _rule(SQL_RULE, "Formatted SQL query", ["CWE-89", "security"], "error"),
        _rule(XSS_RULE, "Untrusted data in a template", ["CWE-79", "security"], "warning"),
        _rule(HASH_RULE, "MD5 used as a password hash", ["CWE-327", "security"], "warning"),
        _rule(CMD_RULE, "subprocess with shell=True", ["CWE-78", "security"], "error"),
        _rule(ASSERT_RULE, "Assertion used as a check", ["maintainability"], "note"),
        _rule(DAO_RULE, "Raw query in the data layer", ["CWE-89", "security"], "error"),
        _rule(SECRET_RULE, "Generic API key", ["CWE-798", "security"], "error"),
    ]
    results = [
        _hit(
            SQL_RULE,
            "String formatting is used to build a SQL query.",
            "src/api/orders.py",
            42,
            level="error",
            score=8.2,
            column=8,
            snippet='cursor.execute(f"SELECT id FROM orders WHERE id = {order_id}")',
            fingerprints={"primaryLocationLineHash": "11111111111111111111111111111111"},
        ),
        _hit(
            XSS_RULE,
            "Untrusted data is passed into a Jinja2 template.",
            "src/web/templates.py",
            17,
            level="warning",
            score=6.5,
            column=8,
            snippet="return render_template_string(body)",
        ),
        _hit(
            HASH_RULE,
            "MD5 is used where a password hash is expected.",
            "src/auth/tokens.py",
            28,
            level="warning",
            score=5.0,
            column=8,
            snippet="digest = hashlib.md5(password).hexdigest()",
        ),
        _hit(
            CMD_RULE,
            "subprocess is invoked with shell=True.",
            "src/ops/backup.py",
            64,
            level="error",
            score=8.0,
            column=8,
            snippet="subprocess.run(cmd, shell=True)",
        ),
        _hit(
            ASSERT_RULE,
            "This assertion is not a security check.",
            "tests/test_orders.py",
            15,
            level="note",
            column=8,
            snippet="assert user.is_admin",
        ),
        _hit(
            DAO_RULE,
            "A raw query is built from request data.",
            "src/db/dao.py",
            10,
            level="error",
            score=8.0,
            column=8,
            snippet='cursor.execute("SELECT * FROM accounts WHERE id=%s" % user_id)',
        ),
        _hit(
            SQL_RULE,
            "String formatting is used to build a SQL query.",
            "src/api/reports.py",
            88,
            level="error",
            score=8.0,
            column=8,
            snippet='cursor.execute(f"SELECT * FROM reports WHERE id = {report_id}")',
        ),
        _hit(
            SQL_RULE,
            "String formatting is used to build a SQL query.",
            "src/reports/export.py",
            30,
            level="error",
            score=8.0,
            column=8,
            snippet='db.execute("SELECT a FROM invoices WHERE id=" + user_id)',
        ),
        _hit(
            SECRET_RULE,
            "A generic API key is assigned in source.",
            "src/config/settings.py",
            8,
            level="error",
            score=8.0,
            column=8,
            snippet='API_KEY = "EXAMPLE-KEY-NOT-REAL"',
        ),
        _hit(
            SQL_RULE,
            "String formatting is used to build a SQL query.",
            "src/api/./orders.py",
            42,
            level="error",
            score=8.2,
            column=12,
            snippet='cursor.execute(f"SELECT id FROM orders WHERE id = {order_id}")',
        ),
    ]
    return _log("Semgrep OSS", "semgrep", rules, results)


def _codeql() -> dict[str, Any]:
    rules = [
        _rule(
            "py/sql-injection",
            "SQL query built from user input",
            ["external/cwe/cwe-089", "security"],
            "error",
        ),
        _rule(
            "py/reflective-xss", "User input written into HTML", ["CWE-79", "security"], "warning"
        ),
        _rule(
            "py/weak-sensitive-data-hashing",
            "Weak hash over sensitive data",
            ["CWE-327", "security"],
            "warning",
        ),
        _rule(
            "py/command-line-injection",
            "Command line built from user input",
            ["CWE-78", "security"],
            "error",
        ),
        _rule(
            "py/path-injection", "File path built from user input", ["CWE-22", "security"], "error"
        ),
        _rule(
            "py/incomplete-url-substring-sanitization",
            "URL substring is not a host check",
            ["CWE-20", "security"],
            "warning",
        ),
    ]
    sql_uri = "file:///github/workspace/src/api/orders.py"
    results = [
        _hit(
            "py/sql-injection",
            "This query is built from user input.",
            sql_uri,
            42,
            level="error",
            score=8.5,
            column=3,
            snippet="execute(query)",
            fingerprints={"primaryLocationLineHash": "22222222222222222222222222222222"},
            code_flows=_flows(sql_uri),
        ),
        _hit(
            "py/reflective-xss",
            "User input is written into HTML without encoding.",
            "src/web/templates.py",
            17,
            level="warning",
            score=6.0,
            column=3,
            snippet="html = body",
        ),
        _hit(
            "py/weak-sensitive-data-hashing",
            "A weak hash protects sensitive data.",
            "src/auth/tokens.py",
            28,
            level="warning",
            score=5.5,
            column=3,
            snippet="hashlib.md5(password)",
        ),
        _hit(
            "py/command-line-injection",
            "A command line is built from untrusted data.",
            "src/ops/backup.py",
            64,
            level="error",
            score=8.8,
            column=3,
            snippet="os.system(cmd)",
        ),
        _hit(
            "py/path-injection",
            "A file path is built from user input.",
            "src/files/download.py",
            33,
            level="error",
            score=7.0,
            column=3,
            snippet='open(base + "/" + name)',
        ),
        _hit(
            "py/sql-injection",
            "This query is built from user input.",
            "src/api/reports.py",
            89,
            level="error",
            score=8.0,
            column=3,
            snippet="execute(report_query)",
        ),
        _hit(
            "py/sql-injection",
            "This query is built from user input.",
            "src/reports/export.py",
            30,
            level="error",
            score=8.0,
            column=3,
            snippet='audit.write("SELECT a FROM audit WHERE id=" + user_id)',
        ),
        _hit(
            "py/incomplete-url-substring-sanitization",
            "A URL substring check is not a host check.",
            "src/other.py",
            3,
            level="warning",
            score=5.0,
            column=3,
            snippet='if "viveka.lab" in url:',
            fingerprints={"primaryLocationLineHash": HASH_COLLISION},
        ),
    ]
    return _log("CodeQL", "codeql", rules, results)


def _bandit() -> dict[str, Any]:
    rules = [
        _rule("B608", "Possible SQL injection", ["CWE-89", "security"], "error"),
        _rule("B303", "Use of an insecure hash", ["CWE-327", "security"], "warning"),
        _rule("B602", "subprocess with shell=True", ["CWE-78", "security"], "error"),
        _rule("B101", "Assert used", ["CWE-703"], "warning"),
        _rule(
            "B608-alias", "Possible SQL injection, alternate id", ["CWE-89", "security"], "error"
        ),
        _rule("B105", "Possible hardcoded password", ["CWE-259", "security"], "error"),
    ]
    results = [
        _hit(
            "B608",
            "Possible SQL injection via string-based query construction.",
            "src/api/orders.py",
            42,
            level="error",
            hint="HIGH",
            column=5,
            snippet="cursor.execute(query)",
            fingerprints={"primaryLocationLineHash": HASH_BANDIT},
        ),
        _hit(
            "B303",
            "Use of an insecure hash function.",
            "src/auth/tokens.py",
            28,
            level="warning",
            hint="MEDIUM",
            column=5,
            snippet="hashlib.md5(password)",
        ),
        _hit(
            "B602",
            "subprocess call with shell=True.",
            "src/ops/backup.py",
            64,
            level="error",
            hint="HIGH",
            column=5,
            snippet="subprocess.Popen(cmd, shell=True)",
        ),
        _hit(
            "B101",
            "Assert is used.",
            "tests/test_orders.py",
            15,
            level="warning",
            hint="LOW",
            column=5,
            snippet="assert user.is_admin",
        ),
        _hit(
            "B608-alias",
            "Possible SQL injection via string-based query construction.",
            "src/api/orders.py",
            42,
            level="error",
            hint="HIGH",
            column=6,
            snippet="cursor.execute(query)",
            fingerprints={"primaryLocationLineHash": HASH_BANDIT},
        ),
        _hit(
            "B105",
            "Possible hardcoded password.",
            "src/unrelated.py",
            70,
            level="error",
            score=7.8,
            column=5,
            snippet='password = "EXAMPLE-NOT-A-PASSWORD"',
            fingerprints={"primaryLocationLineHash": HASH_COLLISION},
        ),
    ]
    return _log("Bandit", "bandit", rules, results)


def _gitleaks() -> dict[str, Any]:
    rules = [
        _rule("generic-api-key", "Generic API key", ["CWE-798", "secret"], "error"),
        _rule("aws-access-token", "Cloud access token", ["CWE-798", "secret"], "error"),
    ]
    results = [
        _hit(
            "generic-api-key",
            "Generic API key in an environment file.",
            ".env",
            3,
            level="error",
            score=8.0,
            column=1,
            snippet="API_KEY=EXAMPLE-KEY-NOT-REAL",
        ),
        _hit(
            "aws-access-token",
            "Cloud access token in infrastructure code.",
            "infra/main.tf",
            12,
            level="error",
            score=8.0,
            column=1,
            snippet='token = "EXAMPLE-TOKEN-NOT-REAL"',
        ),
    ]
    return _log("Gitleaks", "gitleaks", rules, results)


def _trivy() -> dict[str, Any]:
    rules = [
        _rule(
            "AVD-AWS-0086", "Storage bucket allows public access", ["CWE-284", "security"], "error"
        ),
        _rule("AVD-AWS-0132", "Bucket logging is disabled", ["security"], "warning"),
    ]
    results = [
        _hit(
            "AVD-AWS-0086",
            "Storage bucket allows public access.",
            "infra/main.tf",
            55,
            level="error",
            score=7.5,
            column=1,
            snippet='acl = "public-read"',
        ),
        _hit(
            "AVD-AWS-0132",
            "Bucket logging is disabled.",
            "infra/main.tf",
            91,
            level="warning",
            score=4.5,
            column=1,
            snippet="logging { }",
        ),
    ]
    return _log("Trivy", "trivy", rules, results)


def _checkov() -> dict[str, Any]:
    rules = [
        _rule(
            "CKV_AWS_20",
            "Storage bucket ACL allows public access",
            ["CWE-284", "security"],
            "error",
        ),
        _rule(
            "CKV_AWS_19", "Storage bucket has no server-side encryption", ["security"], "warning"
        ),
    ]
    results = [
        _hit(
            "CKV_AWS_20",
            "Storage bucket ACL allows public access.",
            "infra/main.tf",
            55,
            level="error",
            score=7.2,
            column=1,
            snippet='acl = "public-read"',
        ),
        _hit(
            "CKV_AWS_19",
            "Storage bucket has no server-side encryption.",
            "infra/main.tf",
            80,
            level="warning",
            score=5.5,
            column=1,
            snippet="server_side_encryption_configuration { }",
        ),
    ]
    return _log("Checkov", "checkov", rules, results)


def _acme() -> dict[str, Any]:
    rules = [
        _rule("CUSTOM-SQL-1", "Unparameterized query", ["CWE-89", "security"], "error"),
        _rule("CUSTOM-PWD", "Hardcoded password", ["CWE-798", "security"], "error"),
    ]
    results = [
        _hit(
            "CUSTOM-SQL-1",
            "Unparameterized query in the data access layer.",
            "src/db/dao.py",
            10,
            level="error",
            score=8.0,
            column=4,
            snippet="query(user_id)",
        ),
        _hit(
            "CUSTOM-PWD",
            "Password is hardcoded in the bootstrap helper.",
            "src/auth/bootstrap.py",
            4,
            level="error",
            score=7.5,
            column=4,
            snippet='password = "EXAMPLE-NOT-A-PASSWORD"',
        ),
    ]
    return _log("Acme SAST", "acme-sast", rules, results)


def _baseline() -> dict[str, Any]:
    semgrep_rules = [
        _rule(SQL_RULE, "Formatted SQL query", ["CWE-89", "security"], "error"),
        _rule(XSS_RULE, "Untrusted data in a template", ["CWE-79", "security"], "warning"),
        _rule(HASH_RULE, "MD5 used as a password hash", ["CWE-327", "security"], "warning"),
        _rule(CMD_RULE, "subprocess with shell=True", ["CWE-78", "security"], "error"),
    ]
    semgrep_results = [
        _hit(
            SQL_RULE,
            "String formatting is used to build a SQL query.",
            "src/api/orders.py",
            42,
            level="error",
            score=8.2,
            column=8,
            snippet="cursor.execute(query)",
            fingerprints={"primaryLocationLineHash": "baselineonly00000000000000000001"},
        ),
        _hit(
            XSS_RULE,
            "Untrusted data is passed into a Jinja2 template.",
            "src/web/templates.py",
            17,
            level="warning",
            score=3.0,
            column=8,
            snippet="return render_template_string(body)",
        ),
        _hit(
            HASH_RULE,
            "MD5 is used where a password hash is expected.",
            "src/auth/tokens.py",
            28,
            level="warning",
            score=5.0,
            column=8,
            snippet="hashlib.md5(password)",
        ),
        _hit(
            CMD_RULE,
            "subprocess is invoked with shell=True.",
            "src/ops/backup.py",
            64,
            level="error",
            score=8.0,
            column=8,
            snippet="subprocess.run(cmd, shell=True)",
        ),
    ]
    codeql_rules = [
        _rule(
            "py/path-injection", "File path built from user input", ["CWE-22", "security"], "error"
        )
    ]
    codeql_results = [
        _hit(
            "py/path-injection",
            "A file path is built from user input.",
            "src/legacy/migrate.py",
            12,
            level="error",
            score=7.0,
            column=3,
            snippet='open(base + "/" + name)',
        ),
    ]
    return {
        "version": "2.1.0",
        "$schema": SCHEMA,
        "runs": [
            _run("Semgrep OSS", "semgrep", semgrep_rules, semgrep_results),
            _run("CodeQL", "codeql", codeql_rules, codeql_results),
        ],
    }


def _unknown_severity() -> dict[str, Any]:
    rules = [_rule("custom.unknown", "Unknown severity word", ["security"], "warning")]
    results = [
        _hit(
            "custom.unknown",
            "The tool used a severity word this merger does not know.",
            "src/unknown.py",
            1,
            level="warning",
            column=1,
            snippet="value = 1",
            extra_properties={"severity": "purple"},
        ),
    ]
    return _log("Example Tool", "example", rules, results)


def _hostile() -> dict[str, Any]:
    rule_id = 'rule"><b>'
    rules = [_rule(rule_id, "Hostile text", ["security"], "error")]
    results = [
        _hit(
            rule_id,
            "<script>alert(1)</script>",
            "src/hostile.py",
            2,
            level="error",
            score=8.0,
            column=1,
            snippet="</script><script>alert(2)</script>",
        )
    ]
    document = _log('Acme "SAST" <tool>', "hostile", rules, results)
    return document


def _bad_level() -> dict[str, Any]:
    rules = [_rule("R1", "Bad level", ["security"], "warning")]
    hit = _hit("R1", "Level is not a SARIF level.", "src/bad.py", 1, level="warning")
    hit["level"] = "CRITICAL"
    return _log("Example Tool", "example", rules, [hit])


def _missing_message() -> dict[str, Any]:
    rules = [_rule("R1", "Missing message", ["security"], "warning")]
    hit = _hit("R1", "placeholder", "src/bad.py", 1, level="warning")
    del hit["message"]
    return _log("Example Tool", "example", rules, [hit])


def _bad_fingerprint() -> dict[str, Any]:
    rules = [_rule("R1", "Bad fingerprint", ["security"], "warning")]
    hit = _hit("R1", "Fingerprint value is not a string.", "src/bad.py", 1, level="warning")
    hit["partialFingerprints"] = {"primaryLocationLineHash": 1}
    return _log("Example Tool", "example", rules, [hit])


def _start_line_zero() -> dict[str, Any]:
    rules = [_rule("R1", "Zero line", ["security"], "warning")]
    hit = _hit("R1", "Region startLine is zero.", "src/bad.py", 1, level="warning")
    hit["locations"][0]["physicalLocation"]["region"]["startLine"] = 0
    return _log("Example Tool", "example", rules, [hit])


def _manifest() -> dict[str, Any]:
    def member(file_name: str, index: int) -> dict[str, int | str]:
        return {"file": file_name, "runIndex": 0, "resultIndex": index}

    def cluster(cluster_id: str, note: str, members: list[dict[str, int | str]]) -> dict[str, Any]:
        return {"id": cluster_id, "note": note, "members": members}

    s, q, b = "semgrep.sarif", "codeql.sarif", "bandit.sarif"
    return {
        "description": (
            "Human labels for the producer fixtures. A cluster is one underlying issue. "
            "Pairwise precision and recall use the pairs inside each cluster. "
            "Three clusters disagree with the default algorithm on purpose: "
            "reports.py is off by one line, dao.py uses rule ids that are not in the "
            "starter map, and export.py has two different SQL sinks on one line."
        ),
        "inputs": [
            "../producers/semgrep.sarif",
            "../producers/codeql.sarif",
            "../producers/bandit.sarif",
            "../producers/gitleaks.sarif",
            "../producers/trivy.sarif",
            "../producers/checkov.sarif",
            "../producers/acme-sast.sarif",
        ],
        "clusters": [
            cluster(
                "sql-injection-orders",
                (
                    "Same f-string query. Paths differ by file URI, dot segment, "
                    "and a Bandit rule alias that shares primaryLocationLineHash."
                ),
                [member(s, 0), member(s, 9), member(q, 0), member(b, 0), member(b, 4)],
            ),
            cluster("reflected-xss-templates", "Same template sink.", [member(s, 1), member(q, 1)]),
            cluster(
                "weak-hash-tokens",
                "MD5 over a password.",
                [member(s, 2), member(q, 2), member(b, 1)],
            ),
            cluster(
                "command-injection-backup",
                "shell=True on the backup command.",
                [member(s, 3), member(q, 3), member(b, 2)],
            ),
            cluster(
                "public-bucket-main-tf",
                "Public bucket ACL, two IaC tools.",
                [member("trivy.sarif", 0), member("checkov.sarif", 0)],
            ),
            cluster(
                "sql-injection-reports-off-by-one",
                (
                    "Same report query, reported on line 88 and line 89. "
                    "The default algorithm does not merge this."
                ),
                [member(s, 6), member(q, 5)],
            ),
            cluster(
                "sql-injection-dao-unmapped",
                (
                    "Same raw query and CWE-89, but the rule ids are not in the starter map. "
                    "The default algorithm does not merge this."
                ),
                [member(s, 5), member("acme-sast.sarif", 0)],
            ),
            cluster(
                "assert-semgrep",
                "Maintainability assertion. Same line as Bandit B101, different issue.",
                [member(s, 4)],
            ),
            cluster(
                "assert-bandit",
                "Bandit B101 on the same line as the Semgrep assertion. Must stay split.",
                [member(b, 3)],
            ),
            cluster("settings-secret", "API key in application settings.", [member(s, 8)]),
            cluster("path-download", "Path injection only CodeQL reported.", [member(q, 4)]),
            cluster(
                "export-query-a",
                (
                    "Invoice query. Same line and sql-injection family as export-query-b, "
                    "but a different sink. The default algorithm merges these."
                ),
                [member(s, 7)],
            ),
            cluster(
                "export-query-b", "Audit query on the same line as export-query-a.", [member(q, 6)]
            ),
            cluster(
                "url-substring-codeql",
                (
                    "Shares primaryLocationLineHash with the Bandit hardcoded-password result. "
                    "Different tool, so it must stay split."
                ),
                [member(q, 7)],
            ),
            cluster(
                "hardcoded-password-bandit",
                "Hardcoded password. The shared hash with CodeQL is a coincidence.",
                [member(b, 5)],
            ),
            cluster("gitleaks-dotenv", "API key in an env file.", [member("gitleaks.sarif", 0)]),
            cluster(
                "gitleaks-terraform",
                "Token in a Terraform file, different line from the bucket findings.",
                [member("gitleaks.sarif", 1)],
            ),
            cluster(
                "trivy-logging", "Bucket logging, not the public ACL.", [member("trivy.sarif", 1)]
            ),
            cluster(
                "checkov-encryption",
                "Missing encryption, different line from the public ACL.",
                [member("checkov.sarif", 1)],
            ),
            cluster(
                "acme-password", "Hardcoded bootstrap password.", [member("acme-sast.sarif", 1)]
            ),
        ],
    }


def _missing_member() -> dict[str, Any]:
    manifest = _manifest()
    manifest["clusters"][0]["members"] = manifest["clusters"][0]["members"][:-1]
    manifest["description"] = "Same inputs as clusters.json with one member removed."
    return manifest


def _hit(
    rule_id: str,
    message: str,
    uri: str,
    line: int,
    *,
    level: str,
    column: int = 1,
    score: float | None = None,
    hint: str | None = None,
    snippet: str = "value = untrusted()",
    fingerprints: dict[str, str] | None = None,
    code_flows: list[dict[str, Any]] | None = None,
    extra_properties: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {
                        "startLine": line,
                        "startColumn": column,
                        "endLine": line,
                        "endColumn": column + 20,
                        "snippet": {"text": snippet},
                    },
                }
            }
        ],
    }
    if fingerprints:
        result["partialFingerprints"] = fingerprints
    properties: dict[str, Any] = {}
    if score is not None:
        properties["security-severity"] = f"{score:.1f}"
    if hint is not None:
        properties["issue_severity"] = hint
    if extra_properties:
        properties.update(extra_properties)
    if properties:
        result["properties"] = properties
    if code_flows:
        result["codeFlows"] = code_flows
    return result


def _flows(uri: str) -> list[dict[str, Any]]:
    def step(line: int) -> dict[str, Any]:
        return {
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        }

    return [{"threadFlows": [{"locations": [step(40), step(42)]}]}]


def _rule(rule_id: str, text: str, tags: list[str], level: str) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": rule_id,
        "shortDescription": {"text": text},
        "defaultConfiguration": {"level": level},
    }
    if tags:
        rule["properties"] = {"tags": tags}
    return rule


def _log(
    name: str, slug: str, rules: list[dict[str, Any]], results: list[dict[str, Any]]
) -> dict[str, Any]:
    return {"version": "2.1.0", "$schema": SCHEMA, "runs": [_run(name, slug, rules, results)]}


def _run(
    name: str, slug: str, rules: list[dict[str, Any]], results: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "tool": {
            "driver": {
                "name": name,
                "version": "0.0.0-fixture",
                "informationUri": f"https://viveka.lab/tools/{slug}",
                "rules": rules,
            }
        },
        "results": results,
    }


def _dump(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    write_all(Path(__file__).resolve().parents[1])
