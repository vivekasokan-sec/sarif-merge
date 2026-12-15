# sarif-merge summary

Vivek A · viveka-lab

32 input results from acme-sast.sarif, bandit.sarif, checkov.sarif, codeql.sarif, gitleaks.sarif, semgrep.sarif, trivy.sarif became 21 findings. GitHub profile display. Compared with a baseline: 1 fixed. Gzip size 4905 bytes.

## Counts

| Severity | Findings |
| --- | ---: |
| high | 15 |
| medium | 5 |
| low | 1 |
| note | 1 |

## By state

| State | Findings |
| --- | ---: |
| new | 17 |
| unchanged | 3 |
| updated | 1 |
| fixed | 1 |

## By tool

| Tool | Findings |
| --- | ---: |
| Acme SAST | 2 |
| Bandit | 2 |
| Checkov | 1 |
| CodeQL | 8 |
| Gitleaks | 2 |
| Semgrep OSS | 5 |
| Trivy | 2 |

## Findings

| Severity | State | Tool | Rule | Location | Message | Also found by |
| --- | --- | --- | --- | --- | --- | --- |
| high | new | Gitleaks | generic-api-key | .env:3:1 | Generic API key in an environment file. |  |
| high | new | Gitleaks | aws-access-token | infra/main.tf:12:1 | Cloud access token in infrastructure code. |  |
| high | new | Trivy | AVD-AWS-0086 | infra/main.tf:55:1 | Storage bucket allows public access. | Checkov CKV_AWS_20 |
| high | unchanged | CodeQL | py/sql-injection | src/api/orders.py:42:3 | This query is built from user input. | Bandit B608, Bandit B608-alias, Semgrep OSS fixture.sql-injection |
| high | new | Semgrep OSS | fixture.sql-injection | src/api/reports.py:88:8 | String formatting is used to build a SQL query. |  |
| high | new | CodeQL | py/sql-injection | src/api/reports.py:89:3 | This query is built from user input. |  |
| high | new | Acme SAST | CUSTOM-PWD | src/auth/bootstrap.py:4:4 | Password is hardcoded in the bootstrap helper. |  |
| high | new | Semgrep OSS | fixture.generic-api-key | src/config/settings.py:8:8 | A generic API key is assigned in source. |  |
| high | new | Acme SAST | CUSTOM-SQL-1 | src/db/dao.py:10:4 | Unparameterized query in the data access layer. |  |
| high | new | Semgrep OSS | acme.custom.raw-query | src/db/dao.py:10:8 | A raw query is built from request data. |  |
| high | new | CodeQL | py/path-injection | src/files/download.py:33:3 | A file path is built from user input. |  |
| high | fixed | CodeQL | py/path-injection | src/legacy/migrate.py:12:3 | A file path is built from user input. |  |
| high | unchanged | CodeQL | py/command-line-injection | src/ops/backup.py:64:3 | A command line is built from untrusted data. | Bandit B602, Semgrep OSS fixture.command-injection |
| high | new | CodeQL | py/sql-injection | src/reports/export.py:30:3 | This query is built from user input. | Semgrep OSS fixture.sql-injection |
| high | new | Bandit | B105 | src/unrelated.py:70:5 | Possible hardcoded password. |  |
| medium | new | Checkov | CKV_AWS_19 | infra/main.tf:80:1 | Storage bucket has no server-side encryption. |  |
| medium | new | Trivy | AVD-AWS-0132 | infra/main.tf:91:1 | Bucket logging is disabled. |  |
| medium | unchanged | CodeQL | py/weak-sensitive-data-hashing | src/auth/tokens.py:28:3 | A weak hash protects sensitive data. | Bandit B303, Semgrep OSS fixture.weak-hash |
| medium | new | CodeQL | py/incomplete-url-substring-sanitization | src/other.py:3:3 | A URL substring check is not a host check. |  |
| medium | updated | Semgrep OSS | fixture.reflected-xss | src/web/templates.py:17:8 | Untrusted data is passed into a Jinja2 template. | CodeQL py/reflective-xss |
| low | new | Bandit | B101 | tests/test_orders.py:15:5 | Assert is used. |  |
| note | new | Semgrep OSS | fixture.useless-assert | tests/test_orders.py:15:8 | This assertion is not a security check. |  |
