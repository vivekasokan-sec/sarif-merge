# Changelog

## Unreleased

- Docs: problem, why it matters, where this fits, findings, and references in the README.
- Licence notices: the OASIS permission text in NOTICE, THIRD_PARTY entries for ijson and jsonschema, and the CWE terms. NOTICE and THIRD_PARTY ship beside the vendored schema.
- The hand-written Semgrep fixture uses neutral rule ids such as `fixture.sql-injection`.
- The lab Semgrep container uses `--network none` and a read-only source mount. The pinned digest is the linux/amd64 manifest.

## 0.1.0 - 2026-12-15

Initial release.

- Validate SARIF 2.1.0 logs against the vendored OASIS schema.
- Merge runs, deduplicate across tools, and diff against a baseline.
- Normalise severity, filter by severity, tool, and path, and write SARIF, Markdown, and HTML.
- Keep the SARIF file inside the GitHub code scanning limits recorded on this date.
- Labelled fixtures and `sarif-merge eval` for pairwise precision and recall.
- HTML report uses a hash-based content security policy, with no `unsafe-inline`.
- A fingerprint value stamped on every result of one tool is not an identity key.
- Optional `--lab-label` for the Markdown and HTML reports.
- Lab measurement against Bandit 1.9.4 and Semgrep OSS 1.189.0, recorded in `VALIDATION.md`.
- The default equivalence map includes the rule ids reviewed on that lab. `--map starter` keeps the short original list.
- SHA-pinned GitHub Actions, CodeQL, Scorecard, Dependabot, and a tag-only provenance workflow.
- The project image installs Bandit only. The lab runs Semgrep OSS 1.189.0 from `semgrep/semgrep` pinned by digest, so the image does not ship `mcp` 1.29.0 or `wcmatch` 8.5.2.
- The image build pins setuptools 84.2.1 in the hashed requirements so `pip install --no-build-isolation` can load the build backend.
