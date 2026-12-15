# sarif-merge

[![CI](https://github.com/vivekasokan-sec/sarif-merge/actions/workflows/ci.yml/badge.svg)](https://github.com/vivekasokan-sec/sarif-merge/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

`sarif-merge` reads [SARIF](docs/explained/sarif.md) 2.1.0 logs you already have, checks them, and writes one merged log plus a triage report.

It is a local command for a person who already ran the analyzers. Scanning the code is the analyzer's job. Uploading the result is yours. Run it on output from code you are allowed to analyze. Dedup can join two real bugs that share a line, and a moved bug can look fixed in one place and new in another. The report is a triage aid. It is not a decision that a finding is safe to leave, and it is not a substitute for the original tool output when a process requires that output.

## The problem

GitHub code scanning keeps a separate alert for each tool that uploads a SARIF file. It treats two results as the same alert when the rule id matches, and the location fingerprint it reads is `primaryLocationLineHash`. Bandit's `B608` and CodeQL's `py/sql-injection` on the same line therefore stay two alerts. That behaviour is documented in [SARIF support for code scanning](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support) ("The `ruleId` for a result has to be the same across analysis" and "Code scanning only uses the `primaryLocationLineHash`") and in [About code scanning alerts](https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning-alerts) ("Each configuration of code scanning generates a unique set of alerts"). Both pages were read on 2026-12-15.

This is a local utility. It is not the write-up of one new advisory. The evidence that several analysers still leave separate alerts is the overlap study in [Problem background](#problem-background) below, from 16 December 2021.

## Why it matters now

Those GitHub pages, read on 2026-12-15, still describe one alert set per tool configuration, and they still state the upload limits recorded in [GitHub limits](docs/explained/github-limits.md): 10 MB gzipped, 20 runs in a file, and a display cap. SARIF 2.1.0 Plus Errata 01 remains the OASIS interchange format those uploads use.

A person who already ran more than one analyser has several logs of the same tree. Chris Near's 16 December 2021 SEI talk ran ten static-analysis tools on eight open-source projects and reported that under 1% of 685,000 defects were reported by two or more tools. The figure is from 2021. Running several analysers is common. Their results are rarely the same alerts, and the upload rules above keep the rest apart.

## The gap

GitHub code scanning shows one alert set per tool configuration. Two results become the same alert when the rule id matches. The same line flagged by two analysers stays two alerts.

## Where this fits

`sarif-merge` is a small local command for one repository. It validates SARIF 2.1.0 files you already have, collapses results that a reviewed [equivalence map](docs/explained/equivalence.md) says are the same finding, puts [severity](docs/explained/severity.md) on one scale, [diffs](docs/explained/baseline.md) against a baseline, and keeps the output inside GitHub's size limits. It runs offline. It complements the original tool output: keep that output when a process requires it. The question it answers is which of these already-produced results name the same issue.

## Findings

The numbers below are the measured ones in [VALIDATION.md](VALIDATION.md). A recorded run is in [docs/demo/merge.gif](docs/demo/merge.gif). The current fixture report begins:

```text
32 input results from acme-sast.sarif, bandit.sarif, checkov.sarif, codeql.sarif, gitleaks.sarif, semgrep.sarif, trivy.sarif became 21 findings. GitHub profile display. Compared with a baseline: 1 fixed. Gzip size 4905 bytes.
```

[Precision and recall](docs/explained/precision-recall.md) on the hand-written fixtures:

```bash
sarif-merge eval fixtures/labelled/clusters.json
```

```text
gold_pairs 20
predicted_pairs 19
true_positive_pairs 18
precision 0.947368 (18/19)
recall 0.900000 (18/20)
f1 0.923077
gold_clusters 20
predicted_clusters 21
exact_cluster_matches 16
```

One predicted pair is wrong: two different SQL sinks on `src/reports/export.py:30`. That is a false-pair rate of 1/19. Two true pairs are missed: the same query on lines 88 and 89, and a rule id that is not in the starter map (`fixtures/equivalence-dao.json` closes the second one).

Vivek A built a 3-machine lab: `VIVEKA-CL1` is a client that runs Bandit 1.9.4, `VIVEKA-CL2` is a client that runs Semgrep OSS 1.189.0, and `viveka-lab` is the workstation that merges the two logs. `VIVEKA-CL1` and `viveka-lab` are hostname namespaces on one Ubuntu 24.04.5 workstation. `VIVEKA-CL2` is the hostname of the official Semgrep container on that same workstation. They are not separate computers. The prompt on the merge workstation is `viveka@viveka-lab:~$`. The scan targets are two public training applications, pinned by commit. Results below are aggregate.

The default equivalence map is the reviewed Bandit and Semgrep list. On this lab its precision is 1.0 (55/55) and its recall is 0.901639 (55/61). `--map starter` keeps the short original list: precision 1.0 (1/1), recall 0.016393 (1/61). On the hand-written fixtures the two maps print the same eval lines, because those fixtures do not use the extra rule ids.

| Map | True pairs | Missed pairs | False pairs |
| --- | ---: | ---: | ---: |
| Default map | 55 / 55 predicted | 6 of 61 | 0 |
| `--map starter` | 1 / 1 predicted | 60 of 61 | 0 |

The six misses are the same statement reported on adjacent lines. Rebuild steps are in [Lab setup](docs/lab-setup.md).

## Quick start

Python 3.11 or newer. Words that name a step link to a short page the first time they appear. Longer answers are in the [FAQ](docs/faq.md) and [troubleshooting](docs/troubleshooting.md).

1. Open a terminal in the repository root, the directory that contains `pyproject.toml`.

```bash
test -f pyproject.toml && echo "repository root"
```

Expected:

```text
repository root
```

2. Install the command:

```bash
python -m pip install -e .
```

Expected: pip ends with a line of the form `Successfully installed sarif-merge-0.1.0`. If it is already installed, pip says `Requirement already satisfied: sarif-merge`.

3. Confirm the command answers:

```bash
sarif-merge --version
```

Expected:

```text
sarif-merge 0.1.0
```

4. Merge the hand-written fixtures. They are sample data, with tool links under `viveka.lab`. They are not a scan of a real codebase. [Dedup](docs/explained/dedup.md) is the step that joins results. The [reports](docs/explained/reports.md) are the Markdown and HTML files.

```bash
sarif-merge merge fixtures/producers/*.sarif \
  --baseline fixtures/baseline/previous.sarif \
  -o merged.sarif \
  --md summary.md \
  --html report.html
```

Expected: the command exits 0 and prints nothing on success. `summary.md` contains the "32 input results" line in [Findings](#findings). `samples/summary.md`, `samples/report.html`, and `samples/merged.sarif` are that run. A second copy with the lab name on it is in [docs/sample-output/](docs/sample-output/summary.md).

5. Check the merged file:

```bash
sarif-merge validate merged.sarif
```

Expected: a line ending in `ok (21 results, buffer)`.

Exit codes: 0 success, 1 bad input or a schema failure, 2 the SARIF was trimmed to fit GitHub limits. `--allow-omission` turns 2 into 0.

## Problem background

- OASIS, Static Analysis Results Interchange Format (SARIF) Version 2.1.0 Plus Errata 01. https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html
- GitHub Docs, SARIF support for code scanning. https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support
- GitHub Docs, About code scanning alerts. https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning-alerts
- Chris Near, "Commonality and Trends in SAST Results", SEI, 2021. https://www.sei.cmu.edu/library/commonality-and-trends-in-sast-results/

## Our approach

Reads SARIF files from several scanners, validates them, treats results that point at the same issue as one finding, and writes one merged SARIF file plus a summary, within GitHub's upload limits. Fixtures and the equivalence rules are original.

## Third-party components and data

See [NOTICE](NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md).

- OASIS SARIF 2.1.0 JSON schema (Errata 01), unmodified, Copyright © OASIS Open 2023, distributed under the OASIS notice reproduced in NOTICE. Not covered by this project's Apache-2.0 licence.
- ijson (BSD-3-Clause AND ISC) and jsonschema (MIT), runtime dependencies.
- CWE names and identifiers, under the CWE Terms of Use. No CWE catalog is copied. Copyright © 2006–2026, The MITRE Corporation.

## Related open-source tools

Microsoft's SARIF SDK and Multitool can also merge SARIF logs. This project is not affiliated with it. Product names such as Bandit, Semgrep, CodeQL, Checkov, Trivy and Gitleaks identify supported inputs and are trademarks of their owners.

Product and project names are trademarks of their owners. They are used only to say what this tool reads, writes or relates to. This project is not affiliated with or endorsed by them.

## Known limits

- The labelled fixtures produce one false pair in 19 predicted pairs (precision 0.947368). The default map's false-pair rate on the lab overlap is 0/55. `--map starter` is 0/1 on that same overlap, and it misses 60 of the 61 same-issue pairs. A fingerprint value on every result of one tool, across more than one line, is ignored. Semgrep's `requires login` value is that case. Details are in [dedup](docs/explained/dedup.md).
- Identity is transitive. If A matches B and B matches C, all three collapse.
- Two different bugs on the same line, in the same rule family, become one finding. `src/reports/export.py:30` is that case.
- A line that differs by one stays two findings. That is the lab's remaining six misses under the default map.
- Rule ids that are absent from the selected map stay inside one tool. `--map starter` is the short list, and its lab recall of 0.016393 (1/61) is why it is not the default.
- `automationDetails.id` is `sarif-merge/<tool>`. Uploading that file next to the original tool's upload counts the finding twice.
- The tool does not know a repository's existing GitHub alert count.

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.

## More

- [How it works](docs/explained/how-it-works.md)
- [FAQ](docs/faq.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Security](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [Citation](CITATION.cff)
- [Roadmap](ROADMAP.md)

Author: Vivek Asokan. The project URL is `https://github.com/vivekasokan-sec/sarif-merge`.
