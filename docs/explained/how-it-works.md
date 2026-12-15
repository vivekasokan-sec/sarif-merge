# How it works

`sarif-merge` is a local program. It reads SARIF files from disk, builds an in-memory list of findings, clusters them, optionally compares the clusters with a baseline, trims the SARIF to the GitHub profile you chose, and writes the files you named.

## A simple example

Seven fixture logs go in. Twenty-one findings come out. One of those is a join of three tools on `src/api/orders.py:42`. One baseline-only finding is reported as fixed and left out of the SARIF. The gzip of the written SARIF is 4905 bytes.

```bash
sarif-merge merge fixtures/producers/*.sarif \
  --baseline fixtures/baseline/previous.sarif \
  -o merged.sarif --md summary.md --html report.html
```

## Why it matters

Each input run stays attached to the tool that produced it until dedup chooses a winner. The merged log has one run per winning tool. A synthetic tool name would throw away the grouping GitHub already shows.

The pieces, in the order the command uses them:

1. **Load.** Files at or above `--stream-threshold` (8 MiB) are read run by run with the pure-Python `ijson` backend. One run still has to fit in memory. `--max-input-bytes` defaults to 256 MiB and refuses a larger file before parse.
2. **Validate.** The default checks the file against the vendored OASIS schema. A streamed file checks the version, then each run. `--no-validate` skips that. Use it for a file you already trust.
3. **Filter.** `--min-severity`, `--tool`, `--path`, and `--exclude-path` apply before dedup, to the baseline as well. `*` does not cross a directory. `**` does, and `src/**/*.py` also matches `src/orders.py`. `--tool Bandit` matches `tool.driver.name` without case sensitivity.
4. **Dedup.** See [Dedup](dedup.md) and the [equivalence map](equivalence.md). The default map includes the reviewed Bandit and Semgrep ids. `--map starter` uses the short original list.
5. **Baseline.** See [Baseline](baseline.md).
6. **Limits.** See [GitHub limits](github-limits.md).
7. **Write.** SARIF, and the [reports](reports.md) when you pass `--md` and `--html`.

The tool does not run Semgrep, CodeQL, or Bandit. It does not upload to GitHub. It does not open a network connection. It does not evaluate a snippet or open a path named inside a log.

Output paths are the ones you pass. The tool will not overwrite an input file. It will overwrite an output file that is not an input.

Microsoft's [SARIF SDK and Multitool](https://github.com/microsoft/sarif-sdk) can also merge SARIF logs. This repository does not contain that code, and this project is not affiliated with it.

This tool joins results whose rule ids are in the same hand-maintained family and that name the same file and line. GitHub code scanning, as documented on 2026-12-15, treats two results as the same alert when the rule id matches, and the location fingerprint it reads is `primaryLocationLineHash`. The family key is written into the merged file.
