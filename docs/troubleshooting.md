# Troubleshooting

## `sarif-merge: command not found`

The install step puts a script on your PATH. Use the module form while you find it:

```bash
python -m sarif_merge --version
```

Expected: `sarif-merge 0.1.0`.

If `python -m pip install -e .` succeeded and the shell still cannot see `sarif-merge`, the script is in that Python's user bin directory. Add it to PATH, or keep using `python -m sarif_merge`.

## Exit code 1 and a schema message

The input is not SARIF 2.1.0, or a field has the wrong type. `sarif-merge validate path.sarif` prints the file and the schema error.

```bash
sarif-merge validate fixtures/good/minimal.sarif
```

Expected: a line ending in `ok (0 results, buffer)` for that empty-runs fixture.

Bandit 1.9.4 cannot write SARIF (`-f sarif` is not a choice). Convert Bandit's JSON with `scripts/bandit_to_sarif.py`, which the lab runner calls, or pass `--no-validate` only for a file you already trust.

## Exit code 2

The merged SARIF was cut to the GitHub profile. Read stderr. The HTML report is the full dedup list. To keep a file GitHub will accept and still exit 0, add `--allow-omission`. To refuse the trim and emit everything, use `--github-profile off` and expect GitHub to reject an over-size upload.

## Two tools that should match did not

Check the start lines in the two logs before changing the map. A difference of one line is a miss this tool keeps. If the lines match, add the rule ids to an [equivalence file](explained/equivalence.md) and rerun. Do that after reading both rules. A family join on a shared line also joins every other member of that family on that line.

## The HTML filters do nothing

The script is allowed by a hash in the content security policy. Opening the file from disk works in current browsers for this page. If you copied the markup into another page, or a proxy removed the meta tag, the browser blocks the script. Use the committed page in `docs/sample-output/report.html`, or regenerate it with `sarif-merge merge`.

## `make lab` says the ruleset hash differs

`https://semgrep.dev/c/p/python` changed after 2026-12-15. The expected sha256 is `fe02c5825aed72db1cfd630f1c58c58e11ce12ab95fcaf92c98c90c81d908b76`. Do not update `validation/lab-expected.json` to match a new download unless you re-read the overlap and replace the hand labels. The old numbers would describe a different ruleset.

## `make lab` cannot find `unshare`

Install `util-linux`. `make lab` checks the three hostnames with `unshare` before it scans. Without `unshare` that check has nothing to prove, and `make lab` exits before the scan. The Semgrep scan itself is a container whose hostname is `VIVEKA-CL2`.

## `make verify` fails on the README

`tests/test_docs.py` and `scripts/check_readme_metrics.py` require the README to contain the eval output and the lab pair counts. If you changed dedup, rerun `sarif-merge eval fixtures/labelled/clusters.json`, put that output in the README, and rerun `make lab` only after the hand labels are still honest.

## pip installed a different `jsonschema`

A `pip install` of Semgrep 1.189.0 into this project's environment replaces `jsonschema` 4.26.0 with 4.25.x. That happened on the lab workstation before Semgrep was removed from the scanner install. Do not install Semgrep with pip. The runtime pin stays `jsonschema[format]==4.26.0`. The project image installs only Bandit into `/opt/scanners`.

## Semgrep is not in the project image

Semgrep 1.189.0 pins `mcp` 1.29.0 and `wcmatch` 8.5.2. `semgrep scan` execs pysemgrep, and pysemgrep imports the mcp command at startup, so `pip uninstall mcp` makes the scan exit before it reads a file. `wcmatch` 8.5.2 is reachable from that same scan: `semgrep/target_manager.py` calls `glob.globmatch` with `GLOBSTAR | DOTGLOB`, which is the CVE-2026-132276 path. No published Semgrep release accepts `wcmatch` 11.2. `make lab` runs the official image instead:

```text
semgrep/semgrep@sha256:5884bd496a9a72a5f30c6660970c19ee1925b2ef9df24b677ca579e8e2de6b8f
```

That digest is the linux/amd64 manifest of tag 1.189.0, resolved on 2026-12-15, not the multi-arch index. `make lab` runs it with `--network none` and mounts the training trees read-only. A scan of the two training trees from this image matched the earlier workstation scan: 61 findings, same rule id, path, line, column, message, snippet, and fingerprint.

## Docker Hub returned 429, and the daemon was not installed

The first attempt to pin `python:3.12-slim` got HTTP 429 from Docker Hub, and the workstation had no `docker` command. The project image therefore pins the linux/amd64 manifest that public ECR returned for `public.ecr.aws/docker/library/python:3.12-slim` on 2026-12-15:

```text
sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217
```

The Semgrep scan does need a daemon. It uses the official image digest above, which the registry returned on 2026-12-15. Bandit still runs under `unshare` and does not need that image. If `docker` is missing or the daemon is stopped, `make lab` exits before the Semgrep scan. Start the daemon and rerun. The two git clones and `https://semgrep.dev/c/p/python` do not need Docker.

## Semgrep prefixes rule ids with the config path

A local rules file makes Semgrep rewrite each rule id into a dotted path unless you pass `--no-rewrite-rule-ids`. The first lab rescan did that. Every id became something like `agent.repos....subprocess-shell-true`, the default map matched nothing, and the score collapsed to zero reviewed pairs. The lab command includes the flag. If a merged report shows rule ids that start with a filesystem path, rerun the scan with `--no-rewrite-rule-ids`.

## Every Semgrep result says `requires login`

Semgrep OSS 1.189.0 wrote `fingerprints.matchBasedId/v1` as the text `requires login` on all 61 results. A fingerprint that is on every result of one tool, across more than one line, is not an identity. The results are still matched by rule, path, and line. See [Dedup](explained/dedup.md).
