# Lab setup

This is the rebuild of the lab that produced [VALIDATION.md](../VALIDATION.md). The date of that run is 2026-12-15.

Vivek A built a 3-machine lab: `VIVEKA-CL1` is a client that runs Bandit, `VIVEKA-CL2` is a client that runs Semgrep, and `viveka-lab` is the workstation that merges the logs. `VIVEKA-CL1` and `viveka-lab` are hostname namespaces on one Ubuntu 24.04.5 workstation, set with `unshare`. `VIVEKA-CL2` is the hostname of the official Semgrep container on that same workstation. They are not separate computers, and they share one kernel. The name `viveka.lab` appears in the sample fixture URIs. No DNS server was started.

```mermaid
flowchart LR
  CL1["VIVEKA-CL1\nBandit 1.9.4"]
  CL2["VIVEKA-CL2\nSemgrep 1.189.0"]
  LAB["viveka-lab\nsarif-merge 0.1.0"]
  CL1 -->|"bandit.sarif"| LAB
  CL2 -->|"semgrep.sarif"| LAB
```

| Machine | Hostname | Role | Software on 2026-12-15 |
| --- | --- | --- | --- |
| Client 1 | `VIVEKA-CL1` | Bandit | Bandit 1.9.4, Python 3.12.3 |
| Client 2 | `VIVEKA-CL2` | Semgrep | linux/amd64 image `semgrep/semgrep@sha256:5884bd496a9a72a5f30c6660970c19ee1925b2ef9df24b677ca579e8e2de6b8f` (tag 1.189.0), ruleset sha256 `fe02c5825aed72db1cfd630f1c58c58e11ce12ab95fcaf92c98c90c81d908b76` |
| Merge | `viveka-lab` | sarif-merge | sarif-merge 0.1.0, prompt `viveka@viveka-lab:~$` |

The scan targets are two public training applications. Nothing was planted in them. Their source is downloaded into `.lab/`, which git ignores. The notes below give counts, not a line-by-line finding list.

## 1. Install the workstation tools

Python 3.11 or newer, git, `unshare` (from `util-linux`), and Docker.

```bash
python -m pip install -e ".[dev]"
python -m pip install 'bandit==1.9.4'
```

Do not `pip install` Semgrep into this environment. Semgrep 1.189.0 pins `mcp` 1.29.0 and `wcmatch` 8.5.2. `semgrep scan` starts pysemgrep, which imports the mcp command, so removing `mcp` breaks the scan. The `wcmatch` release on that path is the one CVE-2026-132276 covers. This project's image installs Bandit only. The lab runs the official image, pinned to the linux/amd64 manifest of tag 1.189.0:

```bash
docker run --rm semgrep/semgrep@sha256:5884bd496a9a72a5f30c6660970c19ee1925b2ef9df24b677ca579e8e2de6b8f semgrep --version
```

Expected:

```text
1.189.0
```

```bash
bandit --version
```

```text
bandit 1.9.4
```

```bash
sarif-merge --version
```

```text
sarif-merge 0.1.0
```

## 2. Check the three hostnames

```bash
unshare --user --map-root-user --uts sh -c 'hostname VIVEKA-CL1; hostname'
unshare --user --map-root-user --uts sh -c 'hostname VIVEKA-CL2; hostname'
unshare --user --map-root-user --uts sh -c 'hostname viveka-lab; hostname'
```

Expected, one name per command:

```text
VIVEKA-CL1
VIVEKA-CL2
viveka-lab
```

`make lab` repeats this name check. The Semgrep scan in section 5 is the container with `--hostname VIVEKA-CL2`, not the namespace above.

The shell prompt you type at on the merge machine is:

```text
viveka@viveka-lab:~$
```

Set it for the session with:

```bash
export PS1='viveka@viveka-lab:~$ '
```

## 3. Download the training trees

These are public projects used as training corpora. The commits are the ones scanned on 2026-12-15.

```bash
mkdir -p .lab/src
git clone https://github.com/adeyosemanputra/pygoat.git .lab/src/pygoat
git -C .lab/src/pygoat checkout --quiet 2aa4cc14f251e4a780e94e200aed6b36a5b15c21
git clone https://github.com/anxolerd/dvpwa.git .lab/src/dvpwa
git -C .lab/src/dvpwa checkout --quiet 4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756
```

Expected: `git -C .lab/src/pygoat rev-parse HEAD` prints `2aa4cc14f251e4a780e94e200aed6b36a5b15c21`. The other command prints `4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756`.

Both projects were MIT licensed at those commits.

## 4. Pin the Semgrep rules

```bash
curl -fsSL -o .lab/p-python.yaml https://semgrep.dev/c/p/python
sha256sum .lab/p-python.yaml
```

Expected:

```text
fe02c5825aed72db1cfd630f1c58c58e11ce12ab95fcaf92c98c90c81d908b76  .lab/p-python.yaml
```

Stop if the hash differs. The registry has moved, and a new file is not the 2026-12-15 lab.

## 5. Scan from the two clients

```bash
mkdir -p .lab/out
unshare --user --map-root-user --uts sh -c '
  hostname VIVEKA-CL1
  cd .lab/src
  bandit -r pygoat dvpwa -f json -o ../out/bandit.json -x pygoat/.git,dvpwa/.git --exit-zero
'
docker run --rm --hostname VIVEKA-CL2 --network none --user "$(id -u):$(id -g)" \
  -v "$PWD/.lab/src:/src:ro" \
  -v "$PWD/.lab/p-python.yaml:/rules/p-python.yaml:ro" \
  -v "$PWD/.lab/out:/out" \
  semgrep/semgrep@sha256:5884bd496a9a72a5f30c6660970c19ee1925b2ef9df24b677ca579e8e2de6b8f \
  semgrep scan --metrics=off --disable-version-check --no-rewrite-rule-ids \
    --config /rules/p-python.yaml --sarif --output /out/semgrep.sarif \
    --exclude .git pygoat dvpwa
```

The digest above is the linux/amd64 manifest of tag 1.189.0, not the multi-arch index. The container has no network. The training trees are mounted read-only. `.lab/out` is the write. `--hostname VIVEKA-CL2` is the client name. `--user` keeps `.lab/out/semgrep.sarif` owned by you. A rescan from this image on 2026-12-15 matched the earlier workstation scan: the same 61 findings, compared on rule id, path, line, column, message, snippet, and fingerprint.

`--no-rewrite-rule-ids` keeps the rule id that was published in the ruleset. Without it, Semgrep prefixes every id with the path of the YAML file, and the equivalence map cannot see `B602`'s partner.

Expected: Bandit's JSON has 132 results. Semgrep's SARIF has 61 results. Semgrep writes `fingerprints.matchBasedId/v1` as `requires login` on every result. That value is ignored during dedup. See [Dedup](explained/dedup.md).

Bandit 1.9.4 has no SARIF formatter. `scripts/bandit_to_sarif.py` converts the JSON. The converter was written for this lab.

## 6. Merge and score

```bash
make lab
```

`make lab` repeats the download, the hash check, both scans, the conversion, and the score. It exits 0 when the numbers match `validation/lab-expected.json`.

Expected, the `default` object (the reviewed map that ships) and the `starter` object (`--map starter`):

```text
default precision 1.0 (55/55), recall 0.901639 (55/61), false pairs 0
starter precision 1.0 (1/1), recall 0.016393 (1/61), false pairs 0
```

The default map's one gap on this lab is six adjacent-line pairs. The starter map's one match is Bandit `B602` with Semgrep's `subprocess-shell-true` rule on the same line. The hand labels are rule-id pairs in `scripts/lab_labels.py`.

## 7. Look at a report that carries the lab name

The training-tree logs contain snippets of those projects, so they are not copied into git. The committed sample uses the fixtures and the lab label:

```bash
sarif-merge merge fixtures/producers/*.sarif \
  --baseline fixtures/baseline/previous.sarif \
  --lab-label "Vivek A · viveka-lab" \
  -o /tmp/viveka-merged.sarif \
  --md /tmp/viveka-summary.md \
  --html /tmp/viveka-report.html
```

Expected: the second line of the Markdown file is `Vivek A · viveka-lab`. The same page is committed at [docs/sample-output/summary.md](sample-output/summary.md).
