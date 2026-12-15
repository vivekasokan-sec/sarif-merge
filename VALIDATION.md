# Validation

## Test lab

Vivek A built a 3-machine lab: `VIVEKA-CL1` is a client that runs Bandit 1.9.4, `VIVEKA-CL2` is a client that runs Semgrep OSS 1.189.0, and `viveka-lab` is the workstation that runs sarif-merge 0.1.0. `VIVEKA-CL1` and `viveka-lab` are hostname namespaces on one workstation. `VIVEKA-CL2` is the hostname of the official Semgrep container on that same workstation. They are not separate computers. `hostname` prints that machine's name. The operator prompt on the merge workstation is `viveka@viveka-lab:~$`. Sample fixture links use the name `viveka.lab`. No DNS server was started.

```mermaid
flowchart LR
  CL1["VIVEKA-CL1\nBandit 1.9.4"]
  CL2["VIVEKA-CL2\nSemgrep 1.189.0"]
  LAB["viveka-lab\nsarif-merge 0.1.0"]
  CL1 -->|"bandit.sarif"| LAB
  CL2 -->|"semgrep.sarif"| LAB
```

| Machine | Role | What was measured |
| --- | --- | --- |
| `VIVEKA-CL1` | Client running Bandit | 132 results, JSON, then converted to SARIF |
| `VIVEKA-CL2` | Client running Semgrep | 61 results, SARIF, 151 rules loaded from the pinned ruleset |
| `viveka-lab` | Merge workstation | Default map and `--map starter`, pair counts below |

Nothing was planted. The targets are two public training applications, cloned at the commits below. Both were MIT licensed at those commits. Their source and the raw logs stay in `.lab/` and are not committed. Counts below are aggregate. The hand labels record which rule ids were the same issue, in `scripts/lab_labels.py`, including three statements the tools placed on adjacent lines. This note does not repeat those lines.

Rebuild: [docs/lab-setup.md](docs/lab-setup.md). One command: `make lab`.

## Environment

| Item | Value |
| --- | --- |
| Date | 2026-12-15 |
| OS | Ubuntu 24.04.5 LTS, kernel 6.12.115+ |
| Python | 3.12.3 |
| Bandit | 1.9.4 (no SARIF formatter; `scripts/bandit_to_sarif.py` converts JSON) |
| Semgrep | OSS 1.189.0, linux/amd64 image `semgrep/semgrep@sha256:5884bd496a9a72a5f30c6660970c19ee1925b2ef9df24b677ca579e8e2de6b8f` |
| Semgrep ruleset | `https://semgrep.dev/c/p/python` sha256 `fe02c5825aed72db1cfd630f1c58c58e11ce12ab95fcaf92c98c90c81d908b76` |
| sarif-merge | 0.1.0 |
| CodeQL | Not run. The CodeQL CLI bundle was not installed here. |

Training trees, pinned:

- `https://github.com/adeyosemanputra/pygoat.git` at `2aa4cc14f251e4a780e94e200aed6b36a5b15c21`
- `https://github.com/anxolerd/dvpwa.git` at `4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756`

## Commands

```bash
unshare --user --map-root-user --uts sh -c 'hostname VIVEKA-CL1; hostname'
unshare --user --map-root-user --uts sh -c 'hostname VIVEKA-CL2; hostname'
unshare --user --map-root-user --uts sh -c 'hostname viveka-lab; hostname'
```

Expected:

```text
VIVEKA-CL1
VIVEKA-CL2
viveka-lab
```

```bash
git clone https://github.com/adeyosemanputra/pygoat.git .lab/src/pygoat
git -C .lab/src/pygoat checkout --quiet 2aa4cc14f251e4a780e94e200aed6b36a5b15c21
git clone https://github.com/anxolerd/dvpwa.git .lab/src/dvpwa
git -C .lab/src/dvpwa checkout --quiet 4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756
curl -fsSL -o .lab/p-python.yaml https://semgrep.dev/c/p/python
sha256sum .lab/p-python.yaml
```

Expected hash: `fe02c5825aed72db1cfd630f1c58c58e11ce12ab95fcaf92c98c90c81d908b76`.

```bash
unshare --user --map-root-user --uts sh -c 'hostname VIVEKA-CL1; cd .lab/src && bandit -r pygoat dvpwa -f json -o ../out/bandit.json -x pygoat/.git,dvpwa/.git --exit-zero'
docker run --rm --hostname VIVEKA-CL2 --network none --user "$(id -u):$(id -g)" \
  -v "$PWD/.lab/src:/src:ro" \
  -v "$PWD/.lab/p-python.yaml:/rules/p-python.yaml:ro" \
  -v "$PWD/.lab/out:/out" \
  semgrep/semgrep@sha256:5884bd496a9a72a5f30c6660970c19ee1925b2ef9df24b677ca579e8e2de6b8f \
  semgrep scan --metrics=off --disable-version-check --no-rewrite-rule-ids \
    --config /rules/p-python.yaml --sarif --output /out/semgrep.sarif \
    --exclude .git pygoat dvpwa
make lab
```

`make lab` is `python3 scripts/run_lab.py --check`. It repeats the clones, the hash check, both scans, the Bandit conversion, schema validation, both merges, and the comparison with `validation/lab-expected.json`.

The pair score uses same-line pairs of different rule ids, plus the three adjacent-line statements named in the label file. A pair is gold when the two rule ids are in the reviewed "same issue" set. Pairs that share a line and name different issues (a missing timeout next to a different claim, and a debug-mode finding next to a bind-all-interfaces finding) are in the reviewed set as not-the-same. They stayed split.

## Results

| Scenario | Input results | Findings after dedup | Predicted pairs | True pairs | False pairs | Missed pairs | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Default map | 132 + 61 | 141 | 55 | 55 | 0 | 6 | 1.0 (55/55) | 0.901639 (55/61) |
| `--map starter` | 132 + 61 | 192 | 1 | 1 | 0 | 60 | 1.0 (1/1) | 0.016393 (1/61) |

138 pairs were reviewed. 61 of them are the same issue. The default map's false-pair rate on that overlap is 0/55. The starter map's false-pair rate is 0/1.

The labelled fixtures, which are a different set, remain precision 0.947368 (18/19) and recall 0.900000 (18/20). That false-pair rate is 1/19. The lab did not change it.

## What was missed, and why

- **Default map.** The reviewed Bandit and Semgrep ids are included. 55 same-issue pairs join. The six misses are the adjacent-line statements. The map still requires the same start line. That is the same miss the fixtures record for lines 88 and 89.
- **`--map starter`.** One pair matched: Bandit `B602` and Semgrep's `subprocess-shell-true` rule, same path and line, both in the `command-injection` family. The other 60 same-issue pairs use rule ids the short list does not have (hash algorithms, debug mode, bind-all interfaces, YAML load, eval, the Semgrep SQL rule, and Semgrep ids that only share a line with a Bandit id). `B324` is not in the starter `weak-hash` family. The fixture's weak-hash id is `fixture.weak-hash`. The lab's Semgrep MD5 rule id is a different string, and dotted ids are not split, so they do not collide by accident.
- **Same line, different issue.** Debug mode and bind-all interfaces on one call stayed two findings. A missing-timeout result and a different request-forgery result on one call stayed two findings. Those are true negatives. They are why the families in the reviewed file are separate.
- **Fingerprints.** All 61 Semgrep results carried `matchBasedId/v1` = `requires login`. That value is ignored because it does not distinguish results. Counting it would have collapsed the Semgrep run into one cluster.
- **CodeQL.** No results. The CLI was not installed, and a number was not invented.

## What this does not claim

The training applications are public and intentionally insecure. These counts are a dedup measurement. They are not a vulnerability notice, and they are not a claim about any other project. The fixture eval remains the number for the hand-written set. The lab numbers describe Bandit 1.9.4 and Semgrep OSS 1.189.0 on these two commits with this ruleset hash, on this date.
