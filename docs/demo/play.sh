#!/bin/bash
# Replay the demo. The visible prompt is the lab prompt.
set -euo pipefail
cd "$(dirname "$0")/../.."
run() {
  printf 'viveka@viveka-lab:~$ %s\n' "$1"
  bash -c "$1"
  printf '\n'
  sleep 2
}
run "sarif-merge --version"
run "sarif-merge merge fixtures/producers/*.sarif --baseline fixtures/baseline/previous.sarif --lab-label 'Vivek A · viveka-lab' -o /tmp/viveka-merged.sarif --md /tmp/viveka-summary.md --html /tmp/viveka-report.html && head -n 6 /tmp/viveka-summary.md"
run "sarif-merge eval fixtures/labelled/clusters.json"
