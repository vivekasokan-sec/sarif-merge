# What is an equivalence map?

An equivalence map is a list of rule ids that name the same bug class. `B608`, `py/sql-injection`, and the fixture id `fixture.sql-injection` are one family, `sql-injection`. A family match is also a path match and a start-line match. The map alone does not join different files. The hand-written Semgrep fixture uses ids such as `fixture.sql-injection`. It does not contain Semgrep rules. The published Semgrep ids stay in the map because the lab logs use those names.

## A simple example

The default families live in `src/sarif_merge/equivalence.py`. They are the short starter list, plus the Bandit and Semgrep ids reviewed on the lab:

- `sql-injection`, including Semgrep's tainted-SQL rule
- `reflected-xss`
- `weak-hash`, including Bandit `B303` and `B324`, and the Semgrep MD5 and SHA-1 rules from the lab
- `command-injection`, including Bandit `B602`, Semgrep's `subprocess-shell-true` rule, `dangerous-subprocess-use`, and `subprocess-injection`
- `public-bucket`
- `flask-debug` (Bandit `B201`)
- `bind-all-interfaces` (Bandit `B104`)
- `unsafe-yaml` (Bandit `B506`)
- `code-eval` (Bandit `B307`)

`--map starter` uses only the original five families, and within `weak-hash` only `B303`, not `B324`. The labelled fixtures score the same under both maps. The lab does not: the default map's recall there is 0.901639 (55/61), and the starter map's recall is 0.016393 (1/61).

A rule id is also indexed by the segment after the last `/` or `:`. `py/sql-injection` and a rule whose id is `sql-injection` land in the same family. Dotted Semgrep ids are not split on `.`, because the last word is too coarse.

Add ids for one run with a JSON file. An id named in the file uses the file's family, including when the starter map had a different one:

```bash
sarif-merge merge fixtures/producers/*.sarif \
  --equivalence fixtures/equivalence-dao.json \
  -o merged.sarif
```

```json
{
  "families": {
    "sql-injection": ["CUSTOM-SQL-1", "acme.custom.raw-query"]
  }
}
```

## Why it matters

Guessing that every `CWE-89` is one finding joins bugs that only share a category. Ids stay out until someone has read the two rules and called them the same issue. The labelled set still records a miss for a rule id that was left out, and `fixtures/equivalence-dao.json` shows that run after the id is added.

`validation/equivalence-lab.json` is the reviewed Bandit and Semgrep list. Those ids are already in the default map. The file is the record of that review. `--map starter` is how you run without them.
