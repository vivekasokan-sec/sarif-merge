# What is dedup?

Dedup (deduplication) is the step that decides two results are the same finding and keeps one of them. The other tools stay visible on `properties.sarif-merge.alsoFoundBy`. They do not get a second result in the merged log.

## A simple example

Bandit reports `B608` on `src/api/orders.py:42`. CodeQL reports `py/sql-injection` on the same line. The hand-written Semgrep fixture reports `fixture.sql-injection` there too. Those three rule ids are in the starter family `sql-injection`, and the path and start line match, so they become one finding. The winner is the member with the higher severity. Ties break on the `security-severity` number, then on who has a snippet and a column, then on earlier input order. Put the tool that should own a tie first on the command line.

A result on line 88 and a result on line 89 stay two findings, even when a person can see they are the same statement.

## Why it matters

GitHub's own matching does not join different rule ids. If you upload both logs unchanged, you review the same line twice. If you join too eagerly, you hide a second bug that really is on that line. The labelled fixtures measure that tradeoff: precision 0.947368 (18/19), recall 0.900000 (18/20). The one false pair is two SQL sinks on `src/reports/export.py:30`.

## Keys

Two results join when any identity key matches. The match is transitive: A with B and B with C collapses all three.

| Key | When it is used |
| --- | --- |
| `fam\|<family>\|<path>\|<line>` | The rule id is in the equivalence map, and the canonical path and start line match. This is the cross-tool key. |
| `tool\|<tool>\|<rule>\|<path>\|<line>` | Same tool, same rule, same line. |
| `fp\|<tool>\|<name>\|<value>` | One `partialFingerprints` entry. Compared inside that tool only. |
| `ff\|<tool>\|<name>\|<value>` | Same idea, for `fingerprints`. |
| `pfp\|<name>\|<value>` | Portable names only. `sarif-merge/id` is portable. `--fingerprint-key` adds names, including across tools. |
| `guid\|<correlationGuid>` | A producer set SARIF's equivalence id. Trusted across tools. |

`primaryLocationLineHash` is a partial fingerprint. It is kept on the winner, because GitHub reads it, and it is not compared across tools. The same hash from two tools is treated as a coincidence. The start column is not part of a key.

A fingerprint value that is on every result from one tool, when those results are not all on the same line, is dropped. It would merge the whole run. Semgrep OSS 1.189.0 writes `fingerprints.matchBasedId/v1` as `requires login` on every result when it has no app login. Using that value as an identity merged the whole run, and one real family match then pulled another tool into the same cluster. A fingerprint shared by some but not all results of that tool is still an identity. So is a fingerprint shared by every result that sits on one line. That is how two Bandit rule ids on one line join in the fixtures.

CWE tags are stored and shown. They are not a key. Two results that share `CWE-89` and a line, and whose rule ids are not in the map, stay separate.

Path identity is the canonical path. An absolute path is folded onto a relative path only when that relative path is the longest suffix of the absolute path in the same merge, and only when the relative path contains a directory. `orders.py` does not match `/repo/src/orders.py`.

The algorithm and the worked fixture cases are also described in [How it works](how-it-works.md).
