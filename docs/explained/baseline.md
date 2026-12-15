# What is a baseline?

A baseline is an earlier SARIF log of the same code, or of the previous revision you care about. `--baseline` answers, for each finding, whether it is new, unchanged, updated, or gone.

## A simple example

```bash
sarif-merge merge fixtures/producers/*.sarif \
  --baseline fixtures/baseline/previous.sarif \
  -o merged.sarif --md summary.md
```

On that fixture set the summary says `Compared with a baseline: 1 fixed.` The fixed finding is `src/legacy/migrate.py:12`, which is in the baseline and absent from the new logs.

## Why it matters

A merge without a baseline cannot tell a long-standing finding from one that appeared today. Calling every row `new` would be wrong, so the report says `n/a` when you omit `--baseline`.

## The four states

| Report word | SARIF `baselineState` | Meaning |
| --- | --- | --- |
| new | `new` | No shared key with the baseline |
| unchanged | `unchanged` | Shared key, same severity rank |
| updated | `updated` | Shared key, and the rank changed, or the same tool reworded the message |
| fixed | `absent` | A baseline cluster with no shared key in the current set |

The report says `fixed`. The SARIF field is `absent`, which is the word the SARIF spec uses.

Fixed findings are in the Markdown and HTML reports. They are left out of the SARIF file unless you pass `--include-absent`. That flag adds them with `baselineState: absent` and an external suppression. GitHub may hide a suppressed result. Code scanning also computes its own baseline per upload category. The field in this file is information for you.

The previous log is clustered with the same keys and the same path index, so an absolute path in the new log can match a relative path in the old one. Message text is ignored when the winning tool changed, because the tools do not share wording.

Filters apply to the baseline too. A finding you filtered out of the current set is not called new. One you filtered out of the baseline is not called fixed.
