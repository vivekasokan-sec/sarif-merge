# What is severity?

Severity is how serious the tool says the finding is. Tools do not share a scale. Bandit says `HIGH`. SARIF says `error`. GitHub says `8.5`. The merger picks one rank so a filter and a winner are comparable.

## A simple example

`--min-severity high` keeps high and critical. A medium finding is left out of dedup, so it cannot become the winner and it is not reported as new.

## Why it matters

The winner of a cluster is the higher rank. If the ranks were left in each tool's words, "HIGH" and "error" would not sort. The baseline also uses the rank: the same finding with a new rank is `updated`.

## The order

The first source that exists is the one that is used:

1. A numeric `properties.security-severity` on the result, otherwise on the rule. 9.0 and above is critical, 7.0 high, 4.0 medium, 0.1 low, and below 0.1 is none. This is the scale GitHub code scanning uses. A number from just above 10 through 100 is treated as a 0–100 score and divided by 10. Above 100 is clamped to 10. Negatives clamp to 0.
2. A known word in `security-severity` (when it was not numeric), `issue_severity`, `severity`, or `priority`, on the result and then the rule. `error` is high. `warning` is medium. `note` and `info` are note. `low` is low.
3. The result's SARIF `level`.
4. The rule's `defaultConfiguration.level`.
5. SARIF's own default, `warning`, which is medium.

`note` is below `low`, so `--min-severity low` drops notes. An unknown word such as `purple` is ignored and the level is used.

If the winner has no number, the merged result gets a band midpoint: critical 9.5, high 8.0, medium 5.5, low 2.0, note and none 0.0. An existing number is kept, so 8.2 stays 8.2.
