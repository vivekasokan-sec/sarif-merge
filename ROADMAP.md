# Roadmap

The default map is the reviewed Bandit and Semgrep list. `--map starter` keeps the short original list. A later version can add ids. It does not add them in silence.

## 0.2.0

Print the map name (`default` or `starter`) on the Markdown and HTML reports, so a row can be read without recovering the command that produced it.

## 0.3.0

A snippet check for two results that already share a family, a path, and a line. The labelled false pair is `src/reports/export.py:30`, an invoice query and an audit query. The check has to leave true duplicates joined when the tools quote the line differently. The fixture precision moves only when that test is in the same change.

## 0.4.0

Path prefixes and baseline reports for a multi-root checkout: a way to see which prefix folded an absolute path, and a machine-readable count of new, unchanged, updated, and fixed. Adjacent lines stay two findings. A line window would raise the lab recall and would also join neighbours that are different statements. That switch is not part of 0.4.0.
