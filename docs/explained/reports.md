# What do the reports contain?

The merger writes three things when you ask for them: a SARIF log, a Markdown summary, and an HTML page.

## A simple example

```bash
sarif-merge merge fixtures/producers/*.sarif \
  --baseline fixtures/baseline/previous.sarif \
  -o merged.sarif --md summary.md --html report.html
```

`--lab-label "Vivek A · viveka-lab"` prints that text under the title of the Markdown and HTML reports. The SARIF log does not contain the label. Omit the flag and the reports have no lab name. The copies in `samples/` are the unlabelled run. The copies in `docs/sample-output/` use the lab label.

## Why it matters

The SARIF file is what you can upload. The HTML file is what a person reads. Finding text is escaped. A message that contains `<script>` is stored as text. The page sends this content security policy, with the hashes of the style block and the script block filled in:

```text
default-src 'none'; style-src 'sha256-...'; script-src 'sha256-...'; base-uri 'none'; form-action 'none'
```

There is no `unsafe-inline`. The script is static and only hides rows when you use the filters. If a site strips the policy meta tag, the browser's protection from this file is gone. Pasting the markup into a page you do not control is a different decision. See `SECURITY.md`.

Code flows, related locations, graphs, and fixes are dropped unless `--keep-code-flows` is set. They dominate file size, and a cross-tool merge has no single flow to keep. That is a deliberate loss.

`fingerprints["sarif-merge/v1"]` is a SHA-256 of the cluster key. `correlationGuid` is a UUIDv5 of the same key, in the namespace `a8b7c6d5-e4f3-4210-9abc-def012345678`. The winner's own partial fingerprints are preserved.
