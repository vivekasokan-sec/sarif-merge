# FAQ

## Does this tool scan my code?

No. It reads SARIF files you already have. Bandit, Semgrep, and CodeQL are separate programs. The lab runs those scanners and then runs this tool on their logs.

## Why did two findings stay apart?

The usual reasons, in order:

1. The rule ids are not in the same [equivalence](explained/equivalence.md) family. The default map is the reviewed Bandit and Semgrep list. It joined 55 of 61 same-issue pairs on the lab. `--map starter` is the short list and joined 1 of those 61.
2. The start lines differ, including by one. Adjacent lines stay apart. That accounts for the remaining unmatched pairs under the default map.
3. The paths differ after normalisation. A bare filename such as `orders.py` is not treated as the same file as `/repo/src/orders.py`.

Pass `--equivalence` with a JSON file after you have read the two rules and decided they are the same bug class. An id in that file replaces the selected map for that id.

## Why did two different bugs become one row?

They share a family, a path, and a start line, or they share a fingerprint inside one tool. The labelled fixtures do this on purpose at `src/reports/export.py:30`: an invoice query and an audit query. That is the 1 false pair in 19 predicted pairs. A chain can also join them: if A matches B and B matches C, all three collapse.

## Can I upload the merged SARIF to GitHub?

You can upload a file that passes `sarif-merge validate` and stays inside the [GitHub limits](explained/github-limits.md). `automationDetails.id` is `sarif-merge/<tool>`. An upload under that category does not replace an upload the original tool made under its own category. Uploading both counts the finding twice. GitHub will still match later uploads with its own rule-id rule. This tool's family match is in the file you upload, not in GitHub's matcher.

## What does exit code 2 mean?

The SARIF was trimmed to fit the selected GitHub profile. stderr lists what was omitted. The Markdown and HTML reports still have the untrimmed dedup result. `--allow-omission` exits 0 after the same trim. `--github-profile off` writes the full merge and can produce a file GitHub will refuse.

## Why is the gzip size missing from the SARIF?

The reports print it. Copying it into the JSON changes the gzip size, and the new size often does not equal the number you just wrote. The size is measured on the file that was written.

## Does the HTML page run finding text as code?

The page escapes text. The script is a fixed filter. The content security policy allows that script and that stylesheet by SHA-256 hash. There is no `unsafe-inline`. A host that removes the policy meta tag is outside what this file can enforce.

## Why does Semgrep say `requires login` inside a fingerprint?

Semgrep OSS 1.189.0 wrote `fingerprints.matchBasedId/v1` as the text `requires login` on all 61 lab results. A fingerprint value that is the same on every result of one tool is not used as an identity. The results are still matched by rule, path, and line.

## Is `viveka.lab` a domain I can join?

It is a name in the sample data (`https://viveka.lab/tools/...`). The lab is one workstation. Bandit and the merge host are hostname namespaces. Semgrep runs in the official linux/amd64 image with hostname `VIVEKA-CL2`, with no network, and with the training trees mounted read-only. No DNS server and no domain controller were started. See [Lab setup](lab-setup.md).

## Where do the precision numbers come from?

The fixture numbers are `sarif-merge eval fixtures/labelled/clusters.json`. The lab numbers are `make lab`, compared with `validation/lab-expected.json`. Both are quoted in the README. A change to either file fails the tests or `make verify`.

## Who is the tool for?

Someone who already has more than one SARIF log and wants one review set, with a written false-pair rate. It is a local triage aid. It does not decide that a finding is safe to leave.
