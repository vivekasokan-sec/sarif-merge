# What are the GitHub code scanning limits?

GitHub refuses a SARIF upload that is too big, and it displays only part of an upload that is merely large. The numbers below were read from [SARIF support for code scanning](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support) on 2026-12-15.

## A simple example

The default profile is `display`. A merged file that would have contained 5,001 results in one run is cut to 5,000, the higher `security-severity` values are kept, and the command exits 2. stderr says how many results were omitted. `--allow-omission` exits 0 after the same trim. The Markdown and HTML reports still list the findings dedup produced. The SARIF file is the trimmed one.

## Why it matters

A file GitHub will reject is a failed upload, not a finished review. Trimming in this tool, and saying so, is quieter than discovering the rejection after the upload. The displayed cap is smaller than the reject cap. The default uses the displayed cap so GitHub is not left to drop results on its own.

## The numbers

| Data | Reject above | Displayed |
| --- | --- | --- |
| Gzip-compressed file | 10 MB | |
| Runs per file | 20 | |
| Results per run | 25,000 | top 5,000 by severity |
| Rules per run | 25,000 | |
| Tool extensions per run | 100 | |
| Thread-flow locations per result | 10,000 | top 1,000 |
| Locations per result | 1,000 | 100 |
| Tags per rule | 20 | 10 |

The docs say 10 MB for the gzip file. This tool uses 10,000,000 bytes, which is under a decimal 10 MB cap and under a 10 MiB cap. The size is the gzip of the indented JSON that is written. The reports print that size. It is not copied into the SARIF file, because storing the number changes the number.

`--github-profile display` is the default. `--github-profile hard` uses the reject column. `--github-profile off` writes the full merge and can produce a file GitHub will refuse.

If the gzip cap is still missed after the count limits, snippets go, then rule help, then messages are cut to 240 characters, then the lowest-severity results are dropped.

The merged log has one run per winning tool, not one run for the whole merge. GitHub groups alerts by tool. There is a cap of 20 runs. More winning tools than that and the extra runs are omitted under the display and hard profiles.

This tool cannot see the separate repository ceiling of 1,000,000 alerts. That number lives in GitHub, not in the file.
