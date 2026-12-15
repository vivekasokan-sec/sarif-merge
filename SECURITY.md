# Security

`sarif-merge` reads local SARIF files and writes a merged log, a Markdown summary, and an HTML report. It does not scan a repository, open a network connection, or execute code found in a finding.

## Reporting

Report a vulnerability in this tool through private vulnerability reporting on the repository once it is public. Describe the input that triggers it and the version you ran. Do not include a real SARIF log from a private codebase if a synthetic file will do.

## What untrusted input can do

A SARIF file is untrusted data if you did not produce it. A result message, snippet, rule id, or path can contain anything a tool, or a person editing the file, put there.

- The HTML report escapes text and puts finding values in the document body, not in the script. The script is static and only hides rows. The page sends a `Content-Security-Policy` of `default-src 'none'` with `style-src` and `script-src` limited to the SHA-256 of those two blocks. There is no `unsafe-inline`. Hosting that file on a site that strips the meta tag, or pasting the markup into a page you do not control, is a different trust decision.
- The tool does not evaluate snippets, does not import a path from inside a log, and does not follow a URI from a result except to normalise it as text.
- Output paths are the ones you pass on the command line. The tool will not overwrite an input file. It will overwrite an output file that is not an input.
- JSON parsing and schema validation are CPU and memory costs. The default input cap is 256 MiB. A single run is held in memory. A hostile document under that cap can still be expensive to validate. Point the tool at files you intend to merge, and keep the cap if the files are not yours.
- Dedup trusts `correlationGuid` and any fingerprint name you pass to `--fingerprint-key`. A SARIF file that sets those can cause two distinct results to collapse, which drops one of them from the merged log. That is the same class of problem as a SARIF file that simply omits a result. A fingerprint value that is on every result from one tool, across more than one line, is ignored, because it does not distinguish a result. Do not treat a merge of untrusted logs as a complete copy of the inputs.

## Dependencies

Runtime dependencies are pinned in `pyproject.toml`. `pytest` is held at 9.0.3 or newer (PYSEC-2026-1845). The Docker image installs from `requirements-docker.txt` with hashes. Bandit is installed from `requirements-scanners.txt` into `/opt/scanners`. Semgrep is not installed in that image. Semgrep 1.189.0 pins `mcp==1.29.0` and `wcmatch~=8.3`. `semgrep scan` execs pysemgrep, and that process imports the mcp command before it scans, so uninstalling `mcp` makes the scan fail. `wcmatch` 8.5.2 is on the scan path as well: pysemgrep's target manager calls `wcmatch.glob.globmatch` with `GLOBSTAR` and `DOTGLOB`, which is the CVE-2026-132276 path (affected through 11.1, patched in 11.2). No published Semgrep release accepts the patched pins. The lab runs the official `semgrep/semgrep` image instead, pinned to the linux/amd64 manifest `sha256:5884bd496a9a72a5f30c6660970c19ee1925b2ef9df24b677ca579e8e2de6b8f` (tag 1.189.0, resolved 2026-12-15). This project's image therefore does not ship `mcp` or `wcmatch`. The OASIS schema is vendored so validation does not download it. Review dependency updates as you would any other parser that sees untrusted files. GitHub Actions are pinned to full commit SHAs. Dependabot opens update requests for Actions, pip, and Docker.
