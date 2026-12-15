# Contributing

Issues and changes are welcome. Keep the tool small: one command, typed modules, no network calls.

## Setup

Python 3.11 or newer.

```bash
python -m pip install -e ".[dev]"
make verify
```

`make verify` runs ruff, mypy, pytest, a check that the README still quotes the measured numbers, and the lab rescan. `pytest` is the CI bar. It includes the schema fixtures, the labelled dedup set, and a check that `README.md` still quotes the measured precision and recall. The lab needs Bandit 1.9.4, Semgrep 1.189.0, git, and `unshare`, so CI does not run it.

## Fixtures

`fixtures/generate.py` is the source for the SARIF files. The cases are written by hand. Do not paste a log captured from a real repository. If you change a case, run:

```bash
python fixtures/generate.py
pytest
```

If the dedup result changes, update the assertions in `tests/test_cli.py` and the measured block in `README.md`. Those two have to agree. A recall change needs a sentence in the README that says which labelled cluster moved and why.

## Equivalence map

Add a rule id to `DEFAULT_GROUPS` in `src/sarif_merge/equivalence.py` only when you can say which bug class it names and which existing id it matches. The lab ids were added that way, after a same-line review whose precision was 55/55. `--map starter` stays the short list in `STARTER_GROUPS`. Prefer a user-supplied `--equivalence` file for one-off ids. Do not add a CWE-only match. That merge is too coarse, and the labelled set records the miss on purpose.

## Secrets

Do not commit credentials, internal URLs, or real scanner output. Fixture keys are obvious placeholders.
