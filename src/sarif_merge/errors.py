"""Failures the CLI reports without a traceback."""


class SarifMergeError(Exception):
    """Expected failure. The message is safe to print."""


class InputError(SarifMergeError):
    """The request or an input file cannot be used."""


class ValidationFailed(SarifMergeError):
    """A log does not conform to the SARIF 2.1.0 schema."""

    def __init__(self, path: str, problems: list[str]) -> None:
        self.path = path
        self.problems = problems
        shown = problems[:20]
        lines = "\n".join(f"  {item}" for item in shown)
        extra = ""
        if len(problems) > len(shown):
            extra = f"\n  ... {len(problems) - len(shown)} more"
        super().__init__(f"{path} is not valid SARIF 2.1.0:\n{lines}{extra}")
