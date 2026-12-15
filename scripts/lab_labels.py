"""Hand labels for the 2026-12-15 lab overlap.

A pair is "same" only when Vivek A read the two findings as one issue.
Pairs that share a line but name different issues are absent from SAME, so
the scorer treats them as not the same. Off-by-one pairs are listed on their
own because they are not on one line.
"""

from __future__ import annotations

# Full rule ids. A frozenset of two ids is one issue.
SAME_RULE_PAIRS: frozenset[frozenset[str]] = frozenset(
    {
        frozenset(pair)
        for pair in (
            {
                "B324",
                "python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5",
            },
            {
                "B324",
                "python.lang.security.audit.md5-used-as-password.md5-used-as-password",
            },
            {
                "python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5",
                "python.lang.security.audit.md5-used-as-password.md5-used-as-password",
            },
            {
                "B324",
                "python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1",
            },
            {
                "B201",
                "python.flask.security.audit.debug-enabled.debug-enabled",
            },
            {
                "B104",
                "python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host",
            },
            {
                "B506",
                "python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load",
            },
            {
                "B602",
                "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true",
            },
            {
                "B602",
                "python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use",
            },
            {
                "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true",
                "python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use",
            },
            {
                "B307",
                "python.flask.security.injection.user-eval.eval-injection",
            },
            {
                "B307",
                "python.django.security.injection.code.user-eval.user-eval",
            },
            {
                "python.flask.security.injection.user-eval.eval-injection",
                "python.django.security.injection.code.user-eval.user-eval",
            },
            {
                "B608",
                "python.flask.security.injection.tainted-sql-string.tainted-sql-string",
            },
            {
                "B602",
                "python.flask.security.injection.subprocess-injection.subprocess-injection",
            },
            {
                "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true",
                "python.flask.security.injection.subprocess-injection.subprocess-injection",
            },
            {
                "python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use",
                "python.flask.security.injection.subprocess-injection.subprocess-injection",
            },
        )
    }
)

# (path, bandit_line, semgrep_line) for one statement reported on two lines.
OFF_BY_ONE: tuple[tuple[str, int, int], ...] = (
    ("pygoat/dockerized_labs/command_injection_lab/app.py", 30, 29),
    ("pygoat/dockerized_labs/command_injection_lab/app.py", 49, 48),
    ("pygoat/dockerized_labs/sql_injection_lab/app.py", 51, 50),
)
