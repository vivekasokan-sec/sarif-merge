"""Markdown and HTML renderers. Finding text is escaped; the HTML script is static."""

from __future__ import annotations

import base64
import hashlib
import html
from collections.abc import Callable
from dataclasses import dataclass

MARKDOWN_ROW_CAP = 1000

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "note", "none")


@dataclass(frozen=True)
class ReportRow:
    severity: str
    state: str
    tool: str
    rule_id: str
    location: str
    message: str
    snippet: str | None
    also_found_by: tuple[str, ...]
    member_count: int
    cwes: tuple[str, ...]


@dataclass(frozen=True)
class Report:
    rows: tuple[ReportRow, ...]
    input_results: int
    input_files: tuple[str, ...]
    baseline: bool
    profile: str
    omitted_results: int
    omitted_runs: tuple[str, ...]
    stripped_snippets: bool
    stripped_help: bool
    truncated_messages: bool
    still_over_gzip: bool
    gzip_bytes: int | None
    notices: tuple[str, ...]
    lab_label: str = ""


def render_markdown(report: Report) -> str:
    lines = ["# sarif-merge summary", ""]
    if report.lab_label:
        lines.extend([report.lab_label, ""])
    lines.extend([_intro(report), "", "## Counts", ""])
    lines.extend(_count_table("Severity", report.rows, lambda row: row.severity, _SEVERITY_ORDER))
    lines.extend(["", "## By state", ""])
    lines.extend(
        _count_table(
            "State",
            report.rows,
            lambda row: row.state,
            ("new", "unchanged", "updated", "fixed", "n/a"),
        )
    )
    lines.extend(["", "## By tool", "", "| Tool | Findings |", "| --- | ---: |"])
    tools = _tally(report.rows, lambda row: row.tool)
    for tool in sorted(tools):
        lines.append(f"| {_cell(tool)} | {tools[tool]} |")
    lines.extend(
        [
            "",
            "## Findings",
            "",
            "| Severity | State | Tool | Rule | Location | Message | Also found by |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    shown = report.rows[:MARKDOWN_ROW_CAP]
    if not shown:
        lines.append("|  |  |  |  |  | No findings. |  |")
    for row in shown:
        also = ", ".join(row.also_found_by)
        cells = [
            row.severity,
            row.state,
            row.tool,
            row.rule_id,
            row.location,
            row.message,
            also,
        ]
        lines.append("| " + " | ".join(_cell(cell) for cell in cells) + " |")
    if len(report.rows) > len(shown):
        lines.append("")
        lines.append(
            f"The table shows {len(shown)} of {len(report.rows)} findings. "
            "The HTML report and the SARIF file carry the rest."
        )
    if report.notices:
        lines.extend(["", "## Notices", ""])
        lines.extend(f"- {_cell(notice)}" for notice in report.notices)
    lines.append("")
    return "\n".join(lines)


# Exact bytes inside <style> and <script>. The CSP hashes these strings.
_STYLE = (
    "body { margin: 0; background: #f7f6f3; color: #1c1b19; "
    "font: 15px/1.45 ui-sans-serif, system-ui, sans-serif; }\n"
    "main { box-sizing: border-box; max-width: 1120px; margin: 0 auto; padding: 32px 20px 64px; }\n"
    "h1 { font-size: 1.4rem; font-weight: 600; margin: 0 0 8px; }\n"
    "h2 { font-size: 1rem; font-weight: 600; margin: 28px 0 8px; }\n"
    ".meta { color: #44403c; }\n"
    ".counts { display: flex; flex-wrap: wrap; gap: 8px; margin: 16px 0; }\n"
    ".counts span { border: 1px solid #d9d4cc; background: #fff; padding: 4px 8px; }\n"
    "form { display: flex; flex-wrap: wrap; gap: 12px; align-items: end; margin: 12px 0 16px; }\n"
    "label { display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; }\n"
    "select, input { font: inherit; padding: 4px 6px; background: #fff; "
    "border: 1px solid #d9d4cc; }\n"
    ".table-wrap { overflow-x: auto; }\n"
    "table { width: 100%; min-width: 960px; border-collapse: collapse; background: #fff; "
    "table-layout: fixed; }\n"
    "th, td { text-align: left; vertical-align: top; padding: 8px 10px; "
    "border-bottom: 1px solid #e7e2da; overflow-wrap: anywhere; }\n"
    "th { font-size: 0.8rem; }\n"
    "code, .loc { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; }\n"
    "pre { white-space: pre-wrap; margin: 6px 0 0; font: 0.85rem/1.4 ui-monospace, Menlo, monospace; }\n"
    ".sev { font-weight: 600; }\n"
    'tr[data-severity="critical"] .sev { color: #8f1d1d; }\n'
    'tr[data-severity="high"] .sev { color: #9a3412; }\n'
    'tr[data-severity="medium"] .sev { color: #854d0e; }\n'
    'tr[data-severity="low"] .sev { color: #365314; }\n'
)

_SCRIPT = """\
(function () {
  var severity = document.getElementById("severity");
  var tool = document.getElementById("tool");
  var state = document.getElementById("state");
  var query = document.getElementById("query");
  var rows = document.querySelectorAll("tbody tr");
  function apply() {
    var wantedSeverity = severity.value;
    var wantedTool = tool.value;
    var wantedState = state.value;
    var needle = query.value.trim().toLowerCase();
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i];
      var text = (row.textContent || "").toLowerCase();
      var show = (wantedSeverity === "" || row.getAttribute("data-severity") === wantedSeverity)
        && (wantedTool === "" || row.getAttribute("data-tool") === wantedTool)
        && (wantedState === "" || row.getAttribute("data-state") === wantedState)
        && (needle === "" || text.indexOf(needle) !== -1);
      row.hidden = !show;
    }
  }
  severity.addEventListener("change", apply);
  tool.addEventListener("change", apply);
  state.addEventListener("change", apply);
  query.addEventListener("input", apply);
})();
"""


def _source_hash(content: str) -> str:
    digest = hashlib.sha256(content.encode("utf-8")).digest()
    return base64.b64encode(digest).decode("ascii")


def content_security_policy() -> str:
    """Hash-based policy. No 'unsafe-inline'."""
    return (
        "default-src 'none'; "
        f"style-src 'sha256-{_source_hash(_STYLE)}'; "
        f"script-src 'sha256-{_source_hash(_SCRIPT)}'; "
        "base-uri 'none'; form-action 'none'"
    )


def render_html(report: Report) -> str:
    tools = sorted({row.tool for row in report.rows})
    options = ['<option value="">All tools</option>']
    options.extend(f'<option value="{_attr(tool)}">{_text(tool)}</option>' for tool in tools)
    if report.rows:
        body = "\n".join(_html_row(row) for row in report.rows)
    else:
        body = '<tr><td colspan="7">No findings.</td></tr>'
    notices = ""
    if report.notices:
        items = "".join(f"<li>{_text(notice)}</li>" for notice in report.notices)
        notices = f"<section><h2>Notices</h2><ul>{items}</ul></section>"
    pills = "".join(
        f"<span>{name} {_tally(report.rows, lambda row: row.severity).get(name, 0)}</span>"
        for name in _SEVERITY_ORDER
    )
    lab = f'<p class="meta">{_text(report.lab_label)}</p>' if report.lab_label else ""
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{content_security_policy()}">\n'
        "<title>sarif-merge report</title>\n"
        f"<style>{_STYLE}</style>\n"
        "</head>\n"
        "<body>\n"
        "<main>\n"
        f"{lab}"
        "<h1>sarif-merge report</h1>\n"
        f'<p class="meta">{_text(_intro(report))}</p>\n'
        f'<div class="counts">{pills}</div>\n'
        "<h2>Findings</h2>\n"
        "<noscript><p>Row filtering uses the script in this file. "
        "The table below is complete without it.</p></noscript>\n"
        "<form>\n"
        "<label>Severity\n"
        '<select id="severity">\n'
        '<option value="">All severities</option>\n'
        "<option>critical</option><option>high</option><option>medium</option>\n"
        "<option>low</option><option>note</option><option>none</option>\n"
        "</select></label>\n"
        f'<label>Tool <select id="tool">{"".join(options)}</select></label>\n'
        "<label>State\n"
        '<select id="state">\n'
        '<option value="">All states</option>\n'
        "<option>new</option><option>unchanged</option><option>updated</option>\n"
        "<option>fixed</option><option>n/a</option>\n"
        "</select></label>\n"
        '<label>Text <input id="query" type="search"></label>\n'
        "</form>\n"
        '<div class="table-wrap">\n'
        "<table>\n"
        "<caption>Merged findings</caption>\n"
        "<thead><tr>\n"
        "<th>Severity</th><th>State</th><th>Tool</th><th>Rule</th>"
        "<th>Location</th><th>Message</th><th>Also found by</th>\n"
        "</tr></thead>\n"
        "<tbody>\n"
        f"{body}\n"
        "</tbody>\n"
        "</table>\n"
        "</div>\n"
        f"{notices}\n"
        "</main>\n"
        f"<script>{_SCRIPT}</script>\n"
        "</body>\n"
        "</html>\n"
    )


def _html_row(row: ReportRow) -> str:
    snippet = f"<pre>{_text(row.snippet)}</pre>" if row.snippet else ""
    cwes = f" ({_text(', '.join(row.cwes))})" if row.cwes else ""
    return (
        f'<tr data-severity="{_attr(row.severity)}" data-tool="{_attr(row.tool)}" '
        f'data-state="{_attr(row.state)}">'
        f'<td class="sev">{_text(row.severity)}</td>'
        f"<td>{_text(row.state)}</td>"
        f"<td>{_text(row.tool)}</td>"
        f"<td><code>{_text(row.rule_id)}</code>{cwes}</td>"
        f'<td class="loc">{_text(row.location)}</td>'
        f"<td>{_text(row.message)}{snippet}</td>"
        f"<td>{_text(', '.join(row.also_found_by))}</td>"
        "</tr>"
    )


def _intro(report: Report) -> str:
    files = ", ".join(report.input_files) if report.input_files else "no files"
    current = sum(1 for row in report.rows if row.state != "fixed")
    fixed = sum(1 for row in report.rows if row.state == "fixed")
    gzip = f" Gzip size {report.gzip_bytes} bytes." if report.gzip_bytes is not None else ""
    text = (
        f"{report.input_results} input results from {files} became {current} findings. "
        f"GitHub profile {report.profile}."
    )
    if report.baseline:
        text += f" Compared with a baseline: {fixed} fixed."
    text += gzip
    notes: list[str] = []
    if report.omitted_results:
        notes.append(f"the SARIF output omitted {report.omitted_results} lower-severity results")
    if report.omitted_runs:
        notes.append("omitted runs: " + ", ".join(report.omitted_runs))
    if report.stripped_snippets:
        notes.append("snippets were removed to fit the gzip cap")
    if report.stripped_help:
        notes.append("rule help text was removed to fit the gzip cap")
    if report.truncated_messages:
        notes.append("messages were truncated to fit the gzip cap")
    if report.still_over_gzip:
        notes.append("the SARIF file is still over the gzip cap")
    if notes:
        text += " " + "; ".join(notes) + "."
        text += " This summary still lists every finding that survived filtering and dedup."
    return text


def _count_table(
    title: str,
    rows: tuple[ReportRow, ...],
    key: Callable[[ReportRow], str],
    order: tuple[str, ...],
) -> list[str]:
    counts = _tally(rows, key)
    lines = [f"| {title} | Findings |", "| --- | ---: |"]
    for name in order:
        if counts.get(name):
            lines.append(f"| {name} | {counts[name]} |")
    if len(lines) == 2:
        lines.append("| none | 0 |")
    return lines


def _tally(rows: tuple[ReportRow, ...], key: Callable[[ReportRow], str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        name = key(row)
        counts[name] = counts.get(name, 0) + 1
    return counts


def _cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def _text(value: str) -> str:
    return html.escape(value, quote=False)


def _attr(value: str) -> str:
    return html.escape(value, quote=True)
