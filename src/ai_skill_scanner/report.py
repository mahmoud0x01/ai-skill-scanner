"""Render terminal, Markdown and standalone HTML reports."""

from datetime import datetime, timezone
from html import escape
from pathlib import Path
import re
from string import Template
import textwrap

from . import __version__
from .model import Finding, Scan, Severity, visible

LEVELS = tuple(reversed(list(Severity)))
COLORS = {Severity.CRITICAL: "1;35", Severity.HIGH: "1;31",
          Severity.MEDIUM: "1;33", Severity.LOW: "1;36"}


def groups(scan: Scan):
    for level in LEVELS:
        items = [finding for finding in scan.findings if finding.rule.severity == level]
        if items:
            yield level, items


def count_line(scan: Scan) -> str:
    counts = scan.counts
    return "  ·  ".join(f"{level.name.title()} {counts[level]}" for level in LEVELS)


def coverage_status(scan: Scan) -> str:
    if not scan.files:
        return "No text files were inspected. Review scan coverage."
    if scan.incomplete:
        return "Partial scan. Review coverage before relying on the result."
    if not scan.findings:
        return "No matching risks in the inspected text."
    return "Review the highest-severity findings first."


def metrics(scan: Scan) -> list[str]:
    return [f"{scan.files:,} text files", f"{scan.size / 1024:,.1f} KiB inspected",
            f"{scan.elapsed:.3f} s scan time"]


def context(item: Finding) -> str:
    rule = item.rule
    labels = [rule.id, rule.category, f"{rule.confidence} confidence"]
    if item.hidden:
        labels.append("HTML comment")
    return " · ".join(labels)


def terminal(scan: Scan, color: bool, width: int) -> str:
    def styled(label: str, style: str) -> str:
        return f"\033[{style}m{label}\033[0m" if color else label

    def wrap(value: str) -> list[str]:
        return textwrap.wrap(value, width=width, initial_indent="  ", subsequent_indent="  ")

    lines = [styled("AI Skill Scanner", "1"), "  ".join(metrics(scan)), count_line(scan), coverage_status(scan)]
    for level, items in groups(scan):
        lines.extend(("", styled(f"{level.name} ({len(items)})", COLORS[level])))
        for item in items:
            lines.extend(wrap(f"{item.rule.title} [{context(item)}]"))
            lines.extend(wrap(visible(item.location)))
            lines.extend(wrap(f"Risk  {item.rule.risk}"))
            lines.extend(wrap(f"Review  {item.rule.action}"))
            lines.append("")
    if scan.gaps:
        lines.extend(("", styled(f"Scan coverage ({len(scan.gaps)} entries)", "1")))
        for gap in scan.gaps:
            label = "Skipped" if gap.incomplete else "Asset"
            lines.extend(wrap(f"{label}  {visible(gap.path)}  ·  {gap.reason}"))
    return "\n".join(lines).rstrip()


def md_code(value: str) -> str:
    value = visible(value)
    run = max((len(match[0]) for match in re.finditer(r"\x60+", value)), default=0)
    fence = "\x60" * (run + 1)
    return f"{fence} {value} {fence}"


def markdown(scan: Scan) -> str:
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = ["# AI Skill Scanner", "", f"Static security scan · {date}", "", count_line(scan),
             "", " · ".join(metrics(scan)), "", coverage_status(scan), "", "## Scan targets", ""]
    lines.extend(f"- {md_code(path)}" for path in scan.targets)
    for level, items in groups(scan):
        lines.extend(("", f"## {level.name.title()} ({len(items)})"))
        for item in items:
            lines.extend(("", f"### {item.rule.title}", "", context(item), "", md_code(item.location), "",
                          f"**Risk**  {item.rule.risk}", "", f"**Review**  {item.rule.action}"))
    lines.extend(("", "## Scan coverage", ""))
    if scan.gaps:
        lines.extend(f"- {'Skipped' if gap.incomplete else 'Asset'} {md_code(gap.path)} · {gap.reason}"
                     for gap in scan.gaps)
    else:
        lines.append("No files were skipped within the selected targets.")
    lines.extend(("", f"AI Skill Scanner {__version__}. Findings are static signals for human review.", ""))
    return "\n".join(lines)


def html_report(scan: Scan) -> str:
    def code(value: str) -> str:
        return f"<code>{escape(visible(value))}</code>"

    counts = scan.counts
    stats = "".join(f'<div class="{level.name.lower()}"><dt>{level.name.title()}</dt>'
                    f'<dd class="numbers">{counts[level]}</dd></div>' for level in LEVELS)
    sections = []
    navigation = []
    for level, items in groups(scan):
        key = level.name.lower()
        navigation.append(f'<a href="#{key}">{key.title()} ({len(items)})</a>')
        cards = []
        for item in items:
            rule = item.rule
            cards.append(f'<article class="{key}"><div class="article-head"><h3>{escape(rule.title)}</h3>'
                         f'<span class="severity">{key.title()}</span></div>'
                         f'<span class="category">{escape(context(item))}</span>'
                         f'<div class="location">{code(item.location)}</div>'
                         f'<p><strong>Risk.</strong> {escape(rule.risk)}</p>'
                         f'<p><strong>Review.</strong> {escape(rule.action)}</p></article>')
        sections.append(f'<section id="{key}"><h2>{key.title()} findings</h2>'
                        f'<div class="entries">{"".join(cards)}</div></section>')
    if not sections:
        sections.append('<section><h2>Findings</h2><p class="empty">No findings to display.</p></section>')
    navigation.append('<a href="#coverage">Scan coverage</a>')
    if scan.gaps:
        rows = "".join(f'<li>{code(gap.path)} · {escape(gap.reason)}</li>' for gap in scan.gaps)
        coverage = f"<p>{len(scan.gaps)} excluded or skipped entries.</p><ul>{rows}</ul>"
    else:
        coverage = "<p>No files were skipped within the selected targets.</p>"
    return Template(Path(__file__).with_name("report.html").read_text(encoding="utf-8")).substitute(
        date=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
        stats=stats, metrics="".join(f"<span>{item}</span>" for item in metrics(scan)),
        status=coverage_status(scan), target_count=len(scan.targets),
        targets="".join(f"<li>{code(path)}</li>" for path in scan.targets),
        navigation="".join(navigation), findings="".join(sections), coverage=coverage, version=__version__,
    )
