"""Command-line entry point and interactive harness picker."""

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import shutil
import sys

from . import __version__
from .discovery import discover, select_numbers
from .model import Severity, visible
from .report import html_report, markdown, terminal
from .scanner import scan_paths


def output_path(value: str) -> Path:
    path = Path(value).expanduser()
    if path.suffix.lower() not in {".md", ".html"}:
        raise argparse.ArgumentTypeError("Report filenames must end in .md or .html.")
    return path


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(prog="ai-skill-scanner",
                                  description="Offline static security review for AI agent skills.")
    cli.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = cli.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="Scan files, skill directories or archives.")
    scan.add_argument("paths", nargs="+", type=Path, metavar="PATH")
    auto = commands.add_parser("auto", help="Discover and select local AI harness skill roots.")
    auto.add_argument("--all", action="store_true", help="Scan all discovered roots without prompts.")
    auto.add_argument("--workspace", type=Path, default=Path.cwd(), metavar="DIR",
                      help="Workspace to inspect for project skills (default: current directory).")
    auto.add_argument("--follow-skill-links", action="store_true",
                      help="Follow immediate child links to directories containing SKILL.md.")
    for command in (scan, auto):
        command.add_argument("-o", "--output", action="append", type=output_path, default=[], metavar="FILE",
                             help="Save Markdown or HTML based on suffix. Repeat for more than one report.")
        command.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high",
                             help="Exit 1 at or above this severity (default: high).")
        command.add_argument("--no-color", action="store_true", help="Disable terminal color.")
    return cli


def choose(prompt: str, count: int, allow_none: bool = False) -> list[int]:
    while True:
        try:
            raw = input(prompt)
        except EOFError:
            return []
        try:
            return select_numbers(raw, count, allow_none=allow_none)
        except ValueError as error:
            print(error, file=sys.stderr)


def auto_paths(args, cli: argparse.ArgumentParser) -> list[Path]:
    if not args.workspace.expanduser().is_dir():
        cli.error("--workspace must be an existing directory.")
    if not args.all and not sys.stdin.isatty():
        cli.error("auto needs an interactive terminal or --all.")
    inventory = discover(args.workspace)
    print(f"Operating system  {inventory.os_name}")
    if inventory.agents:
        print("Local harness signals")
        for name, evidence in inventory.agents:
            print(f"  {name}  ·  {evidence}")
    if not inventory.sites:
        print("No supported skill locations found.", file=sys.stderr)
        return []
    print("\nSkill locations")
    for index, site in enumerate(inventory.sites, 1):
        print(f"  {index}. {site.label}  ·  {visible(str(site.path))}")
    indexes = range(len(inventory.sites)) if args.all else choose(
        "\nSelect locations (e.g. 1,3), all, or Enter to cancel: ", len(inventory.sites), allow_none=True)
    return [inventory.sites[index].path for index in indexes]


def interactive_outputs() -> list[Path]:
    print("\nSave report\n  1. Markdown\n  2. HTML")
    formats = choose("Select formats, all, or Enter to skip: ", 2, allow_none=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    suffixes = ["md", "html"]
    return [Path("reports") / f"ai-skill-scan-{stamp}.{suffixes[index]}" for index in formats]


def save_reports(scan, outputs: list[Path]) -> bool:
    failed = False
    for path in dict.fromkeys(path.absolute() for path in outputs):
        try:
            content = markdown(scan) if path.suffix.lower() == ".md" else html_report(scan)
            path.parent.mkdir(parents=True, exist_ok=True)
            # Exclusive creation also protects existing reports and scanned input files from overwrite.
            with path.open("x", encoding="utf-8", newline="\n") as file:
                file.write(content)
            print(f"Saved  {visible(str(path))}")
        except FileExistsError:
            print(f"Report already exists  {visible(str(path))}", file=sys.stderr)
            failed = True
        except OSError as error:
            print(f"Could not save report  {visible(str(path))}  ({type(error).__name__})", file=sys.stderr)
            failed = True
    return failed


def main(argv=None) -> int:
    cli = parser()
    args = cli.parse_args(argv)
    try:
        if args.command == "auto":
            paths = auto_paths(args, cli)
            if not paths:
                return 2
        else:
            paths = args.paths
        results = scan_paths(paths, follow_skill_links=getattr(args, "follow_skill_links", False))
        width = max(42, min(120, shutil.get_terminal_size().columns))
        color = (sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
                 and os.environ.get("TERM") != "dumb"
                 and (os.name != "nt" or bool(os.environ.get("WT_SESSION") or os.environ.get("ANSICON"))))
        print(terminal(results, color, width))
        outputs = args.output
        if args.command == "auto" and not args.all and not outputs:
            outputs = interactive_outputs()
        save_failed = save_reports(results, outputs)
        if results.incomplete or save_failed:
            return 2
        if args.fail_on != "none":
            threshold = Severity[args.fail_on.upper()]
            if any(finding.rule.severity >= threshold for finding in results.findings):
                return 1
        return 0
    except KeyboardInterrupt:
        print("\nScan cancelled.", file=sys.stderr)
        return 130
