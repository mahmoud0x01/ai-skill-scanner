"""Inventory common local skill roots without running agent executables."""

from dataclasses import dataclass
import os
from pathlib import Path
import platform
import shutil
from typing import Optional


@dataclass(frozen=True)
class Site:
    label: str
    path: Path


@dataclass(frozen=True)
class Inventory:
    os_name: str
    agents: list[tuple[str, str]]
    sites: list[Site]


def workspace_directories(workspace: Path):
    chain = (workspace, *workspace.parents)
    boundary = next((path for path in chain if (path / ".git").exists()), workspace)
    for path in chain:
        yield path
        if path == boundary:
            return


def discover(workspace: Path, home: Optional[Path] = None) -> Inventory:
    home = Path.home() if home is None else home
    workspace = workspace.expanduser().absolute()
    os_name = platform.system()
    codex = Path(os.environ.get("CODEX_HOME") or home / ".codex").expanduser()
    claude = Path(os.environ.get("CLAUDE_CONFIG_DIR") or home / ".claude").expanduser()
    opencode = Path(os.environ.get("OPENCODE_CONFIG_DIR") or
                    Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "opencode").expanduser()
    agents = []
    sites = []
    seen = set()

    def site(label: str, path: Path) -> None:
        if path.is_dir():
            try:
                identity = path.resolve()
            except (OSError, RuntimeError):
                return
            if identity not in seen:
                seen.add(identity)
                sites.append(Site(label, identity))

    site("Shared user skills", home / ".agents" / "skills")
    definitions = (
        ("Codex", "codex", codex, ".agents", "Codex.app"),
        ("Claude Code", "claude", claude, ".claude", "Claude.app"),
        ("OpenCode", "opencode", opencode, ".opencode", "OpenCode.app"),
        ("GitHub Copilot", "copilot", home / ".copilot", ".github", ""),
        ("Cursor", "cursor", home / ".cursor", ".cursor", "Cursor.app"),
        ("Gemini CLI", "gemini", home / ".gemini", ".gemini", ""),
        ("Qoder", "qoder", home / ".qoder", ".qoder", "Qoder.app"),
    )
    local_apps = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
    for name, command, config, _, app in definitions:
        evidence = []
        if shutil.which(command):
            evidence.append("CLI on PATH")
        if app and os_name == "Darwin" and any((base / app).is_dir() for base in (
                Path("/Applications"), home / "Applications")):
            evidence.append("macOS app")
        if name == "Cursor" and os_name == "Windows" and (local_apps / "Programs" / "cursor" / "Cursor.exe").is_file():
            evidence.append("Windows app")
        if config.is_dir():
            evidence.append("configuration found")
        if evidence:
            agents.append((name, ", ".join(evidence)))
        site(f"{name} user skills", config / "skills")

    harness = Path(os.environ.get("XDG_DATA_HOME") or home / ".local" / "share") / "claude-harness-hub"
    if harness.is_dir():
        agents.append(("Harness Hub", "local data directory found"))
        site("Harness Hub skills", harness / "skills")
        # Its standard shared, Claude, OpenCode and Qoder roots are included above.

    for base in workspace_directories(workspace):
        for dirname in sorted({item[3] for item in definitions}):
            site(f"Workspace {dirname} skills", base / dirname / "skills")
    return Inventory(os_name, agents, sites)


def select_numbers(raw: str, count: int, *, allow_none: bool = False) -> list[int]:
    value = raw.casefold().strip()
    if value in {"a", "all"}:
        return list(range(count))
    if allow_none and value in {"", "n", "none", "skip"}:
        return []
    parts = value.replace(",", " ").split()
    if not parts or any(not part.isascii() or not part.isdecimal() or len(part) > 8 for part in parts):
        raise ValueError("Enter numbers separated by commas or spaces, or enter all.")
    indexes = [int(part) - 1 for part in parts]
    if any(index < 0 or index >= count for index in indexes):
        raise ValueError(f"Choose a number from 1 to {count}.")
    return list(dict.fromkeys(indexes))
