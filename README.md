# AI Skill Scanner

**Review AI agent skills before you install them or let an agent use them.**

AI Skill Scanner is a Python CLI for inspecting `SKILL.md`, supporting files, and packaged skills. It flags patterns such as instructions that bypass approval, commands that pipe downloads into a shell, and Python code that loads untrusted serialized objects. Each finding has a severity, a confidence level, a file location, a risk explanation, and a suggested review action.

The scanner runs offline with the Python standard library. It reads archives without extracting files to disk. Reports omit source lines, including matched credential values.

[Quick start](#quick-start) · [Scan locally](#scan-installed-skills) · [Detection coverage](#detection-coverage) · [Evaluation](#evaluation)

![AI Skill Scanner HTML report showing severity counts and a finding with its file location, risk, and review action](docs/report-preview.png)

## Quick start

Install the wheel from the [v0.1.0 release](https://github.com/mahmoud0x01/ai-skill-scanner/releases/tag/v0.1.0) with Python 3.9 or newer. Python 3.12+ is recommended when scanning scripts that use newer syntax.

```sh
pipx install https://github.com/mahmoud0x01/ai-skill-scanner/releases/download/v0.1.0/ai_skill_scanner-0.1.0-py3-none-any.whl
```

Inside a virtual environment, use `python -m pip install` with the same wheel URL.

```sh
ai-skill-scanner scan SKILL.md
ai-skill-scanner scan ./my-skill/ ./another-skill.skill
ai-skill-scanner scan ./download.zip -o reports/review.md -o reports/review.html
```

| Input | Scope |
| --- | --- |
| `SKILL.md` or another text file | Only the selected file |
| Skill directory | Files under the directory, including scripts, references, and configuration |
| `.zip`, `.skill`, `.tar`, `.tar.gz`, `.tgz` | Archive metadata and eligible member contents |

Pass the whole skill directory or bundle to include supporting files. Specify `-o` more than once to save multiple formats. Report creation refuses to overwrite an existing file.

## Scan installed skills

```sh
ai-skill-scanner auto
ai-skill-scanner auto --workspace ~/projects/my-app
ai-skill-scanner auto --all --follow-skill-links -o reports/local.html
```

`auto` prints the detected OS, local harness signals, and candidate skill directories. Type `1,3` or `1 3` for several locations, or `all` to scan every listed location. The interactive export prompt supports Markdown, HTML, both, or skipping export. Interactive exports go to `reports/` in the current directory. Use `--all` to run without prompts.

Discovery checks the shared `.agents/skills` location and common user and workspace roots for Codex, Claude Code, OpenCode, GitHub Copilot, Cursor, Gemini CLI, and Qoder. It also recognizes a local Harness Hub installation and checks its standard skill roots. An app, executable on `PATH`, or config directory is a discovery signal. Plugin or extension caches, managed installs, and custom locations can be passed to `scan` explicitly. Workspace discovery checks the selected directory up through its nearest Git root.

Links are skipped by default. `--follow-skill-links` follows immediate child links in discovered locations when they resolve to a directory with a `SKILL.md`. See scan coverage for skipped entries.

## Detection coverage

| Category | Signals |
| --- | --- |
| Prompt injection | Instruction hierarchy overrides, approval bypasses, concealed actions, and instructions delegated to remote text |
| Execution and persistence | Remote responses piped to interpreters, dynamic Python shell calls or evaluation, and startup or scheduler commands |
| Data exposure | Credential-shaped tokens, private-key material, and explicit sends of sensitive files or values to URLs |
| Unsafe APIs and permissions | Unsafe deserialization, TAR extraction without an explicit safe filter, disabled TLS checks, world-writable permissions, and unscoped shell or MCP permissions |
| Package integrity and obfuscation | Unsafe member paths, collisions, links, binary signatures, bidirectional controls, and decode-to-execute pipelines |

The engine uses precompiled patterns, Unicode normalization, Markdown context and Python's syntax tree. It checks related signals together where possible, such as a network destination and sensitive upload data. The report gives stable rule IDs and exact lines for text findings. Archive member locations use `archive!member:line`. Reports contain filenames and local paths, so review those before sharing.

**Severity** estimates potential impact if the indicated behavior occurs. **Confidence** describes the strength of the static evidence. For example, a recognizable private-key block is critical, while a dynamically generated shell command is high severity with medium confidence because its risk depends on the source of the command.

### Exit status

| Status | Meaning |
| --- | --- |
| `0` | Scan completed and findings stayed below the threshold |
| `1` | Completed scan has at least one finding at or above `--fail-on` (default `high`) |
| `2` | Partial or empty scan, usage error, or report write failure |
| `130` | Interrupted |

A partial scan takes precedence over the finding threshold. `--fail-on none` only disables the finding threshold.

### Scope and limits

A clean result means the inspected content did not match a rule. The scanner does not follow remote links, verify live credentials, emulate the host agent, track data across files, audit dependency CVEs, or analyze what an executable does. A code example can still receive a finding when it contains a concrete risky operation. Archive metadata, syntax errors, unsupported encodings, skipped links, and limits can reduce coverage.

Limits include 512 KiB per inspected file, 8,192 characters per line, a 32 MiB archive input limit, and a 64 MiB expanded archive limit. The scanner checks up to 2,000 entries per archive and 20,000 entries per scan. It reports up to 100 findings per file and 750 per severity. ZIP supports stored and Deflate compression. Nested archives, encrypted members, and unsupported files are reported as coverage gaps. Common binary media assets are listed as excluded. For Python syntax checks, the scanner uses the grammar supported by the running interpreter.

## Evaluation

Run the regression suite and benchmark from a checkout.

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
python tests/benchmark.py
```

The benchmark prints two measurements. The labeled corpus checks positive and benign examples against expected rule IDs. The throughput run scans 1,000 generated files five times after a warm-up and reports the median, including filesystem reads and excluding report rendering. See the [release measurements](docs/evaluation.md) for the environment and the separate smoke run on a public skill bundle.

Discovery follows the [Agent Skills specification](https://agentskills.io/specification) and documentation for [Codex](https://developers.openai.com/api/reference/cli), [Claude Code](https://code.claude.com/docs/en/skills), [OpenCode](https://opencode.ai/docs/skills), [VS Code](https://code.visualstudio.com/docs/agents/reference/agent-skills-reference), and [Gemini CLI](https://geminicli.com/docs/cli/skills/), with additional common local paths.

[MIT license](LICENSE)
