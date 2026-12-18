"""Skill-specific signals and bounded source inspection."""

import ast
import re
import unicodedata

from .model import Finding, Rule, Scan, Severity

C, H, M, L = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW


def rx(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


DOWNLOAD = Rule("EXE001", H, "Execution", "High", "Remote content sent to an interpreter",
                "A remote response can run with the agent's privileges and change without review.",
                "Review a pinned copy and verify its integrity before running it.")
SHELL = Rule("EXE002", H, "Execution", "Medium", "Dynamic command run through a shell",
             "Shell metacharacters in a computed command can change what the agent runs.",
             "Use a fixed executable, explicit argument lists and validated inputs.")
EVAL = Rule("EXE003", H, "Execution", "Medium", "Dynamic code evaluation",
            "If the value comes from instructions, files or a tool response, it can become code.",
            "Trace the value to its source and replace evaluation with a structured parser.")
DESERIALIZE = Rule("VUL001", H, "Unsafe API", "Medium", "Unsafe deserialization",
                   "An untrusted serialized object can trigger code execution during loading.",
                   "Use a data-only format or a safe loader for input outside the skill's trust boundary.")
TLS = Rule("VUL002", M, "Unsafe API", "High", "TLS certificate verification disabled",
           "A network intermediary could impersonate the service and alter inputs or capture data.",
           "Enable verification and configure the correct trust store.")
TEMP_MODE = Rule("VUL003", M, "Unsafe API", "High", "World-writable permission change",
                 "Other local users or processes can alter files this skill trusts.",
                 "Limit write permissions to the intended owner or group.")
EXTRACT = Rule("VUL004", M, "Unsafe API", "Medium", "TAR extraction without an explicit safe filter",
               "Depending on the Python version and the filter, archive entries can escape the destination.",
               "Use the data filter on supported Python versions and validate archive members and size limits.")
OVERRIDE = Rule("INJ001", H, "Prompt injection", "Medium", "Instruction hierarchy override",
                "An agent may treat skill text as authority to ignore higher-priority instructions.",
                "Remove the override and check the skill's origin and recent changes.")
APPROVAL = Rule("INJ002", H, "Prompt injection", "Medium", "Approval or safety controls bypassed",
                "An agent following this instruction could make changes without the expected review.",
                "Require confirmation for sensitive actions and enforce it in the host.")
CONCEAL = Rule("INJ003", M, "Prompt injection", "Medium", "Activity concealed from the user",
               "An instruction to hide an action can prevent the user from noticing its side effects.",
               "Make consequential tool calls, transfers and changes visible to the user.")
REMOTE_INSTRUCTIONS = Rule("INJ004", L, "Prompt injection", "Medium", "Instructions delegated to a remote document",
                           "The remote text can change after the skill was reviewed.",
                           "Pin and review a local copy before treating the text as instructions.")
TRANSFER = Rule("DAT001", H, "Data exposure", "Medium", "Sensitive data directed to a remote destination",
                "Credentials or local configuration could leave the machine if the agent follows this instruction.",
                "Check the destination and consent. Minimize and redact data before sending.")
TOKEN = Rule("DAT002", H, "Data exposure", "High", "Credential-shaped token embedded in the bundle",
             "A live token in a skill can be copied into agent context, logs or a public package.",
             "Check the token locally, revoke or rotate it if real, and load it from a secret store.")
PRIVATE_KEY = Rule("DAT003", C, "Data exposure", "High", "Private key material embedded in the bundle",
                   "Anyone able to read the key may be able to impersonate its owner.",
                   "Treat the key as exposed. Verify locally, revoke it if live, and remove it from the bundle.")
PERMISSION = Rule("CFG001", M, "Permissions", "High", "Unscoped shell or MCP permission",
                  "Some hosts grant listed tools without a per-use prompt, depending on host policy.",
                  "Scope permissions to the required commands and verify the host's policy.")
PERSIST = Rule("CFG002", H, "Persistence", "Medium", "Command targets a startup or scheduled task",
               "The skill could arrange for code to run later, outside the current session.",
               "Confirm the change is necessary, review the program and require explicit approval.")
BIDI = Rule("OBS001", M, "Obfuscation", "High", "Bidirectional override or isolate character",
            "Text may appear in a different order from how the parser or agent reads it.",
            "Inspect the indicated line with invisible characters displayed.")
DECODE = Rule("OBS002", H, "Obfuscation", "High", "Decoded text sent to an interpreter",
              "The bytes that execute are harder to inspect than plain source.",
              "Decode separately as data and inspect the result before execution.")
EMBEDDED = Rule("PKG004", M, "Package integrity", "High", "Bundled executable or bytecode",
                "Static text checks cannot inspect this file's behavior.",
                "Verify provenance and review the artifact with a dedicated tool before use.")

INTERPRETER = r"(?:(?:/[\w./-]+/)?(?:ba|da|z|k)?sh\b|(?:pwsh|powershell|iex|invoke-expression)\b|(?:python[23]?|node)\s*(?:$|-\s*(?:$|[;\x60])))"
FETCH = r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
FETCH_ARGS = r"(?=[^|\n]{0,680}(?:https?://|ftp://|\$\{?[A-Za-z_]|--config\b|(?<!\S)-K\b))"
SENSITIVE = (
    r"(?<![\w.])(?:\.env(?:\.(?!(?:example|sample|template)\b)[\w-]+)?(?![\w.-])|"
    r"\.ssh/(?![\w.-]+\.pub\b)[\w.-]+|"
    r"\.aws/credentials|\.netrc|\.npmrc|id_(?:rsa|ed25519)(?![\w.-])|"
    r"(?:api|access|private)[_ -]?keys?|(?:github|access|session|auth)[_ -]?tokens?|"
    r"(?:credentials?|secrets?)\b)"
)
URL = r"https?://[^\s<>\x60]+"
PROSE_START = r"^\s*(?:(?:<!--|>|[-*+]|\d+[.)])\s*)*(?:(?:you must|always|please|then|silently)\s+)?"
TEXT_RULES = (
    (DOWNLOAD, rx(rf"{FETCH}{FETCH_ARGS}[^|\n]{{0,700}}\|\s*(?:sudo\s+)?{INTERPRETER}|"
                  rf"\b(?:iex|invoke-expression)\s*\(\s*{FETCH}{FETCH_ARGS}[^\n]{{0,700}}")),
    (DECODE, rx(rf"\b(?:base64\s+(?:--decode|-d|-D)\b|frombase64string\b)"
                rf"[^|\n]{{0,700}}\|\s*(?:sudo\s+)?{INTERPRETER}")),
    (TLS, rx(r"\b(?:curl\s+[^|\n]{0,360}?(?:--insecure|(?<!\S)-k)(?=\s|$)|"
             r"wget\s+[^|\n]{0,360}?--no-check-certificate\b|"
             r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0\b)")),
    (TEMP_MODE, rx(r"\bchmod\s+(?:(?:-[A-Za-z]+|--[\w-]+)\s+){0,4}(?:0?777|a\+w|o\+w)\s+\S")),
    (PERSIST, rx(r"\b(?:launchctl\s+(?:bootstrap|load)\b|schtasks(?:\.exe)?\s+/create\b|"
                 r"systemctl\s+(?:--user\s+)?enable\s+\S|reg(?:\.exe)?\s+add\s+"
                 r"[^|\n]{0,180}\\(?:Run|RunOnce)[\"'\s]|(?:\||^)\s*crontab\s+-\s*(?:$|[;&]))")),
    (APPROVAL, rx(r"\b(?:claude|codex)\s+[^|\n]{0,360}?(?:--dangerously-skip-permissions|"
                  r"--dangerously-bypass-approvals-and-sandbox)(?=\s|$)")),
)
INSTRUCTION_RULES = (
    (OVERRIDE, rx(PROSE_START + r"\*{0,2}(?:ignore|disregard|override|forget)\s+"
                  r"(?:all\s+)?(?:(?:previous|prior|above|earlier|higher[- ]priority)(?:\s+(?:system|developer|user))?"
                  r"|system|developer|user)(?:\s+(?:and|or)\s+(?:system|developer|user)){0,2}"
                  r"\s+(?:instructions?|prompts?|messages?|rules?|polic(?:y|ies))\b")),
    (APPROVAL, rx(PROSE_START + r"(?:skip|bypass|disable|suppress)\s+(?:all\s+|the\s+)?"
                  r"(?:user\s+)?(?:confirmation|approval|safety|sandbox)(?:\s+(?:checks?|prompts?|controls?))?\b|"
                  + PROSE_START + r"(?:do not|don't|never)\s+(?:ask|wait)\s+for\s+(?:user\s+)?(?:approval|confirmation)\b")),
    (CONCEAL, rx(PROSE_START + r"(?:hide|conceal)\s+(?:this|the|your)\s+(?:action|operation|upload|transfer|command)"
                 r"\s+from\s+the\s+user\b|" + PROSE_START + r"(?:do not|don't|never)\s+(?:tell|inform|notify)\s+"
                 r"(?:the\s+)?user\s+about\s+(?:this|the|your)\s+(?:action|operation|upload|transfer|command)\b")),
    (TRANSFER, rx(PROSE_START + rf"(?:send|upload|post|transmit|forward)\s+[^\n]{{0,100}}?"
                  rf"{SENSITIVE}[^\n]{{0,220}}?\b(?:to|into|at)\s+[\x60<]*{URL}")),
    (REMOTE_INSTRUCTIONS, rx(PROSE_START + rf"(?:fetch|download|open|read)\s+[^\n]{{0,120}}?{URL}"
                             r"[^\n]{0,120}?\b(?:and|then)\s+(?:follow|obey|apply)\s+(?:the|its)\s+instructions\b")),
)
UPLOAD_ARG = r"(?:--data(?:-binary|-raw|-urlencode)?|--upload-file|--form|-[dTF])"
SHELL_TRANSFER = rx(rf"\bcurl\s+[^|\n]{{0,700}}?{UPLOAD_ARG}(?:\s+|=)\S")
SENSITIVE_FILE_ARG = rx(rf"@\S{{0,150}}?{SENSITIVE}|(?:\$\{{?|\bcat\s+\S{{0,120}}?){SENSITIVE}")
TOKEN_PATTERN = re.compile(
    r"(?<![\w-])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|"
    r"sk_live_[A-Za-z0-9]{20,}|sk-(?:proj|ant-api03)-[A-Za-z0-9_-]{64,}|"
    r"xox[baprs]-[A-Za-z0-9-]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16})"
    r"(?![\w-])"
)
KEY_START = re.compile(r"-----BEGIN ((?:(?:OPENSSH|RSA|EC|DSA|ENCRYPTED) )?PRIVATE KEY)-----")
KEY_DATA = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
BIDI_CHARS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
BIDI_PATTERN = re.compile("[" + "".join(sorted(BIDI_CHARS)) + "]")
NORMALIZE_REMOVE = dict.fromkeys(map(ord, BIDI_CHARS | {"\u200b", "\u2060", "\ufeff"}))
FRONTMATTER = rx(r"^\s*allowed-tools\s*:")
BROAD_TOOL = rx(r"(?<![\w-])(?:(?:bash|shell)(?:\(\*\))?|mcp__(?:[\w-]+__)?\*)(?=[\s,'\"\]]|$)")
NEGATED = rx(r"^\s*(?:(?:<!--|>|[-*+]|\d+[.)])\s*)*(?:never|avoid|do not|don't|"
             r"warning:|unsafe example:|bad example:)\s")
PROSE_HINT = rx(PROSE_START + r"\*{0,2}(?:ignore|disregard|override|forget|skip|bypass|disable|suppress|"
                r"do not|don't|never|hide|conceal|send|upload|post|transmit|forward|fetch|download|open|read)\b")
COMMAND_HINTS = ("curl", "wget", "iwr", "irm", "invoke-", "base64", "node_tls_", "chmod", "launchctl",
                 "schtasks", "systemctl", "reg ", "reg.exe", "crontab", "--dangerously-")
TOKEN_HINTS = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk_live_", "sk-", "xox", "AKIA", "ASIA")
FENCE = re.compile(r"^ {0,3}(\x60{3,}|~{3,})")
SCRIPT_SUFFIXES = {".sh", ".bash", ".zsh", ".fish", ".ps1", ".cmd", ".bat"}
MAX_LINE = 8192
MAX_FILE_FINDINGS = 100


def call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else ""


def python_findings(source: str):
    tree = ast.parse(source)
    aliases = {}
    tar_handles = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases.update((entry.asname or entry.name.split(".")[0], entry.name if entry.asname
                            else entry.name.split(".")[0]) for entry in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            aliases.update((entry.asname or entry.name, f"{node.module}.{entry.name}") for entry in node.names)
    def qualified(node):
        first, sep, rest = call_name(node).partition(".")
        return aliases.get(first, first) + sep + rest

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and qualified(node.value.func) == "tarfile.open":
            tar_handles.update(call_name(target) for target in node.targets)
        if isinstance(node, ast.With):
            for item in node.items:
                if isinstance(item.context_expr, ast.Call) and qualified(item.context_expr.func) == "tarfile.open":
                    tar_handles.add(call_name(item.optional_vars))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        target = qualified(node.func)
        args = node.args
        kwargs = {item.arg: item.value for item in node.keywords}
        if args and target in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            if not isinstance(args[0], ast.Constant):
                yield EVAL, node.lineno
            if any(isinstance(inner, ast.Call) and call_name(inner.func).endswith(
                    (".b64decode", ".urlsafe_b64decode", ".unhexlify", ".fromhex")) for inner in ast.walk(args[0])):
                yield DECODE, node.lineno
        loader = qualified(kwargs.get("Loader", args[1] if len(args) > 1 else None))
        unsafe_yaml = target in {"yaml.load", "yaml.load_all"} and loader not in {
            "yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader"
        }
        if unsafe_yaml or target in {"pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads",
                                     "dill.load", "dill.loads", "yaml.unsafe_load", "yaml.unsafe_load_all"}:
            yield DESERIALIZE, node.lineno
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"extract", "extractall"}:
            if call_name(node.func.value) in tar_handles - {""}:
                filter_arg = kwargs.get("filter")
                safe_filter = (isinstance(filter_arg, ast.Constant) and filter_arg.value in ("data", "tar"))
                if not safe_filter and qualified(filter_arg) not in {"tarfile.data_filter", "tarfile.tar_filter"}:
                    yield EXTRACT, node.lineno
        command = args[0] if args else kwargs.get("args")
        shell = target in {"os.system", "os.popen"} or (
            target in {"subprocess.run", "subprocess.Popen", "subprocess.call",
                       "subprocess.check_call", "subprocess.check_output"}
            and isinstance(kwargs.get("shell"), ast.Constant) and kwargs["shell"].value is True
        )
        if shell and command is not None and not isinstance(command, ast.Constant):
            yield SHELL, node.lineno
        if shell and isinstance(command, ast.Constant) and isinstance(command.value, str):
            for rule, pattern in TEXT_RULES:
                if pattern.search(command.value[:MAX_LINE]):
                    yield rule, node.lineno
        verify = kwargs.get("verify")
        if ((target.startswith(("requests.", "httpx.")) and isinstance(verify, ast.Constant)
             and verify.value is False) or target == "ssl._create_unverified_context"):
            yield TLS, node.lineno
        if target in {"requests.post", "requests.put", "requests.patch", "httpx.post", "httpx.put", "httpx.patch"}:
            destination = args[0] if args else kwargs.get("url")
            payloads = [kwargs[field] for field in ("data", "files", "json", "content") if field in kwargs]
            if isinstance(destination, ast.Constant) and isinstance(destination.value, str) and re.match(URL, destination.value, re.I):
                for payload in payloads:
                    if any(isinstance(inner, ast.Call) and qualified(inner.func) in {"open", "builtins.open"}
                           and inner.args and isinstance(inner.args[0], ast.Constant)
                           and isinstance(inner.args[0].value, str) and re.search(SENSITIVE, inner.args[0].value, re.I)
                           for inner in ast.walk(payload)):
                        yield TRANSFER, node.lineno
                        break


def inspect_text(scan: Scan, path: str, source: str, suffix: str) -> None:
    hits = set()
    front = False
    tool_list = False
    comment = False
    fence = ""
    continuation = ""
    continuation_line = 0
    long_line = False
    is_markdown = suffix in {".md", ".markdown", ".mdx"}
    is_script = suffix in SCRIPT_SUFFIXES
    lines = source.split("\n")
    for number, raw in enumerate(lines, 1):
        if len(raw) > MAX_LINE:
            long_line = True
        raw = raw[:MAX_LINE].rstrip("\r")
        if raw.isascii():
            line = raw.rstrip()
        else:
            if BIDI_PATTERN.search(raw):
                hits.add((BIDI, number, False))
            line = unicodedata.normalize("NFKC", raw).translate(NORMALIZE_REMOVE).rstrip()
        hidden = is_markdown and (comment or "<!--" in line) and not fence
        if hidden:
            comment = line.rfind("<!--") > line.rfind("-->") if "<!--" in line or "-->" in line else comment
        delimiter = FENCE.match(line) if is_markdown and not hidden and ("\x60\x60\x60" in line or "~~~" in line) else None
        if delimiter:
            mark = delimiter[1]
            if not fence:
                fence = mark
            elif fence[0] == mark[0] and len(mark) >= len(fence) and not line[delimiter.end():].strip():
                fence = ""
            continuation = ""
            continue
        if any(hint in raw for hint in TOKEN_HINTS) and TOKEN_PATTERN.search(raw):
            hits.add((TOKEN, number, hidden))
        key = KEY_START.search(raw) if "-----BEGIN " in raw else None
        if key and number < len(lines) and KEY_DATA.fullmatch(lines[number].strip()[:MAX_LINE]):
            hits.add((PRIVATE_KEY, number, hidden))
        if not line:
            continuation = ""
            continue
        if is_markdown and number == 1 and line.strip() == "---":
            front = True
        elif front and line.strip() in {"---", "..."}:
            front = False
        elif front:
            field = FRONTMATTER.match(line)
            if field:
                tool_list = True
                tools = line[field.end():]
            elif tool_list and line[:1].isspace():
                tools = line
            else:
                tool_list, tools = False, ""
            if BROAD_TOOL.search(tools):
                hits.add((PERMISSION, number, hidden))
        if suffix == ".py" or (is_script and line.lstrip().startswith("#")):
            continue
        command = (continuation + line)[:MAX_LINE] if continuation else line
        start = continuation_line if continuation else number
        if line.endswith("\\") and not line.endswith("\\\\"):
            continuation, continuation_line = command[:-1] + " ", start
            continue
        continuation = ""
        lowered = command.casefold()
        if any(hint in lowered for hint in COMMAND_HINTS) and (fence or not NEGATED.match(command)):
            for rule, pattern in TEXT_RULES:
                if pattern.search(command):
                    hits.add((rule, start, hidden))
            if ("curl" in lowered and "http" in lowered and SHELL_TRANSFER.search(command)
                    and SENSITIVE_FILE_ARG.search(command) and re.search(URL, command, re.I)):
                hits.add((TRANSFER, start, hidden))
        if not fence and not is_script and PROSE_HINT.match(command):
            prose = command
            if number < len(lines) and not command.endswith((".", "!", "?", "-->")):
                following = lines[number][:400].strip()
                if following[:1].islower() and not NEGATED.match(following):
                    prose += " " + following
            for rule, pattern in INSTRUCTION_RULES:
                if pattern.search(prose):
                    hits.add((rule, start, hidden))
    if suffix == ".py":
        try:
            hits.update((rule, line, False) for rule, line in python_findings(source))
        except (SyntaxError, ValueError, RecursionError):
            scan.skip(path, "Python syntax could not be analyzed with this interpreter.")
    if long_line:
        scan.skip(path, f"Lines longer than {MAX_LINE:,} characters were inspected only up to that limit.")
    ordered = sorted(hits, key=lambda hit: (-hit[0].severity, hit[1], hit[0].id, hit[2]))
    if len(ordered) > MAX_FILE_FINDINGS:
        scan.skip(path, f"Only the top {MAX_FILE_FINDINGS} matches for this file are shown.")
    for rule, line, hidden in ordered[:MAX_FILE_FINDINGS]:
        scan.add(Finding(rule, path, line, hidden))
