from collections import Counter
from dataclasses import dataclass, field
from enum import IntEnum
import unicodedata

MAX_FINDINGS_PER_SEVERITY = 750


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    category: str
    confidence: str
    title: str
    risk: str
    action: str


@dataclass(frozen=True)
class Finding:
    rule: Rule
    path: str
    line: int = 0
    hidden: bool = False

    @property
    def location(self) -> str:
        return f"{self.path}:{self.line}" if self.line else self.path


@dataclass(frozen=True)
class Gap:
    path: str
    reason: str
    incomplete: bool


@dataclass
class Scan:
    targets: list[str]
    findings: list[Finding] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    files: int = 0
    size: int = 0
    elapsed: float = 0.0
    entries: int = 0
    _seen: set[Finding] = field(default_factory=set, repr=False)
    _counts: Counter = field(default_factory=Counter, repr=False)
    _capped: set[Severity] = field(default_factory=set, repr=False)

    def add(self, finding: Finding) -> None:
        if finding in self._seen:
            return
        severity = finding.rule.severity
        if self._counts[severity] >= MAX_FINDINGS_PER_SEVERITY:
            if severity not in self._capped:
                self.skip("Scan findings", f"Only the first {MAX_FINDINGS_PER_SEVERITY} {severity.name.lower()} findings are shown.")
                self._capped.add(severity)
            return
        self._seen.add(finding)
        self._counts[severity] += 1
        self.findings.append(finding)

    def skip(self, path: str, reason: str, incomplete: bool = True) -> None:
        self.gaps.append(Gap(path, reason, incomplete))

    @property
    def incomplete(self) -> bool:
        return not self.files or any(gap.incomplete for gap in self.gaps)

    @property
    def counts(self) -> Counter:
        return Counter(item.rule.severity for item in self.findings)

    def sort(self) -> None:
        self.findings.sort(key=lambda item: (-item.rule.severity, item.rule.category,
                                             item.path, item.line, item.rule.id))
        self.gaps.sort(key=lambda gap: (not gap.incomplete, gap.path, gap.reason))


def visible(value: str) -> str:
    """Make control and formatting characters visible in untrusted labels."""
    return "".join(
        ch if unicodedata.category(ch) not in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        else f"\\u{ord(ch):04x}"
        for ch in value
    )
