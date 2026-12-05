"""Core data model: severities, findings and scan results."""

from __future__ import annotations

import datetime as _dt
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """How urgently a finding needs attention."""

    CRITICAL = "critical"  # broken today, even without a quantum computer
    HIGH = "high"  # confidentiality at risk now (harvest-now-decrypt-later)
    MEDIUM = "medium"  # must migrate before a quantum computer exists
    LOW = "low"  # hygiene: pre-standard PQC, margin, crypto-agility
    INFO = "info"  # inventory / positive findings

    @property
    def rank(self) -> int:
        return _RANK[self]

    def __ge__(self, other: "Severity") -> bool:  # type: ignore[override]
        return self.rank >= other.rank

    def __gt__(self, other: "Severity") -> bool:  # type: ignore[override]
        return self.rank > other.rank

    def __le__(self, other: "Severity") -> bool:  # type: ignore[override]
        return self.rank <= other.rank

    def __lt__(self, other: "Severity") -> bool:  # type: ignore[override]
        return self.rank < other.rank


_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Status(str, Enum):
    """Quantum-safety classification of an algorithm."""

    BROKEN = "broken"  # classically broken or far too small
    VULNERABLE = "quantum-vulnerable"  # falls to Shor's algorithm
    WEAKENED = "quantum-weakened"  # Grover halves the margin
    LEGACY_PQC = "pre-standard-pqc"  # PQC, but not the final standard
    HYBRID = "hybrid"  # classical + PQC combined
    SAFE = "quantum-safe"  # standardized PQC or strong symmetric
    UNKNOWN = "unknown"

    @property
    def is_safe(self) -> bool:
        return self in (Status.SAFE, Status.HYBRID)


class Usage(str, Enum):
    """What the algorithm is being used for. Drives the risk rating."""

    KEY_EXCHANGE = "key-exchange"
    ENCRYPTION = "public-key-encryption"
    SIGNATURE = "signature"
    CERTIFICATE = "certificate"
    CODE_SIGNING = "code-signing"
    SYMMETRIC = "symmetric"
    HASH = "hash"
    PROTOCOL = "protocol"
    LIBRARY = "library"
    KEY_MATERIAL = "key-material"
    UNKNOWN = "unknown"


@dataclass
class Finding:
    """One observation about cryptography in a scanned target."""

    rule_id: str
    title: str
    severity: Severity
    status: Status
    algorithm: str = ""
    usage: Usage = Usage.UNKNOWN
    target: str = ""  # file path, host:port, ...
    line: int = 0
    column: int = 0
    snippet: str = ""
    message: str = ""
    recommendation: str = ""
    scanner: str = ""
    confidence: str = "high"  # high | medium | low
    references: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def location(self) -> str:
        if self.line:
            return f"{self.target}:{self.line}"
        return self.target

    @property
    def is_positive(self) -> bool:
        """True when the finding reports quantum-safe cryptography in use."""
        return self.status.is_safe

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["status"] = self.status.value
        d["usage"] = self.usage.value
        return d

    def key(self) -> tuple:
        # Findings without a line (certificates, endpoints) are told apart by title.
        return (self.rule_id, self.target, self.line, self.algorithm,
                "" if self.line else self.title)


@dataclass
class ScanResult:
    """Everything a scan produced."""

    findings: list[Finding] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = field(default_factory=list)
    started: str = field(
        default_factory=lambda: _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    )

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def extend(self, findings) -> None:
        self.findings.extend(findings)

    def dedupe(self) -> None:
        """Drop exact repeats, and source-line repeats of one algorithm by different rules."""
        seen: set[tuple] = set()
        per_line: set[tuple] = set()
        out: list[Finding] = []
        # Prefer the finding that knows what the algorithm is used for.
        ordered = sorted(self.findings, key=lambda f: f.usage == Usage.UNKNOWN)
        for f in ordered:
            if f.key() in seen:
                continue
            line_key = (f.target, f.line, f.algorithm)
            if f.line and f.scanner in ("python", "pattern"):
                if line_key in per_line:
                    continue
                per_line.add(line_key)
            seen.add(f.key())
            out.append(f)
        self.findings = out

    def sort(self) -> None:
        self.findings.sort(key=lambda f: (-f.severity.rank, f.target, f.line, f.rule_id))

    def filtered(self, min_severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity >= min_severity]

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    @property
    def worst(self) -> Severity:
        return max((f.severity for f in self.findings), key=lambda s: s.rank, default=Severity.INFO)
