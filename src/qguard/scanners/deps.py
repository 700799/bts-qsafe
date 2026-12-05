"""Dependency manifest scanner: which crypto libraries does the project pull in?"""

from __future__ import annotations

import json
import os
import re
from typing import Optional

from ..algorithms import make_finding
from ..models import Finding, Severity, Usage

SCANNER = "dependency"
U = Usage

MANIFESTS = {
    "pyproject.toml", "setup.cfg", "setup.py", "pipfile", "package.json", "go.mod",
    "cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts", "gemfile", "composer.json",
}

# name -> (algorithm id, note). Names are lower-case.
CLASSICAL = {
    # Python
    "rsa": ("RSA", "python-rsa implements RSA only."),
    "ecdsa": ("ECDSA", "python-ecdsa implements ECDSA/ECDH only."),
    "pycrypto": ("RSA", "PyCrypto is unmaintained since 2013 and has known vulnerabilities."),
    "pycryptodome": ("RSA", "PyCryptodome has no post-quantum algorithms."),
    "pycryptodomex": ("RSA", "PyCryptodome has no post-quantum algorithms."),
    "pynacl": ("X25519", "PyNaCl (libsodium) is Curve25519-based."),
    "paramiko": ("ECDH", "Check that your Paramiko version negotiates a post-quantum SSH key exchange."),
    "pyjwt": ("RSA", "JWT signatures are RSA/ECDSA/EdDSA unless you add ML-DSA support."),
    "python-jose": ("RSA", "JWT signatures are RSA/ECDSA/EdDSA."),
    "pyopenssl": ("RSA", "Classical unless linked to OpenSSL 3.5+ and used with PQ groups."),
    "m2crypto": ("RSA", "Classical OpenSSL bindings."),
    # JavaScript
    "node-rsa": ("RSA", "RSA only."),
    "jsrsasign": ("RSA", "Classical signatures only."),
    "elliptic": ("ECC", "Elliptic curves only."),
    "secp256k1": ("ECC", "Elliptic curves only."),
    "tweetnacl": ("X25519", "Curve25519-based."),
    "libsodium-wrappers": ("X25519", "Curve25519-based."),
    "jsonwebtoken": ("RSA", "JWT signatures are RSA/ECDSA."),
    "node-forge": ("RSA", "Classical only."),
    # Go / Rust
    "golang.org/x/crypto": ("X25519", "Mostly classical primitives (crypto/mlkem is in the Go standard library since 1.24)."),
    "ed25519-dalek": ("ED25519", "Ed25519 only."),
    "x25519-dalek": ("X25519", "X25519 only."),
    "p256": ("ECC", "NIST P-256 only."),
    "k256": ("ECC", "secp256k1 only."),
    # Java
    "jjwt": ("RSA", "JWT signatures are RSA/ECDSA."),
    "nimbus-jose-jwt": ("RSA", "JWT signatures are RSA/ECDSA."),
}

PQC = {
    "liboqs-python": "Open Quantum Safe bindings (liboqs).",
    "oqs": "Open Quantum Safe bindings (liboqs).",
    "pqcrypto": "PQClean bindings.",
    "kyber-py": "Pure-Python ML-KEM (educational; not constant-time).",
    "dilithium-py": "Pure-Python ML-DSA (educational; not constant-time).",
    "qguard": "qguard hybrid wrappers.",
    "@noble/post-quantum": "Audited JS implementations of ML-KEM / ML-DSA / SLH-DSA.",
    "mlkem": "JS/TS ML-KEM.",
    "crystals-kyber-js": "JS ML-KEM.",
    "github.com/cloudflare/circl": "Cloudflare CIRCL (ML-KEM, ML-DSA, hybrids).",
    "github.com/open-quantum-safe/liboqs-go": "Open Quantum Safe bindings (liboqs).",
    "ml-kem": "RustCrypto ML-KEM.",
    "ml-dsa": "RustCrypto ML-DSA.",
    "slh-dsa": "RustCrypto SLH-DSA.",
    "aws-lc-rs": "AWS-LC (ML-KEM, hybrid TLS groups).",
    "pqcrypto-mlkem": "PQClean ML-KEM bindings.",
    "bcprov-jdk18on": "Bouncy Castle (ML-KEM / ML-DSA from 1.79).",
    "bcpqc-jdk18on": "Bouncy Castle PQC provider.",
    "liboqs-java": "Open Quantum Safe bindings (liboqs).",
}

_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*((?:[<>=!~]=?|===)\s*[^;#\s,]+(?:\s*,\s*(?:[<>=!~]=?)\s*[^;#\s,]+)*)?")
_QUOTED_REQ = re.compile(r"[\"']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*((?:[<>=!~]=?)[^\"';]*)?[\"']")


def is_manifest(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name in MANIFESTS or bool(re.match(r"requirements[\w.-]*\.(txt|in)$", name)) \
        or name == "constraints.txt"


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _max_major(spec: str) -> Optional[int]:
    """Highest major version a requirement spec allows, or None if unbounded."""
    spec = spec or ""
    m = re.search(r"(?:==|<=|~=)\s*(\d+)", spec)
    if m:
        return int(m.group(1))
    m = re.search(r"<\s*(\d+)", spec)
    if m:
        return int(m.group(1)) - 1
    return None


def _emit(out: list, path: str, line: int, raw: str, name: str, spec: str) -> None:
    key = _norm(name)
    low = name.lower()
    if key == "cryptography":
        cap = _max_major(spec)
        if cap is not None and cap < 48:
            out.append(make_finding(
                "RSA", U.LIBRARY, rule_id="QS-DEP-CRYPTOGRAPHY-OLD", target=path, line=line,
                snippet=raw, title=f"cryptography pinned below 48 ({spec.strip()})",
                detail="ML-KEM and ML-DSA arrived in cryptography 48; this pin keeps the project "
                       "on classical algorithms only.", severity=Severity.LOW, scanner=SCANNER,
                fix="Allow cryptography>=48 to get ML-KEM / ML-DSA.",
                metadata={"package": name, "spec": spec.strip()}))
        else:
            out.append(make_finding(
                "PQC-LIB", U.LIBRARY, rule_id="QS-DEP-PQC", target=path, line=line, snippet=raw,
                title="cryptography (PQC-capable from 48)",
                detail="pyca/cryptography ships ML-KEM and ML-DSA from version 48.",
                scanner=SCANNER, metadata={"package": name, "spec": spec.strip()}))
        return
    for cand in (low, key):
        if cand in PQC:
            out.append(make_finding(
                "PQC-LIB", U.LIBRARY, rule_id="QS-DEP-PQC", target=path, line=line, snippet=raw,
                title=f"Post-quantum library: {name}", detail=PQC[cand], scanner=SCANNER,
                metadata={"package": name, "spec": spec.strip()}))
            return
        if cand in CLASSICAL:
            alg, note = CLASSICAL[cand]
            sev = Severity.MEDIUM if cand == "pycrypto" else Severity.INFO
            out.append(make_finding(
                alg, U.LIBRARY, rule_id="QS-DEP-CLASSICAL", target=path, line=line, snippet=raw,
                title=f"Classical crypto library: {name}", detail=note, severity=sev,
                scanner=SCANNER, confidence="medium",
                fix="Inventory how this library is used; where it protects confidentiality, "
                    "add a post-quantum layer (qguard.wrap, cryptography>=48 or liboqs).",
                metadata={"package": name, "spec": spec.strip()}))
            return


def scan_manifest(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    name = os.path.basename(path).lower()
    lines = text.splitlines()

    if name.endswith((".txt", ".in")):
        for i, raw in enumerate(lines, 1):
            if raw.strip().startswith(("#", "-")):
                continue
            m = _REQ.match(raw)
            if m:
                _emit(out, path, i, raw, m.group(1), m.group(2) or "")
    elif name in ("package.json", "composer.json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return out
        for section in ("dependencies", "devDependencies", "optionalDependencies",
                        "peerDependencies", "require"):
            for dep, spec in (data.get(section) or {}).items():
                line = next((i for i, l in enumerate(lines, 1) if f'"{dep}"' in l), 0)
                _emit(out, path, line, lines[line - 1] if line else dep, dep, str(spec))
    elif name in ("go.mod",):
        for i, raw in enumerate(lines, 1):
            m = re.match(r"\s*(?:require\s+)?([\w.-]+\.[\w.-]+/[\w./-]+)\s+(v[\w.+-]+)", raw)
            if m:
                mod = m.group(1)
                base = "/".join(mod.split("/")[:3])
                _emit(out, path, i, raw, base, m.group(2))
    elif name == "cargo.toml":
        in_deps = False
        for i, raw in enumerate(lines, 1):
            if raw.strip().startswith("["):
                in_deps = "dependencies" in raw
                continue
            m = re.match(r"\s*([A-Za-z0-9_-]+)\s*=\s*(.+)", raw)
            if in_deps and m:
                _emit(out, path, i, raw, m.group(1), m.group(2))
    elif name in ("pom.xml",):
        for i, raw in enumerate(lines, 1):
            m = re.search(r"<artifactId>\s*([\w.-]+)\s*</artifactId>", raw)
            if m:
                _emit(out, path, i, raw, m.group(1), "")
    elif name.startswith("build.gradle"):
        for i, raw in enumerate(lines, 1):
            m = re.search(r"[\"'][\w.-]+:([\w.-]+):[\w.+-]*[\"']", raw)
            if m:
                _emit(out, path, i, raw, m.group(1), "")
    elif name == "gemfile":
        for i, raw in enumerate(lines, 1):
            m = re.match(r"\s*gem\s+[\"']([\w-]+)[\"']", raw)
            if m:
                _emit(out, path, i, raw, m.group(1), "")
    else:  # pyproject.toml, setup.cfg, setup.py, Pipfile: quoted or bare requirement strings
        seen: set[str] = set()
        for i, raw in enumerate(lines, 1):
            if raw.strip().startswith("#"):
                continue
            hits = [(m.group(1), m.group(2) or "") for m in _QUOTED_REQ.finditer(raw)]
            if not hits:
                m = re.match(r"\s*([A-Za-z0-9][\w.-]*)\s*=\s*[\"']?([<>=!~*][^\"'#]*)?", raw) \
                    if name == "pipfile" else _REQ.match(raw) if name == "setup.cfg" else None
                if m:
                    hits = [(m.group(1), m.group(2) or "")]
            for dep, spec in hits:
                if _norm(dep) not in seen:
                    before = len(out)
                    _emit(out, path, i, raw, dep, spec)
                    if len(out) > before:
                        seen.add(_norm(dep))
    return out
