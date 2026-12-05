"""Knowledge base: which algorithms survive a quantum computer, and what replaces them.

Classification follows the NIST post-quantum standards (FIPS 203 ML-KEM,
FIPS 204 ML-DSA, FIPS 205 SLH-DSA), NIST IR 8547 (transition timeline: RSA,
ECC and finite-field DH deprecated after 2030 and disallowed after 2035) and
NSA CNSA 2.0.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .models import Finding, Severity, Status, Usage

REF_FIPS203 = "https://csrc.nist.gov/pubs/fips/203/final"
REF_FIPS204 = "https://csrc.nist.gov/pubs/fips/204/final"
REF_FIPS205 = "https://csrc.nist.gov/pubs/fips/205/final"
REF_IR8547 = "https://csrc.nist.gov/pubs/ir/8547/final"
REF_CNSA2 = "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF"
REF_SP800208 = "https://csrc.nist.gov/pubs/sp/800/208/final"
REF_TLS_HYBRID = "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/"

KEM_FIX = (
    "Move key establishment to ML-KEM-768 (FIPS 203), ideally as a hybrid with X25519 "
    "(X25519MLKEM768 in TLS 1.3, mlkem768x25519-sha256 in SSH, "
    "qguard.wrap.HybridKEM in application code)."
)
SIG_FIX = (
    "Plan migration to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where a conservative "
    "hash-based scheme is preferred. qguard.wrap.HybridSignature signs with "
    "Ed25519 + ML-DSA-65 during the transition."
)


@dataclass(frozen=True)
class Algorithm:
    id: str
    name: str
    kind: str  # kem | signature | asymmetric | symmetric | hash | protocol | hybrid-kem
    status: Status
    note: str
    fix: str = ""
    severity: Optional[Severity] = None  # override the usage-based default
    references: tuple = field(default_factory=tuple)
    aliases: tuple = field(default_factory=tuple)


def _a(*args, **kw) -> Algorithm:
    return Algorithm(*args, **kw)


V, B, W, L, H, S = (
    Status.VULNERABLE,
    Status.BROKEN,
    Status.WEAKENED,
    Status.LEGACY_PQC,
    Status.HYBRID,
    Status.SAFE,
)

_SHOR = "Broken by Shor's algorithm on a cryptographically relevant quantum computer."

_ALGORITHMS = [
    # ---- quantum-vulnerable public-key crypto ---------------------------------
    _a("RSA", "RSA", "asymmetric", V, _SHOR + " Larger keys do not help.",
       references=(REF_IR8547,), aliases=("rsa", "rsaencryption", "rsa-oaep", "rsassa-pss", "rsa-pss")),
    _a("RSA-WEAK", "RSA (< 2048-bit)", "asymmetric", B,
       "RSA keys below 2048 bits are factorable or disallowed today, before any quantum attack.",
       fix="Replace immediately; go straight to ML-KEM / ML-DSA (or RSA-3072+ only as a stopgap)."),
    _a("DSA", "DSA", "signature", V, _SHOR + " Also deprecated classically (FIPS 186-5).",
       severity=Severity.HIGH, aliases=("dsa", "dss", "ssh-dss")),
    _a("DH", "Finite-field Diffie-Hellman", "kem", V, _SHOR,
       references=(REF_IR8547,), aliases=("dh", "dhe", "ffdh", "ffdhe", "diffie-hellman")),
    _a("ECDH", "ECDH", "kem", V, _SHOR, references=(REF_IR8547,), aliases=("ecdh", "ecdhe")),
    _a("ECDSA", "ECDSA", "signature", V, _SHOR, references=(REF_IR8547,), aliases=("ecdsa",)),
    _a("ECC", "Elliptic-curve cryptography", "asymmetric", V, _SHOR,
       aliases=("ec", "ecc", "secp256r1", "prime256v1", "p-256", "p-384", "p-521", "secp384r1",
                "secp521r1", "secp256k1", "brainpool", "nistp256", "nistp384", "nistp521")),
    _a("ED25519", "Ed25519", "signature", V, _SHOR, aliases=("ed25519", "eddsa")),
    _a("ED448", "Ed448", "signature", V, _SHOR, aliases=("ed448",)),
    _a("X25519", "X25519", "kem", V, _SHOR, aliases=("x25519", "curve25519")),
    _a("X448", "X448", "kem", V, _SHOR, aliases=("x448",)),
    _a("ELGAMAL", "ElGamal", "asymmetric", V, _SHOR, aliases=("elgamal",)),
    _a("SM2", "SM2", "asymmetric", V, _SHOR, aliases=("sm2",)),
    # ---- classically broken ----------------------------------------------------
    _a("MD5", "MD5", "hash", B, "Collisions are trivial; unfit for any security purpose.",
       fix="Use SHA-256 or SHA-3.", severity=Severity.HIGH, aliases=("md5",)),
    _a("SHA1", "SHA-1", "hash", B, "Practical collisions exist (SHAttered, 2017).",
       fix="Use SHA-256 or SHA-3.", severity=Severity.MEDIUM, aliases=("sha1", "sha-1")),
    _a("DES", "DES", "symmetric", B, "56-bit key; brute-forced since the 1990s.",
       fix="Use AES-256-GCM or ChaCha20-Poly1305.", aliases=("des",)),
    _a("3DES", "Triple DES", "symmetric", B, "64-bit block (Sweet32); withdrawn by NIST.",
       fix="Use AES-256-GCM or ChaCha20-Poly1305.", severity=Severity.HIGH,
       aliases=("3des", "des3", "tripledes", "des-ede3")),
    _a("RC4", "RC4", "symmetric", B, "Biased keystream; prohibited in TLS (RFC 7465).",
       fix="Use AES-256-GCM or ChaCha20-Poly1305.", aliases=("rc4", "arc4", "arcfour")),
    _a("BLOWFISH", "Blowfish", "symmetric", B, "64-bit block (Sweet32).",
       fix="Use AES-256-GCM or ChaCha20-Poly1305.", severity=Severity.MEDIUM, aliases=("blowfish",)),
    _a("SIKE", "SIKE / SIDH", "kem", B,
       "Broken on a laptop in 2022 (Castryck-Decru). Not quantum-safe, not classically safe.",
       fix="Replace with ML-KEM-768.", aliases=("sike", "sidh")),
    _a("RAINBOW", "Rainbow", "signature", B, "Broken in 2022 (Beullens).",
       fix="Replace with ML-DSA-65.", aliases=("rainbow",)),
    _a("TLS-OLD", "TLS 1.0 / 1.1 / SSLv3", "protocol", B,
       "Deprecated protocol versions (RFC 8996), and they cannot negotiate post-quantum key exchange.",
       fix="Require TLS 1.3; hybrid post-quantum groups only exist there.", severity=Severity.HIGH),
    _a("TLS12", "TLS 1.2", "protocol", V,
       "TLS 1.2 has no standardized post-quantum key exchange; every TLS 1.2 session is "
       "exposed to harvest-now-decrypt-later.",
       fix="Enable TLS 1.3 and prefer the X25519MLKEM768 group.", severity=Severity.MEDIUM),
    # ---- Grover-weakened symmetric ----------------------------------------------
    _a("AES-128", "AES-128", "symmetric", W,
       "Grover's algorithm reduces the margin to ~64 bits of quantum work. NIST still accepts "
       "AES-128 (category 1); CNSA 2.0 requires AES-256.",
       fix="Prefer AES-256 for data that must stay secret for decades.",
       references=(REF_CNSA2,), aliases=("aes128", "aes-128")),
    # ---- pre-standard PQC --------------------------------------------------------
    _a("KYBER", "Kyber (round 3)", "kem", L,
       "Pre-standard Kyber is not interoperable with final ML-KEM (FIPS 203).",
       fix="Switch to ML-KEM-768.", references=(REF_FIPS203,),
       aliases=("kyber", "kyber512", "kyber768", "kyber1024", "crystals-kyber")),
    _a("DILITHIUM", "Dilithium (round 3)", "signature", L,
       "Pre-standard Dilithium is not interoperable with final ML-DSA (FIPS 204).",
       fix="Switch to ML-DSA-65.", references=(REF_FIPS204,),
       aliases=("dilithium", "dilithium2", "dilithium3", "dilithium5", "crystals-dilithium")),
    _a("SPHINCS+", "SPHINCS+ (round 3)", "signature", L,
       "Pre-standard SPHINCS+ was superseded by SLH-DSA (FIPS 205) and removed in liboqs 0.16.",
       fix="Switch to SLH-DSA.", references=(REF_FIPS205,), aliases=("sphincs", "sphincs+")),
    _a("X25519KYBER768", "X25519Kyber768Draft00", "hybrid-kem", L,
       "Draft hybrid group, retired in favour of X25519MLKEM768.",
       fix="Switch to X25519MLKEM768.", aliases=("x25519kyber768draft00", "x25519kyber768")),
    # ---- standardized / accepted PQC ----------------------------------------------
    _a("ML-KEM", "ML-KEM (FIPS 203)", "kem", S, "NIST-standardized lattice KEM.",
       references=(REF_FIPS203,),
       aliases=("ml-kem", "mlkem", "ml-kem-512", "ml-kem-768", "ml-kem-1024", "mlkem512",
                "mlkem768", "mlkem1024")),
    _a("ML-DSA", "ML-DSA (FIPS 204)", "signature", S, "NIST-standardized lattice signature.",
       references=(REF_FIPS204,),
       aliases=("ml-dsa", "mldsa", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "mldsa44", "mldsa65",
                "mldsa87")),
    _a("SLH-DSA", "SLH-DSA (FIPS 205)", "signature", S,
       "NIST-standardized stateless hash-based signature.",
       references=(REF_FIPS205,), aliases=("slh-dsa", "slhdsa", "slh_dsa")),
    _a("FN-DSA", "FN-DSA / Falcon (FIPS 206, pending)", "signature", S,
       "Selected by NIST; the FIPS 206 standard is still in development, so parameters may change.",
       aliases=("fn-dsa", "falcon", "falcon-512", "falcon-1024")),
    _a("HQC", "HQC", "kem", S,
       "Code-based KEM selected by NIST in 2025 as a backup to ML-KEM; standard pending.",
       aliases=("hqc",)),
    _a("LMS", "LMS / HSS / XMSS", "signature", S,
       "Stateful hash-based signatures (SP 800-208). Safe, but state reuse is catastrophic.",
       references=(REF_SP800208,), aliases=("lms", "hss", "xmss", "xmssmt")),
    _a("FRODOKEM", "FrodoKEM", "kem", S, "Conservative unstructured-lattice KEM (ISO track).",
       aliases=("frodokem", "frodo")),
    _a("MCELIECE", "Classic McEliece", "kem", S, "Conservative code-based KEM (ISO track).",
       aliases=("classic-mceliece", "mceliece")),
    _a("NTRU", "NTRU / NTRU Prime", "kem", S,
       "Lattice KEM; sntrup761 is deployed in OpenSSH. Not a NIST standard.",
       aliases=("ntru", "sntrup761", "ntruprime")),
    _a("BIKE", "BIKE", "kem", S, "Code-based KEM; not selected by NIST.", aliases=("bike",)),
    # ---- hybrids --------------------------------------------------------------------
    _a("X25519MLKEM768", "X25519MLKEM768", "hybrid-kem", H,
       "Hybrid TLS 1.3 key exchange: X25519 + ML-KEM-768.",
       references=(REF_TLS_HYBRID,), aliases=("x25519mlkem768",)),
    _a("SECP256R1MLKEM768", "SecP256r1MLKEM768", "hybrid-kem", H,
       "Hybrid TLS 1.3 key exchange: P-256 + ML-KEM-768.",
       references=(REF_TLS_HYBRID,), aliases=("secp256r1mlkem768",)),
    _a("SECP384R1MLKEM1024", "SecP384r1MLKEM1024", "hybrid-kem", H,
       "Hybrid TLS 1.3 key exchange: P-384 + ML-KEM-1024.",
       references=(REF_TLS_HYBRID,), aliases=("secp384r1mlkem1024",)),
    _a("MLKEM768X25519", "mlkem768x25519-sha256", "hybrid-kem", H,
       "Hybrid SSH key exchange (OpenSSH 9.9+, default since 10.0).",
       aliases=("mlkem768x25519-sha256",)),
    _a("SNTRUP761X25519", "sntrup761x25519-sha512", "hybrid-kem", H,
       "Hybrid SSH key exchange (OpenSSH 8.5+, default since 9.0).",
       aliases=("sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")),
    _a("XWING", "X-Wing", "hybrid-kem", H, "General-purpose hybrid KEM: X25519 + ML-KEM-768.",
       aliases=("x-wing", "xwing")),
    _a("HYBRID-KEM", "Hybrid classical + ML-KEM", "hybrid-kem", H,
       "Classical key agreement combined with ML-KEM; secure if either part holds."),
    _a("PQC-LIB", "Post-quantum library", "library", S,
       "A post-quantum capable library is in use."),
    _a("COMPOSITE-SIG", "Composite ML-DSA signature", "signature", H,
       "Classical + ML-DSA signature; both must verify.", aliases=("composite",)),
    # ---- strong symmetric (inventory only) -----------------------------------------------
    _a("AES-256", "AES-256", "symmetric", S, "128-bit security against Grover.",
       aliases=("aes256", "aes-256")),
    _a("CHACHA20", "ChaCha20-Poly1305", "symmetric", S, "256-bit key.",
       aliases=("chacha20", "chacha20-poly1305")),
    _a("SHA2", "SHA-256 / SHA-384 / SHA-512", "hash", S, "Adequate against quantum attacks.",
       aliases=("sha256", "sha384", "sha512", "sha-256", "sha-384", "sha-512")),
    _a("SHA3", "SHA-3 / SHAKE", "hash", S, "Adequate against quantum attacks.",
       aliases=("sha3", "shake128", "shake256")),
]

REGISTRY: dict[str, Algorithm] = {a.id: a for a in _ALGORITHMS}
_ALIAS: dict[str, str] = {}
for _alg in _ALGORITHMS:
    _ALIAS[_alg.id.lower()] = _alg.id
    for _al in _alg.aliases:
        _ALIAS[_al.lower()] = _alg.id

UNKNOWN = Algorithm("UNKNOWN", "Unknown algorithm", "unknown", Status.UNKNOWN,
                    "Not recognized; review manually.")


_BY_NAME: dict[str, Algorithm] = {a.name: a for a in _ALGORITHMS}


def by_name(name: str) -> Optional[Algorithm]:
    """Registry entry for a display name as stored in ``Finding.algorithm``."""
    return _BY_NAME.get(name)


def get(alg_id: str) -> Algorithm:
    return REGISTRY.get(alg_id, UNKNOWN)


def lookup(name: str) -> Optional[Algorithm]:
    """Resolve a free-form algorithm name to a registry entry, or None."""
    key = name.strip().lower()
    if key in _ALIAS:
        return REGISTRY[_ALIAS[key]]
    compact = re.sub(r"[\s_]", "-", key)
    if compact in _ALIAS:
        return REGISTRY[_ALIAS[compact]]
    return None


def default_severity(alg: Algorithm, usage: Usage) -> Severity:
    """Risk rating for an algorithm in a given role."""
    if alg.status.is_safe:
        return Severity.INFO
    if usage == Usage.LIBRARY:
        return Severity.INFO
    if alg.severity is not None:
        return alg.severity
    if alg.status == Status.BROKEN:
        return Severity.CRITICAL
    if alg.status == Status.VULNERABLE:
        # Recorded ciphertext can be decrypted later, so confidentiality is at
        # risk today; signatures only need to hold until a quantum computer exists.
        if usage in (Usage.KEY_EXCHANGE, Usage.ENCRYPTION):
            return Severity.HIGH
        if usage in (Usage.UNKNOWN, Usage.KEY_MATERIAL) and alg.kind == "kem":
            return Severity.HIGH
        return Severity.MEDIUM
    if alg.status in (Status.WEAKENED, Status.LEGACY_PQC):
        return Severity.LOW
    return Severity.LOW


def default_fix(alg: Algorithm, usage: Usage) -> str:
    if alg.fix:
        return alg.fix
    if alg.status.is_safe:
        return ""
    if usage in (Usage.KEY_EXCHANGE, Usage.ENCRYPTION) or alg.kind == "kem":
        return KEM_FIX
    if usage in (Usage.SIGNATURE, Usage.CERTIFICATE, Usage.CODE_SIGNING) or alg.kind == "signature":
        return SIG_FIX
    return KEM_FIX + " For signatures: " + SIG_FIX


_USAGE_PHRASE = {
    Usage.KEY_EXCHANGE: " key exchange", Usage.ENCRYPTION: " encryption",
    Usage.SIGNATURE: " signatures", Usage.KEY_MATERIAL: " key", Usage.HASH: " hashing",
    Usage.SYMMETRIC: " cipher", Usage.CODE_SIGNING: " code signing",
    Usage.CERTIFICATE: " certificate",
}


def make_finding(
    alg_id: str,
    usage: Usage,
    *,
    rule_id: str,
    title: str = "",
    target: str = "",
    line: int = 0,
    column: int = 0,
    snippet: str = "",
    detail: str = "",
    scanner: str = "",
    confidence: str = "high",
    severity: Optional[Severity] = None,
    fix: str = "",
    metadata: Optional[dict] = None,
) -> Finding:
    """Build a Finding with severity, message and fix derived from the knowledge base."""
    alg = get(alg_id)
    sev = severity or default_severity(alg, usage)
    message = alg.note if not detail else f"{detail} {alg.note}"
    if alg.status == Status.VULNERABLE and usage in (Usage.KEY_EXCHANGE, Usage.ENCRYPTION):
        message += " Traffic or data captured today can be decrypted later (harvest now, decrypt later)."
    return Finding(
        rule_id=rule_id,
        title=title or f"{alg.name}{_USAGE_PHRASE.get(usage, '')}",
        severity=sev,
        status=alg.status,
        algorithm=alg.name,
        usage=usage,
        target=target,
        line=line,
        column=column,
        snippet=snippet.strip()[:200],
        message=message.strip(),
        recommendation=fix or default_fix(alg, usage),
        scanner=scanner,
        confidence=confidence,
        references=list(alg.references),
        metadata=dict(metadata or {}),
    )


# --------------------------------------------------------------------------- #
# Protocol-specific classifiers
# --------------------------------------------------------------------------- #

def classify_ssh_kex(name: str) -> str:
    n = name.lower()
    if n.startswith("mlkem768x25519") or n.startswith("mlkem"):
        return "MLKEM768X25519"
    if n.startswith("sntrup761x25519"):
        return "SNTRUP761X25519"
    if n.startswith("curve25519"):
        return "X25519"
    if n.startswith("ecdh-"):
        return "ECDH"
    if n.startswith("diffie-hellman"):
        return "DH"
    return "UNKNOWN"


def classify_ssh_key(name: str) -> str:
    n = name.lower()
    if "mldsa" in n or "ml-dsa" in n:
        return "COMPOSITE-SIG" if "ed25519" in n else "ML-DSA"
    if n.startswith(("ssh-rsa", "rsa-sha2")):
        return "RSA"
    if n.startswith("ssh-dss"):
        return "DSA"
    if n.startswith(("ecdsa-", "sk-ecdsa-")):
        return "ECDSA"
    if n.startswith(("ssh-ed25519", "sk-ssh-ed25519")):
        return "ED25519"
    if n.startswith("ssh-ed448"):
        return "ED448"
    return "UNKNOWN"


# TLS NamedGroup code points (IANA TLS Supported Groups registry).
TLS_GROUPS = {
    0x0017: ("secp256r1", "ECDH"),
    0x0018: ("secp384r1", "ECDH"),
    0x0019: ("secp521r1", "ECDH"),
    0x001D: ("x25519", "X25519"),
    0x001E: ("x448", "X448"),
    0x0100: ("ffdhe2048", "DH"),
    0x0101: ("ffdhe3072", "DH"),
    0x0200: ("MLKEM512", "ML-KEM"),
    0x0201: ("MLKEM768", "ML-KEM"),
    0x0202: ("MLKEM1024", "ML-KEM"),
    0x11EB: ("SecP256r1MLKEM768", "SECP256R1MLKEM768"),
    0x11EC: ("X25519MLKEM768", "X25519MLKEM768"),
    0x11ED: ("SecP384r1MLKEM1024", "SECP384R1MLKEM1024"),
    0x6399: ("X25519Kyber768Draft00", "X25519KYBER768"),
}
TLS_PQ_GROUPS = (0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202)


def classify_tls_group(name: str) -> str:
    n = name.lower().replace("_", "")
    for _code, (gname, alg) in TLS_GROUPS.items():
        if gname.lower() == n:
            return alg
    if n in ("prime256v1", "p-256", "p-384", "p-521"):
        return "ECDH"
    hit = lookup(name)
    return hit.id if hit else "UNKNOWN"


JWT_ALGS = {
    "RS256": "RSA", "RS384": "RSA", "RS512": "RSA",
    "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
    "ES256": "ECDSA", "ES384": "ECDSA", "ES512": "ECDSA", "ES256K": "ECDSA",
    "EDDSA": "ED25519",
    "ML-DSA-44": "ML-DSA", "ML-DSA-65": "ML-DSA", "ML-DSA-87": "ML-DSA",
    # Key-management algorithms (JWE)
    "RSA1_5": "RSA", "RSA-OAEP": "RSA", "RSA-OAEP-256": "RSA",
    "ECDH-ES": "ECDH", "ECDH-ES+A128KW": "ECDH", "ECDH-ES+A256KW": "ECDH",
}


def classify_jwt_alg(alg: str) -> Optional[str]:
    """Algorithm id for a JOSE ``alg`` value; None for symmetric HMAC/none."""
    return JWT_ALGS.get(alg.upper())


# OpenPGP public-key algorithm ids (RFC 9580 + draft-ietf-openpgp-pqc).
OPENPGP_ALGS = {
    1: ("RSA", "RSA"), 2: ("RSA encrypt-only", "RSA"), 3: ("RSA sign-only", "RSA"),
    16: ("ElGamal", "ELGAMAL"), 17: ("DSA", "DSA"), 18: ("ECDH", "ECDH"),
    19: ("ECDSA", "ECDSA"), 22: ("EdDSA (legacy)", "ED25519"),
    25: ("X25519", "X25519"), 26: ("X448", "X448"),
    27: ("Ed25519", "ED25519"), 28: ("Ed448", "ED448"),
    30: ("ML-DSA-65 + Ed25519", "COMPOSITE-SIG"), 31: ("ML-DSA-87 + Ed448", "COMPOSITE-SIG"),
    32: ("SLH-DSA-SHAKE-128s", "SLH-DSA"), 33: ("SLH-DSA-SHAKE-128f", "SLH-DSA"),
    34: ("SLH-DSA-SHAKE-256s", "SLH-DSA"),
    35: ("ML-KEM-768 + X25519", "HYBRID-KEM"), 36: ("ML-KEM-1024 + X448", "HYBRID-KEM"),
}
OPENPGP_HASHES = {1: "MD5", 2: "SHA1", 3: "RIPEMD160", 8: "SHA256", 9: "SHA384",
                  10: "SHA512", 11: "SHA224", 12: "SHA3-256", 14: "SHA3-512"}
