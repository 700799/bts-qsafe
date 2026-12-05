"""Python source scanner.

Parses the file with :mod:`ast`, resolves imported names to their fully
qualified form and matches them against known cryptographic APIs. Because
names are resolved through the import table, a local variable that happens to
be called ``rsa`` is not reported, while ``from x.asymmetric import rsa as r``
followed by ``r.generate_private_key(...)`` is.
"""

from __future__ import annotations

import ast
from typing import Iterator, Optional

from ..algorithms import classify_jwt_alg, lookup, make_finding
from ..models import Finding, Usage

SCANNER = "python"

U = Usage
_PYCA = "cryptography.hazmat.primitives.asymmetric."
_PYCA_CIPH = "cryptography.hazmat.primitives.ciphers.algorithms."
_PYCA_DECREPIT = "cryptography.hazmat.decrepit.ciphers.algorithms."

# dotted prefix -> (algorithm id, usage)
RULES: dict[str, tuple[str, Usage]] = {
    _PYCA + "rsa": ("RSA", U.UNKNOWN),
    _PYCA + "padding.OAEP": ("RSA", U.ENCRYPTION),
    _PYCA + "padding.PSS": ("RSA", U.SIGNATURE),
    _PYCA + "ec": ("ECC", U.UNKNOWN),
    _PYCA + "ec.ECDH": ("ECDH", U.KEY_EXCHANGE),
    _PYCA + "ec.ECDSA": ("ECDSA", U.SIGNATURE),
    _PYCA + "dsa": ("DSA", U.SIGNATURE),
    _PYCA + "dh": ("DH", U.KEY_EXCHANGE),
    _PYCA + "ed25519": ("ED25519", U.SIGNATURE),
    _PYCA + "ed448": ("ED448", U.SIGNATURE),
    _PYCA + "x25519": ("X25519", U.KEY_EXCHANGE),
    _PYCA + "x448": ("X448", U.KEY_EXCHANGE),
    _PYCA + "mlkem": ("ML-KEM", U.KEY_EXCHANGE),
    _PYCA + "mldsa": ("ML-DSA", U.SIGNATURE),
    "cryptography.hazmat.primitives.hashes.MD5": ("MD5", U.HASH),
    "cryptography.hazmat.primitives.hashes.SHA1": ("SHA1", U.HASH),
    _PYCA_CIPH + "TripleDES": ("3DES", U.SYMMETRIC),
    _PYCA_CIPH + "ARC4": ("RC4", U.SYMMETRIC),
    _PYCA_CIPH + "Blowfish": ("BLOWFISH", U.SYMMETRIC),
    _PYCA_DECREPIT + "TripleDES": ("3DES", U.SYMMETRIC),
    _PYCA_DECREPIT + "ARC4": ("RC4", U.SYMMETRIC),
    _PYCA_DECREPIT + "Blowfish": ("BLOWFISH", U.SYMMETRIC),
    "hashlib.md5": ("MD5", U.HASH),
    "hashlib.sha1": ("SHA1", U.HASH),
    "ssl.PROTOCOL_SSLv3": ("TLS-OLD", U.PROTOCOL),
    "ssl.PROTOCOL_TLSv1": ("TLS-OLD", U.PROTOCOL),
    "ssl.PROTOCOL_TLSv1_1": ("TLS-OLD", U.PROTOCOL),
    "ssl.TLSVersion.SSLv3": ("TLS-OLD", U.PROTOCOL),
    "ssl.TLSVersion.TLSv1": ("TLS-OLD", U.PROTOCOL),
    "ssl.TLSVersion.TLSv1_1": ("TLS-OLD", U.PROTOCOL),
    # python-rsa, ecdsa, PyNaCl, paramiko, pyOpenSSL, M2Crypto, tinyec
    "rsa": ("RSA", U.UNKNOWN),
    "ecdsa": ("ECDSA", U.SIGNATURE),
    "nacl.public": ("X25519", U.ENCRYPTION),
    "nacl.signing": ("ED25519", U.SIGNATURE),
    "nacl.bindings.crypto_box": ("X25519", U.ENCRYPTION),
    "nacl.bindings.crypto_kx": ("X25519", U.KEY_EXCHANGE),
    "nacl.bindings.crypto_sign": ("ED25519", U.SIGNATURE),
    "paramiko.RSAKey": ("RSA", U.SIGNATURE),
    "paramiko.rsakey": ("RSA", U.SIGNATURE),
    "paramiko.DSSKey": ("DSA", U.SIGNATURE),
    "paramiko.dsskey": ("DSA", U.SIGNATURE),
    "paramiko.ECDSAKey": ("ECDSA", U.SIGNATURE),
    "paramiko.ecdsakey": ("ECDSA", U.SIGNATURE),
    "paramiko.Ed25519Key": ("ED25519", U.SIGNATURE),
    "paramiko.ed25519key": ("ED25519", U.SIGNATURE),
    "OpenSSL.crypto.TYPE_RSA": ("RSA", U.UNKNOWN),
    "OpenSSL.crypto.TYPE_DSA": ("DSA", U.SIGNATURE),
    "OpenSSL.crypto.TYPE_EC": ("ECC", U.UNKNOWN),
    "OpenSSL.crypto.TYPE_DH": ("DH", U.KEY_EXCHANGE),
    "M2Crypto.RSA": ("RSA", U.UNKNOWN),
    "M2Crypto.DSA": ("DSA", U.SIGNATURE),
    "M2Crypto.EC": ("ECC", U.UNKNOWN),
    "M2Crypto.DH": ("DH", U.KEY_EXCHANGE),
    "tinyec": ("ECC", U.UNKNOWN),
    # post-quantum libraries
    "oqs": ("PQC-LIB", U.LIBRARY),
    "pqcrypto": ("PQC-LIB", U.LIBRARY),
    "kyber_py.ml_kem": ("ML-KEM", U.KEY_EXCHANGE),
    "kyber_py.kyber": ("KYBER", U.KEY_EXCHANGE),
    "dilithium_py.ml_dsa": ("ML-DSA", U.SIGNATURE),
    "dilithium_py.dilithium": ("DILITHIUM", U.SIGNATURE),
    "qguard.wrap": ("PQC-LIB", U.LIBRARY),
    "qguard.wrap.HybridKEM": ("XWING", U.KEY_EXCHANGE),
    "qguard.wrap.seal": ("XWING", U.ENCRYPTION),
    "qguard.wrap.HybridSignature": ("COMPOSITE-SIG", U.SIGNATURE),
}

# PyCryptodome is importable as both ``Crypto`` and ``Cryptodome``.
for _root in ("Crypto", "Cryptodome"):
    RULES.update({
        f"{_root}.PublicKey.RSA": ("RSA", U.UNKNOWN),
        f"{_root}.PublicKey.ECC": ("ECC", U.UNKNOWN),
        f"{_root}.PublicKey.DSA": ("DSA", U.SIGNATURE),
        f"{_root}.PublicKey.ElGamal": ("ELGAMAL", U.ENCRYPTION),
        f"{_root}.Cipher.PKCS1_OAEP": ("RSA", U.ENCRYPTION),
        f"{_root}.Cipher.PKCS1_v1_5": ("RSA", U.ENCRYPTION),
        f"{_root}.Signature.pkcs1_15": ("RSA", U.SIGNATURE),
        f"{_root}.Signature.pss": ("RSA", U.SIGNATURE),
        f"{_root}.Signature.DSS": ("ECDSA", U.SIGNATURE),
        f"{_root}.Signature.eddsa": ("ED25519", U.SIGNATURE),
        f"{_root}.Protocol.DH": ("ECDH", U.KEY_EXCHANGE),
        f"{_root}.Cipher.DES": ("DES", U.SYMMETRIC),
        f"{_root}.Cipher.DES3": ("3DES", U.SYMMETRIC),
        f"{_root}.Cipher.ARC4": ("RC4", U.SYMMETRIC),
        f"{_root}.Cipher.Blowfish": ("BLOWFISH", U.SYMMETRIC),
        f"{_root}.Hash.MD5": ("MD5", U.HASH),
        f"{_root}.Hash.SHA1": ("SHA1", U.HASH),
    })

_JWT_KEYWORDS = {"algorithm", "algorithms", "alg"}
_RSA_KEYGEN = {
    _PYCA + "rsa.generate_private_key",
    "Crypto.PublicKey.RSA.generate",
    "Cryptodome.PublicKey.RSA.generate",
    "rsa.newkeys",
}
_OQS_CTORS = {"oqs.KeyEncapsulation": U.KEY_EXCHANGE, "oqs.Signature": U.SIGNATURE,
              "oqs.StatefulSignature": U.SIGNATURE}


def _match(dotted: str) -> Optional[tuple[str, tuple[str, Usage]]]:
    """Longest rule prefix matching a dotted name."""
    parts = dotted.split(".")
    for n in range(len(parts), 0, -1):
        prefix = ".".join(parts[:n])
        if prefix in RULES:
            return prefix, RULES[prefix]
    return None


def _pqcrypto_alg(dotted: str) -> Optional[str]:
    """pqcrypto.kem.ml_kem_768 -> ML-KEM, pqcrypto.sign.sphincs_... -> SPHINCS+."""
    for part in dotted.split(".")[1:]:
        hit = lookup(part.replace("_", "-"))
        if hit:
            return hit.id
        for prefix in ("sphincs", "falcon", "hqc", "mceliece", "ml-kem", "ml-dsa", "kyber",
                       "dilithium"):
            if part.replace("_", "-").startswith(prefix):
                hit = lookup(prefix)
                if hit:
                    return hit.id
    return None


class _Visitor:
    def __init__(self, path: str, lines: list[str]):
        self.path = path
        self.lines = lines
        self.aliases: dict[str, str] = {}
        self.findings: list[Finding] = []
        self._seen: set[tuple] = set()

    # -- reporting -------------------------------------------------------------
    def report(self, node: ast.AST, alg: str, usage: Usage, detail: str, **kw) -> None:
        line = getattr(node, "lineno", 0)
        key = (alg, line)
        if key in self._seen:
            return
        self._seen.add(key)
        snippet = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        self.findings.append(make_finding(
            alg, usage, rule_id=f"QS-PY-{alg}", target=self.path, line=line,
            column=getattr(node, "col_offset", 0) + 1, snippet=snippet, detail=detail,
            scanner=SCANNER, **kw))

    def report_dotted(self, node: ast.AST, dotted: str) -> bool:
        hit = _match(dotted)
        if not hit:
            return False
        _prefix, (alg, usage) = hit
        if dotted.split(".")[0] == "pqcrypto":
            specific = _pqcrypto_alg(dotted)
            if specific:
                alg = specific
                usage = U.KEY_EXCHANGE if ".kem" in dotted else U.SIGNATURE
        self.report(node, alg, usage, f"`{dotted}` referenced.")
        return True

    # -- name resolution ---------------------------------------------------------
    def resolve(self, node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id)
        if isinstance(node, ast.Attribute):
            base = self.resolve(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    # -- traversal -----------------------------------------------------------------
    def visit(self, node: ast.AST) -> None:
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    self.aliases[a.asname] = a.name
                else:
                    self.aliases[a.name.split(".")[0]] = a.name.split(".")[0]
                self.report_dotted(node, a.name)
            return
        if isinstance(node, ast.ImportFrom):
            if node.module and not node.level:
                for a in node.names:
                    full = f"{node.module}.{a.name}"
                    self.aliases[a.asname or a.name] = full
                    self.report_dotted(node, full)
            return
        if isinstance(node, ast.Call):
            self.visit_call(node)
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            # Rebinding an imported name (``rsa = ...``) shadows the import.
            self.aliases.pop(node.id, None)
            return
        if isinstance(node, (ast.Attribute, ast.Name)):
            dotted = self.resolve(node)
            if dotted:
                self.report_dotted(node, dotted)
                return  # do not descend into the parts of a resolved chain
        for child in ast.iter_child_nodes(node):
            self.visit(child)

    def visit_call(self, node: ast.Call) -> None:
        dotted = self.resolve(node.func) or ""

        # RSA key generation with a small modulus
        if dotted in _RSA_KEYGEN:
            bits = None
            for kw in node.keywords:
                if kw.arg in ("key_size", "bits", "nbits") and _is_int(kw.value):
                    bits = kw.value.value
            if bits is None:
                ints = [a.value for a in node.args if _is_int(a)]
                # generate_private_key(65537, 2048): the exponent is not the size
                ints = [i for i in ints if i not in (3, 65537)]
                bits = ints[0] if ints else None
            if bits is not None and bits < 2048:
                self.report(node, "RSA-WEAK", U.KEY_MATERIAL,
                            f"{bits}-bit RSA key generated.", metadata={"key_bits": bits})
                self._seen.add(("RSA", node.lineno))  # the weak-key finding covers it

        # liboqs constructors with a literal mechanism name
        if dotted in _OQS_CTORS and node.args and _is_str(node.args[0]):
            name = node.args[0].value
            hit = lookup(name) or lookup(name.split("-")[0])
            if hit:
                self.report(node, hit.id, _OQS_CTORS[dotted], f"liboqs mechanism `{name}`.")

        # hashlib.new("md5")
        if dotted == "hashlib.new" and node.args and _is_str(node.args[0]):
            hit = lookup(node.args[0].value)
            if hit and not hit.status.is_safe:
                self.report(node, hit.id, U.HASH, f"hashlib.new({node.args[0].value!r}).")

        # JOSE / JWT algorithm names passed as keyword arguments
        for kw in node.keywords:
            if kw.arg in _JWT_KEYWORDS:
                for value in _str_values(kw.value):
                    alg = classify_jwt_alg(value)
                    if alg:
                        self.report(node, alg, U.SIGNATURE, f"JOSE algorithm `{value}`.",
                                    metadata={"jose_alg": value})


def _is_int(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and type(node.value) is int


def _is_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _str_values(node: ast.AST) -> Iterator[str]:
    if _is_str(node):
        yield node.value  # type: ignore[attr-defined]
    elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for el in node.elts:
            if _is_str(el):
                yield el.value  # type: ignore[attr-defined]


def scan_python(path: str, text: str) -> list[Finding]:
    """Scan Python source text. Returns [] if the file does not parse."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    visitor = _Visitor(path, text.splitlines())
    try:
        visitor.visit(tree)
    except RecursionError:
        pass
    return visitor.findings
