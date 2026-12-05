"""Post-quantum backends behind one small interface.

* ``pyca``: pyca/cryptography >= 48 (ML-KEM-768/1024, ML-DSA-44/65/87). No extra
  install; secret keys are the FIPS 203/204 *seeds* (64 / 32 bytes).
* ``oqs``: liboqs-python (Open Quantum Safe). Every mechanism liboqs enables:
  ML-KEM, ML-DSA, SLH-DSA, Falcon, HQC, FrodoKEM, Classic McEliece, ...
  Secret keys are liboqs' expanded encodings.

Public keys, ciphertexts and signatures are interoperable between backends;
secret-key encodings are not, so decapsulate/sign with the backend that made
the key.
"""

from __future__ import annotations

import importlib.util
from typing import Optional


class BackendUnavailable(RuntimeError):
    """The requested backend, or an algorithm on it, cannot be used here."""


class PycaBackend:
    name = "pyca"

    _KEMS = {"ML-KEM-768": "MLKEM768", "ML-KEM-1024": "MLKEM1024"}
    _SIGS = {"ML-DSA-44": "MLDSA44", "ML-DSA-65": "MLDSA65", "ML-DSA-87": "MLDSA87"}

    def __init__(self) -> None:
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
        except ImportError as exc:  # cryptography < 48
            raise BackendUnavailable(
                "pyca backend needs cryptography>=48 (pip install -U cryptography)") from exc
        self._mlkem, self._mldsa = mlkem, mldsa

    # -- discovery ---------------------------------------------------------------
    def kem_algorithms(self) -> list[str]:
        return [a for a in self._KEMS if self._usable(self._mlkem, self._KEMS[a])]

    def sig_algorithms(self) -> list[str]:
        return [a for a in self._SIGS if self._usable(self._mldsa, self._SIGS[a])]

    @staticmethod
    def _usable(module, stem: str) -> bool:
        cls = getattr(module, stem + "PrivateKey", None)
        if cls is None:
            return False
        try:
            cls.generate()
            return True
        except Exception:  # UnsupportedAlgorithm on OpenSSL < 3.5 builds
            return False

    def _cls(self, module, table: dict, alg: str, kind: str):
        if alg not in table:
            raise BackendUnavailable(f"pyca backend has no {alg}")
        return (getattr(module, table[alg] + "PrivateKey"),
                getattr(module, table[alg] + "PublicKey"))

    # -- KEM ---------------------------------------------------------------------
    def kem_keygen(self, alg: str, seed: Optional[bytes] = None) -> tuple[bytes, bytes]:
        priv_cls, _ = self._cls(self._mlkem, self._KEMS, alg, "KEM")
        try:
            priv = priv_cls.from_seed_bytes(seed) if seed is not None else priv_cls.generate()
        except Exception as exc:
            raise BackendUnavailable(f"{alg} is not available in this cryptography build: {exc}") from exc
        return priv.public_key().public_bytes_raw(), priv.private_bytes_raw()

    def kem_encaps(self, alg: str, public_key: bytes) -> tuple[bytes, bytes]:
        _, pub_cls = self._cls(self._mlkem, self._KEMS, alg, "KEM")
        shared, ciphertext = pub_cls.from_public_bytes(public_key).encapsulate()
        return ciphertext, shared

    def kem_decaps(self, alg: str, secret_key: bytes, ciphertext: bytes) -> bytes:
        priv_cls, _ = self._cls(self._mlkem, self._KEMS, alg, "KEM")
        if len(secret_key) != 64:
            raise ValueError(
                f"pyca {alg} secret keys are 64-byte seeds; got {len(secret_key)} bytes "
                "(a key made by the oqs backend must be used with backend='oqs')")
        return priv_cls.from_seed_bytes(secret_key).decapsulate(ciphertext)

    # -- signatures ----------------------------------------------------------------
    def sig_keygen(self, alg: str) -> tuple[bytes, bytes]:
        priv_cls, _ = self._cls(self._mldsa, self._SIGS, alg, "signature")
        try:
            priv = priv_cls.generate()
        except Exception as exc:
            raise BackendUnavailable(f"{alg} is not available in this cryptography build: {exc}") from exc
        return priv.public_key().public_bytes_raw(), priv.private_bytes_raw()

    def sig_sign(self, alg: str, secret_key: bytes, message: bytes) -> bytes:
        priv_cls, _ = self._cls(self._mldsa, self._SIGS, alg, "signature")
        if len(secret_key) != 32:
            raise ValueError(
                f"pyca {alg} secret keys are 32-byte seeds; got {len(secret_key)} bytes "
                "(a key made by the oqs backend must be used with backend='oqs')")
        return priv_cls.from_seed_bytes(secret_key).sign(message)

    def sig_verify(self, alg: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        _, pub_cls = self._cls(self._mldsa, self._SIGS, alg, "signature")
        try:
            pub_cls.from_public_bytes(public_key).verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False


class OqsBackend:
    name = "oqs"

    def __init__(self) -> None:
        if importlib.util.find_spec("oqs") is None:
            raise BackendUnavailable(
                "oqs backend needs liboqs-python: pip install 'qguard[oqs]'")
        try:
            import oqs  # builds liboqs on first import if it is not installed
        except Exception as exc:  # pragma: no cover - depends on the host toolchain
            raise BackendUnavailable(f"liboqs could not be loaded: {exc}") from exc
        self._oqs = oqs

    def kem_algorithms(self) -> list[str]:
        return list(self._oqs.get_enabled_kem_mechanisms())

    def sig_algorithms(self) -> list[str]:
        return list(self._oqs.get_enabled_sig_mechanisms())

    def _check(self, alg: str, pool: list[str]) -> None:
        if alg not in pool:
            raise BackendUnavailable(f"liboqs has no enabled mechanism named {alg!r}")

    def kem_keygen(self, alg: str, seed: Optional[bytes] = None) -> tuple[bytes, bytes]:
        self._check(alg, self.kem_algorithms())
        with self._oqs.KeyEncapsulation(alg) as kem:
            pk = kem.generate_keypair_seed(seed) if seed is not None else kem.generate_keypair()
            return bytes(pk), bytes(kem.export_secret_key())

    def kem_encaps(self, alg: str, public_key: bytes) -> tuple[bytes, bytes]:
        self._check(alg, self.kem_algorithms())
        with self._oqs.KeyEncapsulation(alg) as kem:
            ciphertext, shared = kem.encap_secret(public_key)
            return bytes(ciphertext), bytes(shared)

    def kem_decaps(self, alg: str, secret_key: bytes, ciphertext: bytes) -> bytes:
        self._check(alg, self.kem_algorithms())
        with self._oqs.KeyEncapsulation(alg, secret_key) as kem:
            return bytes(kem.decap_secret(ciphertext))

    def sig_keygen(self, alg: str) -> tuple[bytes, bytes]:
        self._check(alg, self.sig_algorithms())
        with self._oqs.Signature(alg) as sig:
            pk = sig.generate_keypair()
            return bytes(pk), bytes(sig.export_secret_key())

    def sig_sign(self, alg: str, secret_key: bytes, message: bytes) -> bytes:
        self._check(alg, self.sig_algorithms())
        with self._oqs.Signature(alg, secret_key) as sig:
            return bytes(sig.sign(message))

    def sig_verify(self, alg: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
        self._check(alg, self.sig_algorithms())
        with self._oqs.Signature(alg) as sig:
            try:
                return bool(sig.verify(message, signature, public_key))
            except Exception:
                return False


_CACHE: dict[str, object] = {}
_PYCA_ALGS = set(PycaBackend._KEMS) | set(PycaBackend._SIGS)


def get_backend(name: str):
    """Instantiate (and cache) a backend by name: ``pyca`` or ``oqs``."""
    if name not in ("pyca", "oqs"):
        raise ValueError(f"unknown backend {name!r}; choose 'auto', 'pyca' or 'oqs'")
    if name not in _CACHE:
        _CACHE[name] = PycaBackend() if name == "pyca" else OqsBackend()
    return _CACHE[name]


def select_backend(algorithm: str, backend: str = "auto", kind: str = "kem"):
    """Pick the backend for an algorithm.

    ``auto`` prefers pyca/cryptography for the algorithms it implements (no
    native build step) and falls back to liboqs for everything else.
    """
    if backend != "auto":
        return get_backend(backend)
    if algorithm in _PYCA_ALGS:
        try:
            pyca = get_backend("pyca")
            pool = pyca.kem_algorithms() if kind == "kem" else pyca.sig_algorithms()
            if algorithm in pool:
                return pyca
        except BackendUnavailable:
            pass
    try:
        return get_backend("oqs")
    except BackendUnavailable as exc:
        raise BackendUnavailable(
            f"No backend provides {algorithm}. Install liboqs-python "
            f"(pip install 'qguard[oqs]'). Detail: {exc}") from exc


def available_backends() -> dict[str, dict]:
    """Which backends work here, and what they offer. Never triggers a liboqs build."""
    info: dict[str, dict] = {}
    try:
        pyca = get_backend("pyca")
        info["pyca"] = {"available": True, "kems": pyca.kem_algorithms(),
                        "signatures": pyca.sig_algorithms()}
    except BackendUnavailable as exc:
        info["pyca"] = {"available": False, "reason": str(exc)}
    if importlib.util.find_spec("oqs") is None:
        info["oqs"] = {"available": False,
                       "reason": "liboqs-python not installed (pip install 'qguard[oqs]')"}
    else:
        info["oqs"] = {"available": True, "installed": True,
                       "note": "mechanism list is read when the backend is first used"}
    return info
