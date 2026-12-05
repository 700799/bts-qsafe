import importlib.util
import json
import pathlib
import ssl

import pytest

from qguard.wrap import (
    KEM, BackendUnavailable, DecryptionError, HybridKEM, HybridSignature, Signature,
    available_backends, open_sealed, pq_ssl_context, seal,
)

VECTORS = json.loads(
    (pathlib.Path(__file__).parent / "data" / "xwing-test-vectors.json").read_text())
HAVE_OQS = importlib.util.find_spec("oqs") is not None
BACKENDS = ["pyca"] + (["oqs"] if HAVE_OQS else [])


@pytest.mark.parametrize("backend", BACKENDS)
def test_xwing_matches_ietf_draft_vectors(backend):
    """Key derivation and decapsulation against draft-connolly-cfrg-xwing-kem vectors."""
    kem = HybridKEM(backend)
    for v in VECTORS:
        keys = kem.keygen(bytes.fromhex(v["sk"]))
        assert keys.public.hex() == v["pk"]
        assert kem.decapsulate(keys.secret, bytes.fromhex(v["ct"])).hex() == v["ss"]


@pytest.mark.parametrize("backend", BACKENDS)
def test_kem_and_signature_roundtrip(backend):
    kem = KEM("ML-KEM-768", backend)
    keys = kem.keygen()
    ct, shared = kem.encapsulate(keys.public)
    assert kem.decapsulate(keys.secret, ct) == shared and len(shared) == 32

    sig = Signature("ML-DSA-65", backend)
    keys = sig.keygen()
    s = sig.sign(keys.secret, b"message")
    assert sig.verify(keys.public, b"message", s)
    assert not sig.verify(keys.public, b"tampered", s)
    assert not sig.verify(keys.public, b"message", s[:-1] + bytes([s[-1] ^ 1]))
    assert not sig.verify(b"\x00" * 10, b"message", s)  # malformed key: False, not a crash


def test_hybrid_kem_roundtrip_and_sizes():
    kem = HybridKEM()
    keys = kem.keygen()
    assert (len(keys.public), len(keys.secret)) == (1216, 32)
    enc = kem.encapsulate(keys.public)
    assert len(enc.ciphertext) == 1120
    assert kem.decapsulate(keys.secret, enc.ciphertext) == enc.shared_secret
    other = kem.keygen()
    assert kem.decapsulate(other.secret, enc.ciphertext) != enc.shared_secret
    with pytest.raises(ValueError):
        kem.encapsulate(b"short")
    with pytest.raises(ValueError):
        kem.decapsulate(keys.secret, b"short")


def test_hybrid_signature_needs_both_halves():
    signer = HybridSignature()
    keys = signer.keygen()
    sig = signer.sign(keys.secret, b"release-1.0")
    assert signer.verify(keys.public, b"release-1.0", sig)
    assert not signer.verify(keys.public, b"release-1.1", sig)
    broken_classical = bytes([sig[0] ^ 1]) + sig[1:]
    broken_pq = sig[:-1] + bytes([sig[-1] ^ 1])
    assert not signer.verify(keys.public, b"release-1.0", broken_classical)
    assert not signer.verify(keys.public, b"release-1.0", broken_pq)
    # the ML-DSA half is domain-separated: it is not a valid plain ML-DSA signature
    assert not Signature("ML-DSA-65").verify(keys.public[32:], b"release-1.0", sig[64:])
    assert not signer.verify(b"", b"m", sig) and not signer.verify(keys.public, b"m", b"")


def test_seal_open():
    keys = HybridKEM().keygen()
    blob = seal(keys.public, b"attack at dawn", aad=b"v1")
    assert blob[:4] == b"QGD1" and b"attack" not in blob
    assert open_sealed(keys.secret, blob, aad=b"v1") == b"attack at dawn"
    assert seal(keys.public, b"") != seal(keys.public, b"")  # randomised
    for bad in (blob[:-1] + bytes([blob[-1] ^ 1]), blob[:10] + b"\x00" + blob[11:], b"QGD1",
                b"nope" + blob[4:]):
        with pytest.raises(DecryptionError):
            open_sealed(keys.secret, bad, aad=b"v1")
    with pytest.raises(DecryptionError):
        open_sealed(keys.secret, blob, aad=b"v2")
    with pytest.raises(DecryptionError):
        open_sealed(HybridKEM().keygen().secret, blob, aad=b"v1")


def test_secrets_stay_out_of_repr():
    keys = HybridKEM().keygen()
    assert keys.secret.hex() not in repr(keys) and "32 bytes" in repr(keys)
    enc = HybridKEM().encapsulate(keys.public)
    assert enc.shared_secret.hex() not in repr(enc)


def test_backend_selection_and_errors():
    info = available_backends()
    assert info["pyca"]["available"] and "ML-KEM-768" in info["pyca"]["kems"]
    with pytest.raises(ValueError):
        KEM("ML-KEM-768", backend="nope")
    if not HAVE_OQS:
        with pytest.raises(BackendUnavailable):
            KEM("HQC-3")  # only liboqs has it
    with pytest.raises(ValueError):  # an oqs-format key handed to the pyca backend
        KEM("ML-KEM-768", "pyca").decapsulate(b"\x00" * 2400, b"\x00" * 1088)


@pytest.mark.skipif(not HAVE_OQS, reason="liboqs-python not installed")
def test_backends_interoperate():
    a, b = KEM("ML-KEM-768", "pyca"), KEM("ML-KEM-768", "oqs")
    keys = a.keygen()
    ct, shared = b.encapsulate(keys.public)
    assert a.decapsulate(keys.secret, ct) == shared
    a, b = Signature("ML-DSA-65", "pyca"), Signature("ML-DSA-65", "oqs")
    keys = b.keygen()
    assert a.verify(keys.public, b"m", b.sign(keys.secret, b"m"))
    falcon = Signature("Falcon-512")
    keys = falcon.keygen()
    assert falcon.backend == "oqs" and falcon.verify(keys.public, b"m", falcon.sign(keys.secret, b"m"))


def test_pq_ssl_context():
    ctx = pq_ssl_context()
    assert isinstance(ctx, ssl.SSLContext) and ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    if not ctx.qguard_pq:
        with pytest.raises(BackendUnavailable):
            pq_ssl_context(strict=True)
