import base64
import io
import json
import struct
import zipfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs7

from qguard.models import Severity, Usage
from qguard.scanners.artifacts import is_artifact, scan_artifact, scan_openpgp

from conftest import make_cert, pem

RSA_KEY = rsa.generate_private_key(65537, 2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())


def test_certificate_severity_follows_expiry():
    short = scan_artifact("a.crt", pem(make_cert(RSA_KEY, days=90)))[0]
    mid = scan_artifact("b.crt", pem(make_cert(EC_KEY, days=365 * 6)))[0]
    long_ = scan_artifact("c.crt", pem(make_cert(EC_KEY, days=365 * 12)))[0]
    assert (short.severity, mid.severity, long_.severity) == \
        (Severity.LOW, Severity.MEDIUM, Severity.HIGH)
    assert short.metadata["key_algorithm"] == "RSA-2048" and "2035" in long_.message
    ca = scan_artifact("ca.crt", pem(make_cert(RSA_KEY, days=90, ca=True)))[0]
    assert ca.severity == Severity.MEDIUM and ca.metadata["is_ca"]


def test_der_certificate_and_weak_key():
    der = make_cert(EC_KEY).public_bytes(serialization.Encoding.DER)
    assert scan_artifact("x.cer", der)[0].rule_id == "QS-CERT-KEY"
    weak = rsa.generate_private_key(65537, 1024)
    f = scan_artifact("w.crt", pem(make_cert(weak)))[0]
    assert f.rule_id == "QS-CERT-KEY-WEAK" and f.severity == Severity.CRITICAL


def test_ml_dsa_certificate_is_positive():
    from cryptography.hazmat.primitives.asymmetric import mldsa
    try:
        key = mldsa.MLDSA65PrivateKey.generate()
        cert = make_cert(key, digest=None)
    except Exception:
        import pytest
        pytest.skip("this cryptography build cannot issue ML-DSA certificates")
    f = scan_artifact("pq.crt", pem(cert))[0]
    assert f.is_positive and f.metadata["key_algorithm"] == "ML-DSA-65"


def test_private_keys_never_echoed():
    raw = RSA_KEY.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    f = scan_artifact("k.key", raw)[0]
    assert f.title == "Private key: RSA-2048" and f.snippet == ""
    enc = RSA_KEY.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.BestAvailableEncryption(b"pw"))
    f = scan_artifact("e.key", enc)[0]  # encrypted: algorithm from the PEM label
    assert f.algorithm == "RSA" and f.confidence == "medium"


def test_openssh_keys():
    ed = ed25519.Ed25519PrivateKey.generate()
    priv = ed.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                            serialization.NoEncryption())
    assert scan_artifact("id_ed25519", priv)[0].title == "OpenSSH private key: ssh-ed25519"
    pub = RSA_KEY.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                            serialization.PublicFormat.OpenSSH)
    f = scan_artifact("authorized_keys", pub + b" me@host\n")[0]
    assert f.title == "Authorized SSH key: ssh-rsa (2048-bit)" and f.line == 1


def _sshsig(pub_blob):
    s = lambda b: struct.pack(">I", len(b)) + b
    body = b"SSHSIG" + struct.pack(">I", 1) + s(pub_blob) + s(b"git") + s(b"") + s(b"sha512") \
        + s(b"sig")
    return b"-----BEGIN SSH SIGNATURE-----\n" + base64.encodebytes(body) + \
        b"-----END SSH SIGNATURE-----\n"


def test_ssh_signature_git_signing():
    s = lambda b: struct.pack(">I", len(b)) + b
    blob = s(b"ssh-ed25519") + s(b"\x01" * 32)
    f = scan_artifact("commit.sig", _sshsig(blob))[0]
    assert f.usage == Usage.CODE_SIGNING and f.metadata["namespace"] == "git"


def _pgp_packet(tag, body):
    return bytes([0xC0 | tag, len(body)]) + body


def test_openpgp_packets():
    v4_key = bytes([4]) + b"\0\0\0\0" + bytes([1]) + struct.pack(">H", 1024) + b"\x80" * 128
    sig_ed = bytes([4, 0x00, 22, 8]) + b"\0" * 8
    sig_rsa_sha1 = bytes([4, 0x00, 1, 2]) + b"\0" * 8
    certification = bytes([4, 0x13, 1, 8]) + b"\0" * 8  # not a document signature
    pq_key = bytes([6]) + b"\0\0\0\0" + bytes([30]) + b"\0" * 8
    data = b"".join(_pgp_packet(t, b) for t, b in
                    ((6, v4_key), (2, certification), (2, sig_ed), (2, sig_rsa_sha1),
                     (6, pq_key)))
    found = scan_openpgp(data, "x.gpg")
    titles = [f.title for f in found]
    assert "OpenPGP key: RSA-1024" in titles and found[0].severity == Severity.CRITICAL
    assert "OpenPGP signature: EdDSA (legacy)" in titles
    assert "OpenPGP signature uses SHA1" in titles
    assert sum("signature:" in t for t in titles) == 2  # the certification is skipped
    assert any(f.is_positive and "ML-DSA-65" in f.title for f in found)
    armored = b"-----BEGIN PGP SIGNATURE-----\n\n" + base64.encodebytes(
        _pgp_packet(2, sig_ed)) + b"=abcd\n-----END PGP SIGNATURE-----\n"
    assert scan_artifact("r.asc", armored)[0].usage == Usage.CODE_SIGNING


def _pkcs7_der():
    cert = make_cert(RSA_KEY, cn="Code Signer", days=400)
    return (pkcs7.PKCS7SignatureBuilder().set_data(b"payload")
            .add_signer(cert, RSA_KEY, hashes.SHA256())
            .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature]))


def test_signed_jar():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        zf.writestr("META-INF/CERT.RSA", _pkcs7_der())
    f = scan_artifact("app.jar", buf.getvalue())[0]
    assert f.usage == Usage.CODE_SIGNING and "Code Signer" in f.title
    assert f.target == "app.jar!META-INF/CERT.RSA" and f.severity == Severity.MEDIUM


def test_authenticode_pe():
    p7 = _pkcs7_der()
    wincert = struct.pack("<IHH", 8 + len(p7), 0x0200, 2) + p7
    pe_off = 0x80
    header = bytearray(pe_off + 24 + 240)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, pe_off)
    header[pe_off:pe_off + 4] = b"PE\0\0"
    struct.pack_into("<H", header, pe_off + 24, 0x20B)  # PE32+
    struct.pack_into("<II", header, pe_off + 24 + 112 + 8 * 4, len(header), len(wincert))
    f = scan_artifact("setup.exe", bytes(header) + wincert)[0]
    assert "Authenticode" in f.title and f.usage == Usage.CODE_SIGNING
    assert scan_artifact("plain.exe", bytes(header[:pe_off + 24 + 240])) == []


def test_sigstore_bundle_and_minisign():
    der = make_cert(EC_KEY, cn="sigstore").public_bytes(serialization.Encoding.DER)
    bundle = {"verificationMaterial": {"certificate": {"rawBytes": base64.b64encode(der).decode()}},
              "messageSignature": {"signature": "AAAA"}}
    f = scan_artifact("a.sigstore.json", json.dumps(bundle).encode())[0]
    assert "Sigstore" in f.title and f.algorithm == "ECDSA"
    f = scan_artifact("a.minisig", b"untrusted comment: sig\nRUQ=\n")[0]
    assert f.algorithm == "Ed25519" and f.usage == Usage.CODE_SIGNING


def test_garbage_is_harmless():
    for name in ("x.pem", "x.der", "x.sig", "x.exe", "x.jar", "x.sigstore.json", "x.asc"):
        for blob in (b"", b"\x00" * 64, b"MZ" + b"\xff" * 80, b"PK\x03\x04junk",
                     b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n",
                     b"-----BEGIN PGP SIGNATURE-----\n\n!!!\n-----END PGP SIGNATURE-----\n",
                     b"\xc2\xff\xff\xff\xff\xff"):
            assert isinstance(scan_artifact(name, blob), list)
    assert is_artifact("ssh_host_ed25519_key.pub") and not is_artifact("main.py")
