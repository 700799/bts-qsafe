from qguard.models import Severity, Status, Usage
from qguard.scanners.deps import scan_manifest
from qguard.scanners.patterns import analyze_jwt, scan_patterns
from qguard.scanners.python_ast import scan_python

PY = '''
import hashlib
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519 as xk
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives import hashes
import oqs

k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
big = rsa.generate_private_key(65537, 4096)
sig = key.sign(data, ec.ECDSA(hashes.SHA256()))
d = hashlib.md5(b"x")
t = jwt.encode({}, k, algorithm="RS256")
s = xk.X25519PrivateKey.generate()
pq = mlkem.MLKEM768PrivateKey.generate()
old = oqs.KeyEncapsulation("Kyber768")
new = oqs.Signature("ML-DSA-65")
'''


def by_line(findings):
    out = {}
    for f in findings:
        out.setdefault(f.line, []).append(f)
    return out


def test_python_resolves_imports_and_classifies():
    lines = by_line(scan_python("a.py", PY))
    weak = [f for f in lines[9] if f.algorithm.startswith("RSA (<")]
    assert weak and weak[0].severity == Severity.CRITICAL
    assert all(not f.algorithm.startswith("RSA (<") for f in lines[10])  # 4096-bit is not weak
    assert any(f.usage == Usage.SIGNATURE and f.algorithm == "ECDSA" for f in lines[11])
    assert lines[12][0].algorithm == "MD5"
    assert any(f.metadata.get("jose_alg") == "RS256" for f in lines[13])
    x = lines[14][0]
    assert x.algorithm == "X25519" and x.severity == Severity.HIGH  # harvest-now-decrypt-later
    assert lines[15][0].status == Status.SAFE and lines[15][0].severity == Severity.INFO
    assert any(f.status == Status.LEGACY_PQC for f in lines[16])
    assert any(f.algorithm.startswith("ML-DSA") for f in lines[17])


def test_python_ignores_unrelated_names_and_shadowing():
    src = "rsa = load()\nrsa.generate_private_key()\nimport rsa_utils\nec = 3\n"
    assert scan_python("b.py", src) == []
    shadow = "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa = None\nrsa.x()\n"
    assert {f.line for f in scan_python("c.py", shadow)} == {1}


def test_python_syntax_error_is_not_fatal():
    assert scan_python("bad.py", "def (:\n") == []


def test_javascript_rules():
    js = '''const k = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});
const e = crypto.createECDH('prime256v1');
const h = crypto.createHash('md5');
const o = { algorithm: 'ES256' };
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
const p = crypto.generateKeyPairSync('ml-kem-768');'''
    lines = by_line(scan_patterns("s.js", js, ".js"))
    assert lines[1][0].algorithm == "RSA"
    assert lines[2][0].algorithm == "ECDH" and lines[2][0].severity == Severity.HIGH
    assert lines[3][0].algorithm == "MD5"
    assert lines[4][0].algorithm == "ECDSA"
    assert lines[5][0].is_positive and lines[6][0].is_positive


def test_jvm_go_and_cli_rules():
    java = 'KeyPairGenerator.getInstance("EC");\nSignature.getInstance("SHA256withRSA");\n' \
           'Cipher.getInstance("DESede/CBC/PKCS5Padding");\nKEM.getInstance("ML-KEM-768");'
    algs = [f.algorithm for f in scan_patterns("A.java", java, ".java")]
    assert "Elliptic-curve cryptography" in algs and "RSA" in algs and "Triple DES" in algs
    assert any(a.startswith("ML-KEM") for a in algs)

    go = 'import (\n"crypto/ecdsa"\n"crypto/mlkem"\n)\nvar v = tls.VersionTLS10\nvar g = tls.X25519MLKEM768'
    found = scan_patterns("m.go", go, ".go")
    assert {"ECDSA", "ML-KEM (FIPS 203)", "TLS 1.0 / 1.1 / SSLv3", "X25519MLKEM768"} <= \
        {f.algorithm for f in found}

    sh = "openssl req -x509 -newkey rsa:2048 -nodes\nssh-keygen -t ed25519 -f k\nopenssl genpkey -algorithm ML-DSA-65"
    found = scan_patterns("Dockerfile", sh, "")
    assert [f.algorithm for f in found] == ["RSA", "Ed25519", "ML-DSA (FIPS 204)"]


def test_embedded_keys_and_language_scoping():
    text = "-----BEGIN RSA PRIVATE KEY-----\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBvG8mZ0\n"
    found = scan_patterns("notes.yaml", text, ".yaml")
    assert {f.rule_id for f in found} == {"QS-KEY-PEM", "QS-KEY-SSH"}
    # a JS-only rule must not fire in a Go file
    assert scan_patterns("x.go", "createECDH('p256')", ".go") == []


def _jwt(header):
    import base64
    import json
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc(header)}.{enc({'sub': 'someone'})}.c2lnbmF0dXJl"


def test_jwt_analysis():
    f = analyze_jwt(_jwt({"alg": "ES256", "typ": "JWT"}))[0]
    assert f.algorithm == "ECDSA" and f.usage == Usage.SIGNATURE
    assert analyze_jwt(_jwt({"alg": "HS256"})) == []  # symmetric: not a quantum concern
    assert analyze_jwt(_jwt({"alg": "ML-DSA-65"}))[0].is_positive
    assert analyze_jwt("not-a-token") == []
    embedded = scan_patterns("c.json", f'{{"token": "{_jwt({"alg": "RS256"})}"}}', ".json")
    assert embedded and embedded[0].rule_id == "QS-JWT" and len(embedded[0].snippet) < 40


def test_dependency_manifests():
    req = "cryptography<45\npycryptodome==3.20\nliboqs-python\nrequests\n# rsa\n"
    found = {f.metadata["package"]: f for f in scan_manifest("requirements.txt", req)}
    assert found["cryptography"].rule_id == "QS-DEP-CRYPTOGRAPHY-OLD"
    assert found["pycryptodome"].severity == Severity.INFO
    assert found["liboqs-python"].is_positive
    assert "requests" not in found and "rsa" not in found

    ok = scan_manifest("requirements.txt", "cryptography>=48\n")
    assert ok[0].is_positive

    pkg = '{"dependencies": {"node-rsa": "^1.1", "@noble/post-quantum": "^0.4"}}'
    found = {f.metadata["package"]: f for f in scan_manifest("package.json", pkg)}
    assert not found["node-rsa"].is_positive and found["@noble/post-quantum"].is_positive

    toml = '[project]\ndependencies = ["PyJWT>=2", "pqcrypto"]\n'
    assert {f.metadata["package"] for f in scan_manifest("pyproject.toml", toml)} == \
        {"PyJWT", "pqcrypto"}
