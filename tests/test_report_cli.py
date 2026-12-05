import json

import pytest

from qguard import ScanOptions, Severity, scan, score, to_cbom, to_html, to_json, to_markdown, to_sarif, to_text
from qguard.cli import main
from qguard.algorithms import lookup, make_finding
from qguard.models import ScanResult, Status, Usage

from conftest import make_cert, pem


@pytest.fixture
def project(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import ec
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import x25519, mlkem\n"
        "import hashlib\n"
        "k = x25519.X25519PrivateKey.generate()\n"
        "h = hashlib.md5(b'')  # qguard: ignore\n"
        "p = mlkem.MLKEM768PrivateKey.generate()\n")
    (tmp_path / "app" / "s.js").write_text("crypto.createECDH('prime256v1')\n")
    (tmp_path / "nginx.conf").write_text(
        "ssl_certificate /c.pem;\nssl_protocols TLSv1.2;\nssl_ecdh_curve X25519;\n")
    (tmp_path / "server.crt").write_bytes(
        pem(make_cert(ec.generate_private_key(ec.SECP256R1()), cn="a|b <x>")))
    (tmp_path / "requirements.txt").write_text("pycryptodome\n")
    (tmp_path / "README.md").write_text("We use RSA: openssl genrsa 2048\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("crypto.createECDH('p')\n")
    (tmp_path / "gen").mkdir()
    (tmp_path / "gen" / "x.js").write_text("crypto.createECDH('p')\n")
    (tmp_path / ".qguardignore").write_text("gen\n")
    return tmp_path


def test_scan_walks_filters_and_suppresses(project):
    result = scan([str(project)])
    targets = {f.target.replace("\\", "/").rsplit("/", 1)[-1] for f in result.findings}
    assert {"a.py", "s.js", "nginx.conf", "server.crt", "requirements.txt"} <= targets
    assert "README.md" not in targets and "x.js" not in targets  # docs, node_modules, ignore file
    assert not any(f.algorithm == "MD5" for f in result.findings)  # inline suppression
    assert result.findings[0].severity == result.worst == Severity.HIGH
    assert any(f.is_positive for f in result.findings)
    docs = scan([str(project)], ScanOptions(include_docs=True))
    assert any(f.target.endswith("README.md") for f in docs.findings)


def test_missing_target_is_reported():
    result = scan(["/no/such/path/here"])
    assert not result.findings and result.errors
    assert "n/a" in to_text(result)


def test_score_weights_and_diminishing_repeats():
    f = lambda sev, rule: make_finding("RSA", Usage.ENCRYPTION, rule_id=rule, severity=sev)
    assert score([]) == 100
    assert score([f(Severity.HIGH, "A")]) == 88
    assert score([f(Severity.HIGH, "A")] * 2) == 82  # second repeat costs half
    assert score([f(Severity.HIGH, "A"), f(Severity.HIGH, "B")]) == 76
    assert score([f(Severity.CRITICAL, str(i)) for i in range(10)]) == 0
    assert score([make_finding("ML-KEM", Usage.KEY_EXCHANGE, rule_id="P")]) == 100


def test_every_format_renders(project):
    result = scan([str(project)])
    text = to_text(result)
    assert "harvest now" in text and "Score" in text
    md = to_markdown(result)
    assert "## Recommendations, in priority order" in md and "HybridKEM" in md
    assert "ssl_ecdh_curve X25519MLKEM768" in md and "a\\|b" in md  # table cells escaped
    page = to_html(result)
    assert page.startswith("<!doctype html>") and "a|b &lt;x&gt;" in page and "<x>" not in page
    data = json.loads(to_json(result))
    assert data["summary"]["score"] == score(result.findings)
    assert len(data["findings"]) == len(result.findings)

    sarif = json.loads(to_sarif(result))
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "qguard"
    ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in ids for r in run["results"])
    assert all(r["level"] in ("error", "warning", "note") for r in run["results"])
    assert not any("ML-KEM" in r["message"]["text"][:20] for r in run["results"])  # no positives

    cbom = json.loads(to_cbom(result))
    assert cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.6"
    kinds = {c["cryptoProperties"]["assetType"] for c in cbom["components"]}
    assert kinds == {"algorithm", "certificate"}
    x = next(c for c in cbom["components"] if c["name"] == "X25519")
    assert x["cryptoProperties"]["algorithmProperties"] == {
        "primitive": "key-agree", "nistQuantumSecurityLevel": 0}
    assert x["evidence"]["occurrences"][0]["line"] in (1, 3)


def test_cli(project, tmp_path, capsys):
    assert main(["scan", str(project)]) == 0
    assert "Score" in capsys.readouterr().out
    assert main(["scan", str(project), "--fail-on", "high"]) == 1
    assert main(["scan", str(project), "--fail-on", "critical"]) == 0
    out = tmp_path / "r.sarif"
    assert main(["scan", str(project), "-o", str(out)]) == 0  # format inferred from extension
    assert json.loads(out.read_text())["version"] == "2.1.0"
    out = tmp_path / "r.cbom.json"
    main(["scan", str(project), "-o", str(out)])
    assert json.loads(out.read_text())["bomFormat"] == "CycloneDX"
    capsys.readouterr()
    main(["scan", str(project), "-f", "json", "--min-severity", "high"])
    assert {f["severity"] for f in json.loads(capsys.readouterr().out)["findings"]} == {"high"}
    assert main(["sig", str(project / "server.crt")]) == 0
    assert main(["sig", "/no/such/file"]) == 2
    assert main(["algs"]) == 0 and "ML-KEM" in capsys.readouterr().out
    assert main(["algs", "kyber768"]) == 0 and "pre-standard" in capsys.readouterr().out
    assert main(["backends"]) == 0 and "pyca: available" in capsys.readouterr().out
    assert main([]) == 0


def test_cli_jwt_and_host(tmp_path, capsys):
    token = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"
    assert main(["jwt", token, "--fail-on", "medium"]) == 1
    assert "ECDSA" in capsys.readouterr().out
    etc = tmp_path / "etc" / "ssh"
    etc.mkdir(parents=True)
    (etc / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n")
    assert main(["host", "--root", str(tmp_path), "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [f["rule_id"] for f in data["findings"]] == ["QS-SSH-KEX-CLASSICAL"]


def test_host_tool_classifiers():
    from qguard.scanners.host import classify_gnupg, classify_openssh, classify_openssl
    assert classify_openssl("OpenSSL 3.5.1 1 Jul 2025").is_positive
    assert classify_openssl("OpenSSL 3.0.13 30 Jan 2024").severity == Severity.MEDIUM
    assert classify_openssl("LibreSSL 3.9.2").severity == Severity.MEDIUM
    assert classify_openssl("") is None
    assert classify_openssh("OpenSSH_10.0p2, OpenSSL 3.5.0").algorithm == "mlkem768x25519-sha256"
    assert classify_openssh("OpenSSH_9.6p1 Ubuntu").is_positive
    assert classify_openssh("OpenSSH_8.9p1").severity == Severity.MEDIUM
    assert classify_openssh("OpenSSH_7.4p1").severity == Severity.HIGH
    assert classify_gnupg("gpg (GnuPG) 2.5.4").is_positive
    assert classify_gnupg("gpg (GnuPG) 2.4.4").severity == Severity.LOW


def test_knowledge_base_consistency():
    from qguard.algorithms import REGISTRY, classify_ssh_kex, classify_tls_group, default_severity
    assert lookup("kyber768").status == Status.LEGACY_PQC
    assert lookup("ML_KEM_768").id == "ML-KEM" and lookup("nonsense") is None
    assert classify_tls_group("X25519MLKEM768") == "X25519MLKEM768"
    assert classify_ssh_kex("sntrup761x25519-sha512@openssh.com") == "SNTRUP761X25519"
    for alg in REGISTRY.values():
        sev = default_severity(alg, Usage.KEY_EXCHANGE)
        assert (sev == Severity.INFO) == alg.status.is_safe, alg.id
    # confidentiality outranks authentication for the same algorithm
    rsa = REGISTRY["RSA"]
    assert default_severity(rsa, Usage.ENCRYPTION) > default_severity(rsa, Usage.SIGNATURE)
    r = ScanResult()
    r.add(make_finding("RSA", Usage.SIGNATURE, rule_id="X", target="t"))
    r.add(make_finding("RSA", Usage.SIGNATURE, rule_id="X", target="t"))
    r.dedupe()
    assert len(r.findings) == 1
