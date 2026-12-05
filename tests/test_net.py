import socket
import ssl
import struct
import threading

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from qguard.scanners import net

from conftest import make_cert, pem


def _server_hello(random, exts):
    body = b"\x03\x03" + random + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack(">H", len(exts)) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


def _ext(t, b):
    return struct.pack(">HH", t, len(b)) + b


def test_parse_server_reply():
    hrr = _server_hello(net.HRR_RANDOM, _ext(43, b"\x03\x04") + _ext(51, b"\x11\xec"))
    assert net.parse_server_reply(hrr) == ("supported", 0x11EC)
    tls12 = _server_hello(b"\x01" * 32, b"")
    assert net.parse_server_reply(tls12) == ("no-tls13", None)
    assert net.parse_server_reply(b"\x15\x03\x03\x00\x02\x02\x28") == ("rejected", None)
    assert net.parse_server_reply(b"\x15\x03\x03\x00\x02\x02\x46") == ("no-tls13", None)
    assert net.parse_server_reply(b"") == ("unknown", None)
    assert net.parse_server_reply(b"\x16\x03\x03\x00\x05\x02\x00\x00\x01\x00")[0] == "unknown"


def test_client_hello_shape():
    hello = net.build_client_hello("example.com", 0x11EC)
    assert hello[0] == 22 and hello[5] == 1
    assert struct.unpack(">H", hello[3:5])[0] == len(hello) - 5
    assert b"example.com" in hello and b"\x00\x0a\x00\x04\x00\x02\x11\xec" in hello
    assert b"example" not in net.build_client_hello("192.0.2.1", 0x1D)  # no SNI for IPs


def test_parse_endpoint():
    assert net.parse_endpoint("example.com", 443) == ("example.com", 443)
    assert net.parse_endpoint("https://example.com:8443/x", 443) == ("example.com", 8443)
    assert net.parse_endpoint("ssh://[::1]:2222", 22) == ("::1", 2222)
    with pytest.raises(ValueError):
        net.parse_endpoint("https://", 443)


@pytest.fixture
def tls_server(tmp_path):
    key = rsa.generate_private_key(65537, 2048)
    (tmp_path / "c.pem").write_bytes(pem(make_cert(key, cn="localhost", days=30)))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    servers = []

    def start(max_version=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
        if max_version:
            ctx.maximum_version = max_version
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        servers.append(sock)

        def loop():
            while True:
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return
                try:
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except (ssl.SSLError, OSError):
                    pass
        threading.Thread(target=loop, daemon=True).start()
        return sock.getsockname()[1]

    yield start
    for s in servers:
        s.close()


def test_tls_probe_against_local_server(tls_server):
    port = tls_server()
    # x25519 control proves the HelloRetryRequest mechanism against a real TLS stack
    assert net.probe_tls_group("127.0.0.1", port, net.CONTROL_GROUP) == ("supported", 0x1D)
    findings, errors = net.scan_tls(f"127.0.0.1:{port}")
    rules = {f.rule_id for f in findings}
    assert "QS-CERT-KEY" in rules
    # The verdict depends on the OpenSSL this Python links to (PQ groups arrive in 3.5).
    assert rules & {"QS-TLS-CLASSICAL", "QS-TLS-PQ"}
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        assert "QS-TLS-CLASSICAL" in rules


def test_tls12_only_server(tls_server):
    port = tls_server(max_version=ssl.TLSVersion.TLSv1_2)
    findings, _ = net.scan_tls(f"tls://127.0.0.1:{port}")
    assert "QS-TLS-NO-13" in {f.rule_id for f in findings}


def test_unreachable_endpoint_is_an_error_not_a_crash():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    findings, errors = net.scan_tls(f"127.0.0.1:{port}", timeout=2)
    assert findings == [] and errors
    findings, errors = net.scan_ssh(f"ssh://127.0.0.1:{port}", timeout=2)
    assert findings == [] and errors


def _kexinit(kex, hostkeys, ciphers):
    s = lambda names: struct.pack(">I", len(",".join(names))) + ",".join(names).encode()
    payload = b"\x14" + b"\x00" * 16 + s(kex) + s(hostkeys) + s(ciphers) + s(ciphers) \
        + s(["hmac-sha2-256"]) * 2 + s(["none"]) * 2 + s([]) * 2 + b"\x00" + b"\x00" * 4
    pad = 8 - (len(payload) + 5) % 8
    pad += 8 if pad < 4 else 0
    packet = bytes([pad]) + payload + b"\x00" * pad
    return struct.pack(">I", len(packet)) + packet


@pytest.fixture
def ssh_server():
    socks = []

    def start(kex, hostkeys, ciphers=("aes256-ctr",)):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(2)
        socks.append(sock)

        def loop():
            try:
                conn, _ = sock.accept()
                conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n" + _kexinit(kex, hostkeys, list(ciphers)))
                conn.recv(64)
                conn.close()
            except OSError:
                pass
        threading.Thread(target=loop, daemon=True).start()
        return sock.getsockname()[1]

    yield start
    for s in socks:
        s.close()


def test_ssh_probe_classical(ssh_server):
    port = ssh_server(["curve25519-sha256", "diffie-hellman-group14-sha256"],
                      ["ssh-ed25519", "rsa-sha2-512"], ["aes256-ctr", "3des-cbc"])
    findings, errors = net.scan_ssh(f"127.0.0.1:{port}")
    rules = {f.rule_id for f in findings}
    assert not errors
    assert {"QS-SSH-KEX-CLASSICAL", "QS-SSH-SIG-CLASSICAL", "QS-SSH-CIPHER-WEAK"} <= rules
    assert findings[0].metadata["banner"] == "SSH-2.0-OpenSSH_9.6"


def test_ssh_probe_post_quantum(ssh_server):
    port = ssh_server(["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256",
                       "ext-info-s", "kex-strict-s-v00@openssh.com"], ["ssh-ed25519"])
    findings, _ = net.scan_ssh(f"ssh://127.0.0.1:{port}")
    pq = [f for f in findings if f.rule_id == "QS-SSH-KEX-PQ"]
    assert pq and pq[0].is_positive
    assert "QS-SSH-KEX-CLASSICAL" not in {f.rule_id for f in findings}
