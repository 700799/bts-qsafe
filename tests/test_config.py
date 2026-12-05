from qguard.models import Severity
from qguard.scanners.config import is_config, scan_config


def rules(text, name="nginx.conf"):
    return {f.rule_id: f for f in scan_config(name, text)}


def test_nginx_classical_and_legacy():
    r = rules("""server {
  ssl_certificate /x.pem;
  ssl_protocols TLSv1 TLSv1.2;
  ssl_ciphers HIGH:!aNULL:RC4-SHA:kRSA:!3DES;
  ssl_ecdh_curve X25519:secp384r1;
}""")
    assert r["QS-TLS-PROTO-OLD"].severity == Severity.HIGH
    assert r["QS-TLS-NO-13"].severity == Severity.HIGH
    assert r["QS-TLS-GROUPS-CLASSICAL"].severity == Severity.HIGH
    assert "QS-TLS-RSA-KEX" in r and "QS-TLS-CIPHER-WEAK" in r
    # negated tokens (!aNULL, !3DES) must not be reported
    assert "QS-TLS-CIPHER-NULL" not in r
    assert all("3DES" not in f.title for f in r.values())


def test_nginx_post_quantum():
    r = rules("ssl_certificate /x.pem;\nssl_protocols TLSv1.3;\n"
              "ssl_ecdh_curve X25519MLKEM768:X25519;\n")
    assert set(r) == {"QS-TLS-GROUPS-PQ"} and r["QS-TLS-GROUPS-PQ"].is_positive


def test_unpinned_groups_and_tls12_fallback():
    r = rules("ssl_certificate /x.pem;\nssl_protocols TLSv1.2 TLSv1.3;\n")
    assert r["QS-TLS-GROUPS-DEFAULT"].severity == Severity.MEDIUM
    assert r["QS-TLS-12-ALLOWED"].severity == Severity.LOW


def test_apache_haproxy_caddy_openssl():
    r = rules("SSLEngine on\nSSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n"
              "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n", "ssl.conf")
    assert "QS-TLS-PROTO-OLD" not in r and "QS-TLS-GROUPS-PQ" in r
    assert "QS-TLS-PROTO-OLD" in rules("SSLProtocol all -SSLv3\n", "ssl.conf")
    assert "QS-TLS-GROUPS-CLASSICAL" in rules(
        "global\n  ssl-default-bind-curves X25519:P-256\n", "haproxy.cfg")
    assert "QS-TLS-GROUPS-PQ" in rules("tls {\n  curves x25519mlkem768 x25519\n}\n", "Caddyfile")
    r = rules("[system_default_sect]\nMinProtocol = TLSv1.0\nGroups = x25519:secp256r1\n",
              "openssl.cnf")
    assert "QS-TLS-PROTO-OLD" in r and "QS-TLS-GROUPS-CLASSICAL" in r
    assert "QS-TLS-GROUPS-LEGACY" in rules("ssl_ecdh_curve X25519Kyber768Draft00:X25519;")


def test_sshd():
    r = rules("KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\n"
              "HostKeyAlgorithms ssh-ed25519,ssh-rsa\nCiphers aes256-ctr,3des-cbc\n",
              "sshd_config")
    assert r["QS-SSH-KEX-CLASSICAL"].severity == Severity.HIGH
    assert {"QS-SSH-KEX-WEAK", "QS-SSH-SIG-WEAK", "QS-SSH-SIG-CLASSICAL",
            "QS-SSH-CIPHER-WEAK"} <= set(r)

    r = rules("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n", "sshd_config")
    assert set(r) == {"QS-SSH-KEX-PQ"}
    # no directive at all: defaults depend on the OpenSSH version
    assert set(rules("Port 22\n", "sshd_config")) == {"QS-SSH-KEX-DEFAULT"}
    # removal lists and additive lists do not make the config classical-only
    assert "QS-SSH-KEX-CLASSICAL" not in rules("KexAlgorithms -diffie-hellman-*\n", "sshd_config")
    assert "QS-SSH-KEX-CLASSICAL" not in rules("KexAlgorithms +curve25519-sha256\n", "sshd_config")


def test_wireguard_never_leaks_keys():
    conf = "[Interface]\nPrivateKey = SECRETSECRETSECRET=\n\n[Peer]\nPublicKey = abc=\n"
    found = scan_config("wg0.conf", conf)
    assert [f.rule_id for f in found] == ["QS-WG-NO-PSK"] and found[0].severity == Severity.HIGH
    assert "SECRET" not in repr([f.to_dict() for f in found])
    with_psk = conf + "PresharedKey = PSKPSKPSK=\n"
    found = scan_config("wg0.conf", with_psk)
    assert [f.rule_id for f in found] == ["QS-WG-PSK"] and found[0].is_positive
    assert "PSKPSK" not in repr([f.to_dict() for f in found])


def test_ipsec_and_openvpn():
    assert "QS-IPSEC-CLASSICAL" in rules("proposals = aes256gcm16-prfsha384-ecp384\n",
                                         "swanctl.conf")
    assert "QS-IPSEC-PQ" in rules("proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768\n",
                                  "swanctl.conf")
    assert "QS-TLS-GROUPS-CLASSICAL" in rules("tls-groups secp384r1\n", "client.ovpn")


def test_is_config():
    assert is_config("/etc/ssh/sshd_config") and is_config("/etc/nginx/sites-enabled/default")
    assert is_config("/home/u/.ssh/config") and not is_config("src/config")
    assert not is_config("main.py")
