"""Local server (VPS) audit: read the usual config, key and certificate locations."""

from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
from typing import Optional

from ..algorithms import make_finding
from ..models import Finding, Severity, Usage

SCANNER = "host"
U = Usage

HOST_GLOBS = [
    "etc/ssh/sshd_config", "etc/ssh/sshd_config.d/*.conf", "etc/ssh/ssh_config",
    "etc/ssh/ssh_host_*_key.pub",
    "etc/nginx/nginx.conf", "etc/nginx/conf.d/*", "etc/nginx/sites-enabled/*",
    "etc/nginx/snippets/*",
    "etc/apache2/apache2.conf", "etc/apache2/mods-enabled/ssl.conf",
    "etc/apache2/sites-enabled/*", "etc/httpd/conf/httpd.conf", "etc/httpd/conf.d/*.conf",
    "etc/haproxy/haproxy.cfg", "etc/caddy/Caddyfile",
    "etc/ssl/openssl.cnf", "etc/pki/tls/openssl.cnf",
    "etc/wireguard/*.conf", "etc/openvpn/*.conf", "etc/openvpn/*/*.conf",
    "etc/swanctl/swanctl.conf", "etc/swanctl/conf.d/*.conf", "etc/ipsec.conf",
    "etc/postfix/main.cf", "etc/dovecot/conf.d/10-ssl.conf",
    "etc/letsencrypt/live/*/cert.pem",
    "root/.ssh/authorized_keys", "home/*/.ssh/authorized_keys",
]


def host_files(root: str = "/") -> list[str]:
    """Existing files under ``root`` that the host audit should read."""
    out: list[str] = []
    for pattern in HOST_GLOBS:
        for path in sorted(glob.glob(os.path.join(root, pattern))):
            if os.path.isfile(path) and path not in out:
                out.append(path)
    return out


def _run(cmd: list[str]) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
        return (proc.stdout + proc.stderr).strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _version(text: str, pattern: str) -> Optional[tuple[int, ...]]:
    m = re.search(pattern, text)
    if not m:
        return None
    return tuple(int(x) for x in re.findall(r"\d+", m.group(1))[:3])


def classify_openssl(banner: str) -> Optional[Finding]:
    if not banner:
        return None
    if "LibreSSL" in banner:
        return make_finding(
            "ECDH", U.KEY_EXCHANGE, rule_id="QS-HOST-OPENSSL", target="openssl",
            severity=Severity.MEDIUM, title=f"{banner.splitlines()[0]}: no post-quantum TLS",
            detail="LibreSSL does not implement ML-KEM key exchange.", scanner=SCANNER,
            fix="Terminate TLS with OpenSSL 3.5+, BoringSSL or AWS-LC.")
    ver = _version(banner, r"OpenSSL\s+(\d+\.\d+(?:\.\d+)?)")
    if not ver:
        return None
    text = ".".join(map(str, ver))
    if ver >= (3, 5):
        return make_finding(
            "X25519MLKEM768", U.KEY_EXCHANGE, rule_id="QS-HOST-OPENSSL", target="openssl",
            title=f"OpenSSL {text}: native post-quantum support",
            detail="OpenSSL 3.5+ implements ML-KEM, ML-DSA and SLH-DSA and offers "
                   "X25519MLKEM768 in TLS 1.3 by default.", scanner=SCANNER,
            metadata={"version": text})
    return make_finding(
        "ECDH", U.KEY_EXCHANGE, rule_id="QS-HOST-OPENSSL", target="openssl",
        severity=Severity.MEDIUM, title=f"OpenSSL {text}: no post-quantum TLS",
        detail=f"The system OpenSSL is {text}; post-quantum key exchange needs 3.5 or later "
               "(or the oqs-provider plug-in). Services linked against it negotiate classical "
               "key exchange only.", scanner=SCANNER, metadata={"version": text},
        fix="Upgrade to a distribution release with OpenSSL 3.5+ (e.g. Debian 13 or Ubuntu 25.10), "
            "or put a PQ-capable proxy/CDN in front.")


def classify_openssh(banner: str) -> Optional[Finding]:
    ver = _version(banner, r"OpenSSH_(\d+\.\d+)")
    if not ver:
        return None
    text = ".".join(map(str, ver))
    meta = {"version": text}
    if ver >= (10, 0):
        return make_finding(
            "MLKEM768X25519", U.KEY_EXCHANGE, rule_id="QS-HOST-OPENSSH", target="openssh",
            title=f"OpenSSH {text}: ML-KEM hybrid key exchange by default",
            detail="mlkem768x25519-sha256 is the default key exchange from OpenSSH 10.0.",
            scanner=SCANNER, metadata=meta)
    if ver >= (9, 0):
        return make_finding(
            "SNTRUP761X25519", U.KEY_EXCHANGE, rule_id="QS-HOST-OPENSSH", target="openssh",
            title=f"OpenSSH {text}: hybrid post-quantum key exchange by default",
            detail="sntrup761x25519-sha512 is the default key exchange from OpenSSH 9.0"
                   + ("; mlkem768x25519-sha256 is also available." if ver >= (9, 9) else
                      "; mlkem768x25519-sha256 arrives in 9.9."),
            scanner=SCANNER, metadata=meta)
    if ver >= (8, 5):
        return make_finding(
            "X25519", U.KEY_EXCHANGE, rule_id="QS-HOST-OPENSSH", target="openssh",
            severity=Severity.MEDIUM,
            title=f"OpenSSH {text}: post-quantum key exchange available but not default",
            detail="sntrup761x25519-sha512@openssh.com exists in this release but is not "
                   "preferred.", scanner=SCANNER, metadata=meta,
            fix="Add `KexAlgorithms ^sntrup761x25519-sha512@openssh.com` to sshd_config, "
                "or upgrade OpenSSH.")
    return make_finding(
        "X25519", U.KEY_EXCHANGE, rule_id="QS-HOST-OPENSSH", target="openssh",
        title=f"OpenSSH {text}: no post-quantum key exchange",
        detail="This release predates hybrid post-quantum key exchange (8.5).",
        scanner=SCANNER, metadata=meta, fix="Upgrade OpenSSH to 9.9 or later.")


def classify_gnupg(banner: str) -> Optional[Finding]:
    ver = _version(banner, r"gpg \(GnuPG\)\s+(\d+\.\d+(?:\.\d+)?)")
    if not ver:
        return None
    text = ".".join(map(str, ver))
    if ver >= (2, 5):
        return make_finding(
            "HYBRID-KEM", U.ENCRYPTION, rule_id="QS-HOST-GNUPG", target="gnupg",
            title=f"GnuPG {text}: post-quantum encryption subkeys supported",
            detail="GnuPG 2.5+ can create ML-KEM (Kyber) + ECC composite encryption subkeys.",
            scanner=SCANNER, metadata={"version": text})
    return make_finding(
        "RSA", U.LIBRARY, rule_id="QS-HOST-GNUPG", target="gnupg", severity=Severity.LOW,
        title=f"GnuPG {text}: classical algorithms only",
        detail="Post-quantum OpenPGP keys need GnuPG 2.5 or later.", scanner=SCANNER,
        metadata={"version": text}, fix="Upgrade to GnuPG 2.5+ when you need PQ-encrypted mail or files.")


def tool_findings() -> list[Finding]:
    """Versions of the crypto tooling installed on this machine."""
    out: list[Optional[Finding]] = []
    if shutil.which("openssl"):
        out.append(classify_openssl(_run(["openssl", "version"])))
    if shutil.which("ssh"):
        out.append(classify_openssh(_run(["ssh", "-V"])))
    if shutil.which("gpg"):
        out.append(classify_gnupg(_run(["gpg", "--version"])))
    return [f for f in out if f]
