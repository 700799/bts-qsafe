"""Server and VPN configuration scanner.

Understands the TLS key-exchange, protocol and cipher directives of nginx,
Apache httpd, HAProxy, Caddy, OpenSSL, Postfix and Dovecot, the algorithm
lists of OpenSSH, and WireGuard / OpenVPN / strongSwan tunnels.
"""

from __future__ import annotations

import os
import re
from typing import Optional

from ..algorithms import (
    classify_ssh_kex,
    classify_ssh_key,
    classify_tls_group,
    get,
    make_finding,
)
from ..models import Finding, Severity, Status, Usage

SCANNER = "config"
U = Usage

CONFIG_NAMES = {
    "sshd_config", "ssh_config", "caddyfile", "openssl.cnf", "haproxy.cfg", "nginx.conf",
    "httpd.conf", "apache2.conf", "ssl.conf", "main.cf", "dovecot.conf", "swanctl.conf",
    "ipsec.conf", "strongswan.conf",
}
CONFIG_EXTS = {".conf", ".cnf", ".cfg", ".ovpn"}
CONFIG_DIRS = ("nginx", "apache2", "httpd", "haproxy", "caddy", "sshd_config.d", "ssh_config.d",
               "wireguard", "openvpn", "swanctl", "sites-enabled", "sites-available", "conf.d")

_SECRET_LINE = re.compile(r"(?i)(private|preshared)key|password|secret|psk")


def is_config(path: str) -> bool:
    name = os.path.basename(path).lower()
    if name in CONFIG_NAMES or os.path.splitext(name)[1] in CONFIG_EXTS:
        return True
    parts = path.replace("\\", "/").lower().split("/")
    if name == "config" and ".ssh" in parts:
        return True
    return any(d in parts for d in CONFIG_DIRS) and "." not in name


def _split(value: str, seps: str = r"[\s:,]+") -> list[str]:
    return [t for t in re.split(seps, value.strip().strip(";").strip("\"'")) if t]


class _Ctx:
    def __init__(self, path: str):
        self.path = path
        self.findings: list[Finding] = []

    def add(self, alg: str, usage: Usage, rule: str, line: int, snippet: str, title: str,
            detail: str, severity: Optional[Severity] = None, fix: str = "", **meta) -> None:
        if _SECRET_LINE.search(snippet):
            snippet = snippet.split("=")[0].strip() + " = <redacted>"
        self.findings.append(make_finding(
            alg, usage, rule_id=rule, target=self.path, line=line, snippet=snippet, title=title,
            detail=detail, scanner=SCANNER, severity=severity, fix=fix, metadata=meta))


# --------------------------------------------------------------------------- #
# TLS
# --------------------------------------------------------------------------- #

_TLS_GROUP_FIX = (
    "Put X25519MLKEM768 first in the group list (needs OpenSSL 3.5+, BoringSSL or AWS-LC), "
    "keeping X25519 as the fallback: e.g. nginx `ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;`"
)


def _tls_groups(ctx: _Ctx, line: int, raw: str, value: str, directive: str) -> None:
    groups = _split(value)
    if not groups:
        return
    classes = [(g, get(classify_tls_group(g))) for g in groups]
    pq = [g for g, a in classes if a.status == Status.HYBRID or a.id == "ML-KEM"]
    legacy = [g for g, a in classes if a.status == Status.LEGACY_PQC]
    if pq:
        first_pq = groups.index(pq[0]) == 0
        ctx.add(classify_tls_group(pq[0]), U.KEY_EXCHANGE, "QS-TLS-GROUPS-PQ", line, raw,
                f"Post-quantum TLS key exchange enabled ({', '.join(pq)})",
                f"{directive} offers {', '.join(pq)}."
                + ("" if first_pq else " It is not listed first, so classical groups may be preferred."),
                groups=groups)
    elif legacy:
        ctx.add("X25519KYBER768", U.KEY_EXCHANGE, "QS-TLS-GROUPS-LEGACY", line, raw,
                "Only a draft post-quantum TLS group is configured",
                f"{directive} lists {', '.join(legacy)}.", severity=Severity.MEDIUM,
                fix=_TLS_GROUP_FIX, groups=groups)
    else:
        ctx.add("ECDH", U.KEY_EXCHANGE, "QS-TLS-GROUPS-CLASSICAL", line, raw,
                "TLS key exchange is classical only",
                f"{directive} lists only classical groups ({', '.join(groups)}).",
                fix=_TLS_GROUP_FIX, groups=groups)


_OLD_TLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "tls1.0", "tls1.1", "tls1"}
_TLS13 = {"tlsv1.3", "tls1.3"}
_TLS12 = {"tlsv1.2", "tls1.2"}


def _tls_protocols(ctx: _Ctx, line: int, raw: str, enabled: set[str], directive: str) -> None:
    enabled = {p.lower() for p in enabled}
    old = sorted(enabled & _OLD_TLS)
    if old:
        ctx.add("TLS-OLD", U.PROTOCOL, "QS-TLS-PROTO-OLD", line, raw,
                f"Deprecated TLS versions enabled ({', '.join(old)})",
                f"{directive} enables {', '.join(old)}.")
    if not enabled & _TLS13:
        ctx.add("TLS12", U.PROTOCOL, "QS-TLS-NO-13", line, raw,
                "TLS 1.3 is not enabled",
                f"{directive} does not enable TLS 1.3, so no post-quantum key exchange is possible.",
                severity=Severity.HIGH)
    elif enabled & _TLS12:
        ctx.add("TLS12", U.PROTOCOL, "QS-TLS-12-ALLOWED", line, raw,
                "TLS 1.2 is still accepted",
                f"{directive} also allows TLS 1.2; clients that negotiate it get classical key "
                "exchange.", severity=Severity.LOW,
                fix="Fine as a compatibility fallback today; plan to make TLS 1.3 the minimum.")


_BAD_CIPHER = re.compile(r"(?<![!\-\w])(RC4|3DES|DES-CBC3|DES|MD5|NULL|EXPORT|aNULL|eNULL|kRSA|AES128-SHA|AES256-SHA)\b")
_CIPHER_ALG = {"RC4": "RC4", "3DES": "3DES", "DES-CBC3": "3DES", "DES": "DES", "MD5": "MD5"}


def _tls_ciphers(ctx: _Ctx, line: int, raw: str, value: str, directive: str) -> None:
    hits = sorted(set(_BAD_CIPHER.findall(value)))
    for token in hits:
        alg = _CIPHER_ALG.get(token)
        if alg:
            ctx.add(alg, U.SYMMETRIC, "QS-TLS-CIPHER-WEAK", line, raw,
                    f"Weak TLS cipher enabled ({token})", f"{directive} permits {token}.")
        elif token in ("kRSA", "AES128-SHA", "AES256-SHA"):
            ctx.add("RSA", U.KEY_EXCHANGE, "QS-TLS-RSA-KEX", line, raw,
                    "Static RSA key exchange enabled",
                    f"{directive} permits {token}: no forward secrecy, and recorded sessions "
                    "decrypt as soon as the server key is recovered.",
                    fix="Remove static-RSA suites; require ECDHE today and X25519MLKEM768 on TLS 1.3.")
        else:
            ctx.add("TLS-OLD", U.PROTOCOL, "QS-TLS-CIPHER-NULL", line, raw,
                    f"Unauthenticated or export cipher enabled ({token})",
                    f"{directive} permits {token}.", severity=Severity.CRITICAL,
                    fix="Remove NULL/EXPORT/anonymous suites.")


_DIRECTIVES = [
    # (regex, kind, label) -- value in group 1
    (re.compile(r"^\s*ssl_ecdh_curve\s+([^;#]+)", re.I), "groups", "nginx ssl_ecdh_curve"),
    (re.compile(r"^\s*ssl_conf_command\s+(?:Groups|Curves)\s+([^;#]+)", re.I), "groups",
     "nginx ssl_conf_command Groups"),
    (re.compile(r"^\s*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+([^#]+)", re.I), "groups",
     "Apache SSLOpenSSLConfCmd Groups"),
    (re.compile(r"^\s*ssl-default-(?:bind|server)-curves\s+([^#]+)", re.I), "groups",
     "HAProxy ssl-default-bind-curves"),
    (re.compile(r"^\s*bind\s.*\bcurves\s+(\S+)", re.I), "groups", "HAProxy bind curves"),
    (re.compile(r"^\s*curves\s+([^#{}]+)$", re.I), "groups", "Caddy curves"),
    (re.compile(r"^\s*(?:Groups|Curves)\s*=\s*([^#]+)", re.I), "groups", "OpenSSL Groups"),
    (re.compile(r"^\s*tls_eecdh_auto_curves\s*=\s*([^#]+)", re.I), "groups",
     "Postfix tls_eecdh_auto_curves"),
    (re.compile(r"^\s*ssl_curve_list\s*=\s*([^#]+)", re.I), "groups", "Dovecot ssl_curve_list"),
    (re.compile(r"^\s*tls-groups\s+([^#]+)", re.I), "groups", "OpenVPN tls-groups"),
    (re.compile(r"^\s*ssl_protocols\s+([^;#]+)", re.I), "protocols", "nginx ssl_protocols"),
    (re.compile(r"^\s*protocols\s+((?:tls\d\.\d\s*)+)", re.I), "protocols", "Caddy protocols"),
    (re.compile(r"^\s*SSLProtocol\s+([^#]+)", re.I), "apache-protocols", "Apache SSLProtocol"),
    (re.compile(r"^\s*(?:MinProtocol\s*=|ssl_min_protocol\s*=|tls-version-min|.*\bssl-min-ver)\s*([\w.]+)",
                re.I), "min-protocol", "minimum TLS version"),
    (re.compile(r"^\s*ssl_ciphers\s+([^;#]+)", re.I), "ciphers", "nginx ssl_ciphers"),
    (re.compile(r"^\s*SSLCipherSuite\s+([^#]+)", re.I), "ciphers", "Apache SSLCipherSuite"),
    (re.compile(r"^\s*ssl-default-bind-ciphers\s+([^#]+)", re.I), "ciphers",
     "HAProxy ssl-default-bind-ciphers"),
    (re.compile(r"^\s*CipherString\s*=\s*([^#]+)", re.I), "ciphers", "OpenSSL CipherString"),
]


def _apache_protocols(value: str) -> set[str]:
    everything = {"SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
    enabled: set[str] = set()
    for tok in value.split():
        if tok.lower() == "all":
            enabled |= everything
        elif tok.startswith("-"):
            enabled = {p for p in enabled if p.lower() != tok[1:].lower()}
        else:
            enabled.add(tok.lstrip("+"))
    return enabled


def _min_protocol(value: str) -> set[str]:
    v = value.lower().replace("tlsv", "").replace("tls", "").strip()
    order = ["1.0", "1.1", "1.2", "1.3"]
    v = {"1": "1.0", "sslv3": "0"}.get(v, v)
    if v == "0":
        return {"SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
    if v not in order:
        return set()
    return {"TLSv" + o for o in order[order.index(v):]}


# --------------------------------------------------------------------------- #
# SSH
# --------------------------------------------------------------------------- #

_SSH_DIRECTIVE = re.compile(
    r"^\s*(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|"
    r"CASignatureAlgorithms|Ciphers)\s+(\S+)", re.I)
_SSH_KEX_FIX = (
    "Set `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256` "
    "(OpenSSH 9.9+; drop the first entry on 9.0-9.8)."
)


def _ssh(ctx: _Ctx, line: int, raw: str, directive: str, value: str) -> None:
    d = directive.lower()
    if value.startswith("-"):
        return  # a removal list only narrows the defaults
    additive = value[0] in "+^"
    names = _split(value.lstrip("+^"), r",")
    if d == "kexalgorithms":
        report_ssh_kex(ctx.findings, ctx.path, names, line=line, snippet=raw,
                       additive=additive, source="KexAlgorithms")
    elif d == "ciphers":
        for n in names:
            low = n.lower()
            alg = "3DES" if "3des" in low else "RC4" if "arcfour" in low else \
                "BLOWFISH" if "blowfish" in low else None
            if alg:
                ctx.add(alg, U.SYMMETRIC, "QS-SSH-CIPHER-WEAK", line, raw,
                        f"Weak SSH cipher enabled ({n})", f"Ciphers permits {n}.")
    else:
        report_ssh_sigs(ctx.findings, ctx.path, names, line=line, snippet=raw, source=directive)


def report_ssh_kex(out: list, target: str, names: list[str], *, line: int = 0, snippet: str = "",
                   additive: bool = False, source: str = "server KEXINIT") -> None:
    """Shared by the config scanner and the live SSH probe."""
    names = [n for n in names if not n.startswith(("ext-info", "kex-strict"))]
    classes = [(n, classify_ssh_kex(n)) for n in names]
    pq = [n for n, a in classes if get(a).status == Status.HYBRID]
    classical = [n for n, a in classes if get(a).status == Status.VULNERABLE]
    weak = [n for n in names if "group1-sha1" in n or "group-exchange-sha1" in n
            or "group14-sha1" in n]
    if weak:
        out.append(make_finding(
            "DH", U.KEY_EXCHANGE, rule_id="QS-SSH-KEX-WEAK", target=target, line=line,
            snippet=snippet, title=f"Weak SSH key exchange offered ({', '.join(weak)})",
            detail=f"{source} includes SHA-1 / small-group Diffie-Hellman.",
            severity=Severity.CRITICAL if any("group1-" in w for w in weak) else Severity.HIGH,
            scanner=SCANNER, fix=_SSH_KEX_FIX, metadata={"kex": names}))
    if pq:
        detail = f"{source} offers {', '.join(pq)}."
        if classical and names.index(pq[0]) != 0 and not additive:
            detail += " A classical algorithm is listed ahead of it."
        out.append(make_finding(
            classify_ssh_kex(pq[0]), U.KEY_EXCHANGE, rule_id="QS-SSH-KEX-PQ", target=target,
            line=line, snippet=snippet,
            title=f"Post-quantum SSH key exchange available ({pq[0]})", detail=detail,
            scanner=SCANNER, metadata={"kex": names}))
    elif classical and not additive:
        out.append(make_finding(
            classify_ssh_kex(classical[0]), U.KEY_EXCHANGE, rule_id="QS-SSH-KEX-CLASSICAL",
            target=target, line=line, snippet=snippet,
            title="SSH key exchange is classical only",
            detail=f"{source} lists no post-quantum algorithm ({', '.join(classical[:4])}"
                   f"{', ...' if len(classical) > 4 else ''}).",
            scanner=SCANNER, fix=_SSH_KEX_FIX, severity=Severity.HIGH, metadata={"kex": names}))


def report_ssh_sigs(out: list, target: str, names: list[str], *, line: int = 0,
                    snippet: str = "", source: str = "server host keys") -> None:
    classes = [(n, classify_ssh_key(n)) for n in names]
    if any(n.lower() in ("ssh-rsa", "ssh-dss") for n in names):
        bad = [n for n in names if n.lower() in ("ssh-rsa", "ssh-dss")]
        out.append(make_finding(
            "SHA1" if "ssh-rsa" in [b.lower() for b in bad] else "DSA", U.SIGNATURE,
            rule_id="QS-SSH-SIG-WEAK", target=target, line=line, snippet=snippet,
            title=f"Legacy SSH signature algorithm enabled ({', '.join(bad)})",
            detail=f"{source} accepts {', '.join(bad)} (RSA with SHA-1 / DSA).",
            severity=Severity.HIGH, scanner=SCANNER,
            fix="Remove ssh-rsa and ssh-dss; use rsa-sha2-512 or ssh-ed25519 until "
                "post-quantum host keys are available to you.",
            metadata={"algorithms": names}))
    pq = [n for n, a in classes if get(a).status.is_safe]
    classical = [n for n, a in classes if get(a).status == Status.VULNERABLE]
    if pq:
        out.append(make_finding(
            classify_ssh_key(pq[0]), U.SIGNATURE, rule_id="QS-SSH-SIG-PQ", target=target,
            line=line, snippet=snippet, title=f"Post-quantum SSH signatures available ({pq[0]})",
            detail=f"{source} offers {', '.join(pq)}.", scanner=SCANNER,
            metadata={"algorithms": names}))
    elif classical:
        out.append(make_finding(
            classify_ssh_key(classical[0]), U.SIGNATURE, rule_id="QS-SSH-SIG-CLASSICAL",
            target=target, line=line, snippet=snippet,
            title="SSH authentication uses classical signatures",
            detail=f"{source}: {', '.join(classical[:5])}{', ...' if len(classical) > 5 else ''}. "
                   "This cannot be exploited by recording traffic; it matters once a quantum "
                   "computer can forge signatures in real time.",
            scanner=SCANNER, severity=Severity.LOW,
            fix="No action needed yet beyond tracking OpenSSH's ML-DSA host-key support "
                "(ssh-mldsa44-ed25519); prioritise the key exchange.",
            metadata={"algorithms": names}))


# --------------------------------------------------------------------------- #
# VPNs
# --------------------------------------------------------------------------- #

def _wireguard(ctx: _Ctx, lines: list[str]) -> None:
    iface = next((i for i, l in enumerate(lines, 1) if l.strip().lower() == "[interface]"), 0)
    if not iface or not any(re.match(r"\s*PrivateKey\s*=", l, re.I) for l in lines):
        return
    peers = sum(1 for l in lines if l.strip().lower() == "[peer]")
    psk = sum(1 for l in lines if re.match(r"\s*PresharedKey\s*=", l, re.I))
    if peers and psk >= peers:
        ctx.add("HYBRID-KEM", U.KEY_EXCHANGE, "QS-WG-PSK", iface, "[Interface]",
                "WireGuard tunnel uses pre-shared keys on every peer",
                "The Noise handshake is Curve25519, but the optional pre-shared key mixes in a "
                "symmetric secret, which WireGuard documents as its post-quantum mitigation.",
                fix="Keep the pre-shared keys secret and rotate them; consider a PQ key "
                    "exchange for PSK rotation (e.g. Rosenpass).", peers=peers)
    else:
        ctx.add("X25519", U.KEY_EXCHANGE, "QS-WG-NO-PSK", iface, "[Interface]",
                "WireGuard tunnel without pre-shared keys",
                f"{peers - psk if peers else 'Its'} peer(s) rely on the Curve25519 handshake alone.",
                fix="Add a `PresharedKey` to every [Peer] (wg genpsk), or run Rosenpass to "
                    "supply post-quantum pre-shared keys automatically.", peers=peers)


_IPSEC_LINE = re.compile(r"^\s*(?:proposals|esp_proposals|ike|esp)\s*=\s*([^#]+)", re.I)


def _ipsec(ctx: _Ctx, line: int, raw: str, value: str) -> None:
    tokens = _split(value.lower(), r"[\s,\-!]+")
    pq = [t for t in tokens if re.search(r"mlkem|kyber|frodo|bike|hqc|ke\d_", t)]
    classical = [t for t in tokens if re.match(r"(modp\d+|ecp\d+|curve25519|x25519|curve448|x448)", t)]
    if pq:
        ctx.add("HYBRID-KEM", U.KEY_EXCHANGE, "QS-IPSEC-PQ", line, raw,
                f"IKEv2 proposal includes a post-quantum key exchange ({', '.join(pq)})",
                "Additional key exchanges per RFC 9370.")
    elif classical:
        alg = "DH" if classical[0].startswith("modp") else "ECDH"
        ctx.add(alg, U.KEY_EXCHANGE, "QS-IPSEC-CLASSICAL", line, raw,
                "IKEv2 proposal uses classical key exchange only",
                f"Proposal groups: {', '.join(classical)}.",
                fix="Add an ML-KEM additional key exchange (RFC 9370), e.g. strongSwan 6 "
                    "`proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768`, or configure a "
                    "post-quantum pre-shared key (RFC 8784).")


# --------------------------------------------------------------------------- #

def scan_config(path: str, text: str) -> list[Finding]:
    ctx = _Ctx(path)
    lines = text.splitlines()
    name = os.path.basename(path).lower()
    has_tls_cert = False
    has_groups = False
    first_tls_line = 0
    saw_kex = False

    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue
        if re.match(r"\s*(ssl_certificate|SSLCertificateFile|tls\s|.*\bssl\s+crt\b)", raw, re.I):
            has_tls_cert = True
            first_tls_line = first_tls_line or lineno

        for regex, kind, label in _DIRECTIVES:
            m = regex.match(raw)
            if not m:
                continue
            value = m.group(1).strip()
            if kind == "groups":
                has_groups = True
                _tls_groups(ctx, lineno, stripped, value, label)
            elif kind == "protocols":
                _tls_protocols(ctx, lineno, stripped, set(_split(value)), label)
            elif kind == "apache-protocols":
                _tls_protocols(ctx, lineno, stripped, _apache_protocols(value), label)
            elif kind == "min-protocol":
                enabled = _min_protocol(value)
                if enabled:
                    _tls_protocols(ctx, lineno, stripped, enabled, label)
            elif kind == "ciphers":
                _tls_ciphers(ctx, lineno, stripped, value, label)
            break

        m = _SSH_DIRECTIVE.match(raw)
        if m:
            saw_kex = saw_kex or m.group(1).lower() == "kexalgorithms"
            _ssh(ctx, lineno, stripped, m.group(1), m.group(2))

        m = _IPSEC_LINE.match(raw)
        if m and re.search(r"aes|chacha|sha|modp|ecp|x25519|mlkem", m.group(1), re.I):
            _ipsec(ctx, lineno, stripped, m.group(1))

    _wireguard(ctx, lines)

    if has_tls_cert and not has_groups:
        ctx.add("ECDH", U.KEY_EXCHANGE, "QS-TLS-GROUPS-DEFAULT", first_tls_line,
                lines[first_tls_line - 1].strip(), "TLS key-exchange groups are not pinned",
                "This TLS server relies on library defaults: post-quantum key exchange is only "
                "offered if it is linked against OpenSSL 3.5+ (or BoringSSL / AWS-LC).",
                severity=Severity.MEDIUM,
                fix=_TLS_GROUP_FIX + " Then confirm with `qguard web <host>`.")
    if name == "sshd_config" and not saw_kex:
        ctx.add("X25519", U.KEY_EXCHANGE, "QS-SSH-KEX-DEFAULT", 0, "",
                "sshd KexAlgorithms not set",
                "Key exchange follows the OpenSSH default: hybrid post-quantum from 9.0 "
                "(sntrup761x25519) and 10.0 (mlkem768x25519), classical before that.",
                severity=Severity.LOW,
                fix="Confirm with `qguard ssh <host>`, or pin: " + _SSH_KEX_FIX)
    return ctx.findings
