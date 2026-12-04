"""Which key exchange a TLS server chooses when a client offers the post-quantum hybrid group first, as current browsers do (the ``key_exchange``
part of a ``testssl`` result, contract 15).

testssl.sh already reports the groups a server supports (its ``FS_KEMs`` and ``FS_ECDHE_curves`` items). What a browser actually gets also depends on
the server's own preference: a server can support ``X25519MLKEM768`` and still choose ``X25519`` when a client offers both. So the Sentinel makes ONE
ordinary TLS handshake with the image's OpenSSL (3.5 or later), offering ``X25519MLKEM768`` and ``X25519`` key shares followed by the two NIST curves,
the way a current browser does, and records the group the server selected. Nothing else is sent: no request, no data after the handshake, no second
connection. With STARTTLS the client speaks only the protocol's own upgrade dialog (the same one testssl.sh speaks) before the handshake.

This module is the pure half: the fixed command line and the reader of OpenSSL's ``-brief`` report. It opens no connection.

Rules the reader keeps:

- A handshake that did not complete is an error with the reason, never \"classical\": the server was not measured.
- The selected group is what OpenSSL printed (``Negotiated TLS1.3 group`` for a key encapsulation group, ``Peer Temp Key`` for a classical one); a
  TLS 1.2 session with no temporary key used RSA key transport and has no group (``group`` empty, ``hybrid`` false).
- ``hybrid`` is true only for a standardized ML-KEM hybrid group (FIPS 203). The withdrawn draft ``X25519Kyber768Draft00`` is reported by name and is
  not counted as hybrid.
- Every string is clipped to the contract's bounds; the verbatim lines kept as evidence are the ones that state the protocol, the cipher, the group
  and the signature, nothing the server chose to print.
"""
import ipaddress
import re

OPENSSL_BIN = 'openssl'
# The groups offered, in a current browser's order: key shares are sent for the two marked with a star (the hybrid group and X25519), so a server that
# prefers X25519 can pick it without a retry, exactly as it would for Chrome or Firefox.
OFFERED = ('X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1')
GROUPS_ARG = '*X25519MLKEM768:*X25519:secp256r1:secp384r1'
# The standardized hybrid and pure ML-KEM groups (IANA TLS Supported Groups: 0x11EC X25519MLKEM768, 0x11EB SecP256r1MLKEM768, 0x11ED SecP384r1MLKEM1024,
# 0x0200 to 0x0202 MLKEM512/768/1024)
HYBRID_GROUPS = frozenset({'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'MLKEM512', 'MLKEM768', 'MLKEM1024'})
# The STARTTLS dialogs OpenSSL's s_client speaks, by the names testssl.sh uses for the same protocols (cveFeed.tls_audit.STARTTLS_PORTS)
STARTTLS = frozenset({'smtp', 'pop3', 'imap', 'ftp', 'xmpp', 'xmpp-server', 'irc', 'postgres', 'mysql', 'lmtp', 'nntp', 'sieve', 'ldap'})
TIMEOUT = 20  # seconds for the one handshake, the connection included
MAX_OUTPUT = 64 * 1024  # of OpenSSL's report; more is not read
MAX_LINES = 12
LINE_LEN = 200
ERROR_LEN = 200
TEXT_LEN = {'protocol': 20, 'cipher': 100, 'group': 60, 'signature_type': 80}

_KEPT = ('Protocol version:', 'Ciphersuite:', 'Negotiated TLS1.3 group:', 'Peer Temp Key:', 'Signature type:', 'Hash used:')
_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$')


class ArgvError(ValueError):
    """The handshake was asked for something this module does not build."""


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def argv(host, ip, port, starttls=None, proxy=None):
    """The one command line there is: ``openssl s_client -brief -connect IP:PORT [-servername HOST] -groups GROUPS [-starttls P] [-proxy H:P]``.

    ``ip`` is the address the caller already vetted (the connection never resolves a name), ``host`` the name sent as SNI (left out for an address),
    ``starttls`` one of ``STARTTLS``, ``proxy`` a plain ``host:port`` HTTP proxy (the one testssl.sh would use). Anything else raises ``ArgvError``."""
    if not _is_ip(str(ip)):
        raise ArgvError(f'not an address: {str(ip)[:60]!r}')
    if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        raise ArgvError(f'not a usable port: {port!r}')
    address = f'[{ip}]:{port}' if ':' in str(ip) else f'{ip}:{port}'
    out = [OPENSSL_BIN, 's_client', '-brief', '-connect', address]
    name = str(host or '').strip().rstrip('.')
    if name and not _is_ip(name):
        if not _NAME.fullmatch(name):
            raise ArgvError(f'not a usable server name: {name[:60]!r}')
        out += ['-servername', name]
    out += ['-groups', GROUPS_ARG]
    if starttls:
        if starttls not in STARTTLS:
            raise ArgvError(f'no STARTTLS dialog for {str(starttls)[:30]!r}')
        out += ['-starttls', starttls]
    if proxy:
        if not re.fullmatch(r'[A-Za-z0-9.\-\[\]:]{1,300}', str(proxy)) or '@' in str(proxy):
            raise ArgvError('not a usable proxy')
        out += ['-proxy', str(proxy)]
    return out


def _clip(value, limit):
    text = ' '.join(str(value or '').split())
    return text[:limit]


def parse(text, returncode=None):
    """``{offered, protocol, cipher, group, hybrid, signature_type, lines}`` from OpenSSL's ``-brief`` report of one handshake, or
    ``{offered, error}`` when the handshake did not complete. ``text`` is what the run printed (stdout and stderr together)."""
    text = str(text or '')[:MAX_OUTPUT]
    offered = list(OFFERED)
    if 'CONNECTION ESTABLISHED' not in text:
        reason = next((line.strip() for line in text.splitlines() if 'error' in line.lower() or 'alert' in line.lower()), '')
        if not reason:
            reason = f'no handshake (exit {returncode})' if returncode is not None else 'no handshake'
        return {'offered': offered, 'error': _clip(reason, ERROR_LEN)}
    found, lines = {}, []
    for raw in text.splitlines():
        line = raw.strip()
        for prefix in _KEPT:
            if line.startswith(prefix):
                value = line[len(prefix):].strip()
                found.setdefault(prefix, value)
                if len(lines) < MAX_LINES:
                    lines.append(_clip(line, LINE_LEN))
    group = found.get('Negotiated TLS1.3 group:', '')
    if not group and found.get('Peer Temp Key:'):
        parts = [p.strip() for p in found['Peer Temp Key:'].split(',')]
        # "X25519, 253 bits" | "ECDH, prime256v1, 256 bits" | "DH, 2048 bits"
        if parts[0] == 'ECDH' and len(parts) > 1:
            group = parts[1]
        elif parts[0] == 'DH' and len(parts) > 1:
            group = f'DH {parts[1]}'
        else:
            group = parts[0]
    signature = found.get('Signature type:', '')
    return {'offered': offered, 'protocol': _clip(found.get('Protocol version:', ''), TEXT_LEN['protocol']),
            'cipher': _clip(found.get('Ciphersuite:', ''), TEXT_LEN['cipher']), 'group': _clip(group, TEXT_LEN['group']),
            'hybrid': group in HYBRID_GROUPS, 'signature_type': _clip(signature, TEXT_LEN['signature_type']), 'lines': lines}
