"""The key exchange handshake reader (``cvengine_scanner.probes.key_exchange``), against OpenSSL 3.5 ``-brief`` reports recorded from real handshakes.

The fixtures in ``fixtures/key_exchange`` were recorded with the Sentinel image's own OpenSSL against: pq.cloudflareresearch.com (a public endpoint
published to test post-quantum key agreement), and throwaway local servers: OpenSSL 3.0 (no ML-KEM group: classical), OpenSSL 3.5 with its default
groups (hybrid), OpenSSL 3.5 that supports the hybrid group but prefers X25519 (``-serverpref``: a browser gets classical), a TLS 1.2 only server, and a
TLS 1.0 only server (no handshake for a modern client). Private addresses were replaced by documentation addresses.
"""
import unittest

from cvengine_scanner import contract
from cvengine_scanner.probes import key_exchange

FIXTURES = contract.FIXTURES / 'key_exchange'


def recorded(name):
    return (FIXTURES / f'{name}.txt').read_text(encoding='utf-8')


class ParseTests(unittest.TestCase):
    def test_the_public_test_endpoint_selects_the_hybrid_group(self):
        got = key_exchange.parse(recorded('cloudflare'), 0)
        self.assertEqual((got['protocol'], got['group'], got['hybrid']), ('TLSv1.3', 'X25519MLKEM768', True))
        self.assertEqual(got['signature_type'], 'ecdsa_secp256r1_sha256')
        self.assertIn('Negotiated TLS1.3 group: X25519MLKEM768', got['lines'])
        self.assertEqual(got['offered'], ['X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1'])
        self.assertNotIn('error', got)

    def test_a_server_without_ml_kem_selects_x25519(self):
        got = key_exchange.parse(recorded('classic'), 0)
        self.assertEqual((got['protocol'], got['group'], got['hybrid']), ('TLSv1.3', 'X25519', False))
        self.assertIn('Peer Temp Key: X25519, 253 bits', got['lines'])

    def test_a_server_that_supports_but_does_not_prefer_the_hybrid_group_is_classical_for_a_browser(self):
        got = key_exchange.parse(recorded('pref'), 0)
        self.assertEqual((got['group'], got['hybrid']), ('X25519', False))

    def test_a_default_openssl_35_server_selects_the_hybrid_group(self):
        got = key_exchange.parse(recorded('hybrid'), 0)
        self.assertEqual((got['group'], got['hybrid']), ('X25519MLKEM768', True))

    def test_tls_12_reports_its_ecdhe_group(self):
        got = key_exchange.parse(recorded('tls12'), 0)
        self.assertEqual((got['protocol'], got['cipher'], got['group'], got['hybrid']), ('TLSv1.2', 'ECDHE-RSA-AES256-GCM-SHA384', 'X25519', False))
        self.assertNotIn('Supported Elliptic Curve Point Formats: uncompressed:ansiX962_compressed_prime:ansiX962_compressed_char2', got['lines'])

    def test_no_handshake_is_an_error_never_classical(self):
        got = key_exchange.parse(recorded('weak'), 1)
        self.assertEqual(set(got), {'offered', 'error'})
        self.assertIn('alert protocol version', got['error'])
        self.assertEqual(key_exchange.parse('', 1), {'offered': list(key_exchange.OFFERED), 'error': 'no handshake (exit 1)'})

    def test_other_temp_key_shapes(self):
        base = 'CONNECTION ESTABLISHED\nProtocol version: TLSv1.2\nCiphersuite: X\n'
        self.assertEqual(key_exchange.parse(base + 'Peer Temp Key: ECDH, prime256v1, 256 bits\n')['group'], 'prime256v1')
        self.assertEqual(key_exchange.parse(base + 'Peer Temp Key: DH, 2048 bits\n')['group'], 'DH 2048 bits')
        rsa = key_exchange.parse(base)  # RSA key transport: no temporary key, no group
        self.assertEqual((rsa['group'], rsa['hybrid']), ('', False))
        draft = key_exchange.parse(base + 'Negotiated TLS1.3 group: X25519Kyber768Draft00\n')
        self.assertEqual((draft['group'], draft['hybrid']), ('X25519Kyber768Draft00', False))  # the withdrawn draft is named, not counted as hybrid

    def test_everything_is_clipped_to_the_contract(self):
        noisy = 'CONNECTION ESTABLISHED\n' + ''.join(f'Protocol version: {"v" * 500}\nCiphersuite: {"c" * 500}\n' for _ in range(40))
        got = key_exchange.parse(noisy + 'Negotiated TLS1.3 group: ' + 'g' * 500)
        self.assertLessEqual(len(got['lines']), key_exchange.MAX_LINES)
        self.assertTrue(all(len(line) <= key_exchange.LINE_LEN for line in got['lines']))
        self.assertEqual((len(got['protocol']), len(got['cipher']), len(got['group'])), (20, 100, 60))


class ArgvTests(unittest.TestCase):
    def test_the_one_command_line(self):
        self.assertEqual(key_exchange.argv('www.example.test', '192.0.2.10', 443),
                         ['openssl', 's_client', '-brief', '-connect', '192.0.2.10:443', '-servername', 'www.example.test',
                          '-groups', '*X25519MLKEM768:*X25519:secp256r1:secp384r1'])

    def test_an_address_target_sends_no_server_name_and_ipv6_is_bracketed(self):
        got = key_exchange.argv('2001:db8::1', '2001:db8::1', 8443)
        self.assertIn('[2001:db8::1]:8443', got)
        self.assertNotIn('-servername', got)

    def test_starttls_and_proxy(self):
        got = key_exchange.argv('mail.example.test', '192.0.2.25', 25, starttls='smtp', proxy='proxy.example.test:3128')
        self.assertEqual(got[-4:], ['-starttls', 'smtp', '-proxy', 'proxy.example.test:3128'])

    def test_anything_else_is_refused(self):
        for bad in ((('www.example.test', 'www.example.test', 443), {}), (('host; id', '192.0.2.1', 443), {}), (('h.example.test', '192.0.2.1', 0), {}),
                    (('h.example.test', '192.0.2.1', True), {}), (('h.example.test', '192.0.2.1', 25), {'starttls': 'smtp; id'}),
                    (('h.example.test', '192.0.2.1', 443), {'proxy': 'user:pass@proxy:3128'})):
            with self.subTest(bad=bad), self.assertRaises(key_exchange.ArgvError):
                key_exchange.argv(*bad[0], **bad[1])

    def test_every_starttls_name_the_server_sends_has_a_dialog(self):
        # the server's cveFeed.tls_audit.STARTTLS_PORTS values
        for name in ('smtp', 'imap', 'pop3', 'ftp', 'ldap', 'xmpp', 'xmpp-server', 'postgres', 'mysql', 'nntp', 'sieve', 'lmtp', 'irc'):
            self.assertIn(name, key_exchange.STARTTLS)


class ContractTests(unittest.TestCase):
    def test_every_parsed_fixture_fits_the_contract(self):
        from jsonschema import Draft202012Validator
        check = Draft202012Validator(contract.result_schema('testssl'))
        for name in ('cloudflare', 'classic', 'pref', 'hybrid', 'tls12', 'weak'):
            with self.subTest(name=name):
                result = {'outcome': 'done', 'items': [], 'handshake': True, 'key_exchange': key_exchange.parse(recorded(name), 0)}
                self.assertEqual(list(check.iter_errors(result)), [])
        self.assertFalse(check.is_valid({'outcome': 'done', 'items': [], 'key_exchange': {'offered': [], 'secret': 'x'}}))


if __name__ == '__main__':
    unittest.main()
