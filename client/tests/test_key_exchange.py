"""The key exchange handshake a ``testssl`` task makes after testssl.sh (``client.tools.run_key_exchange``): one OpenSSL ``s_client`` run with a fixed
argv, through testssl.sh's own proxy decision, never on a print port, never after a run with no handshake, and never fatal to the task."""
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from client import tools

RECORDED = Path(__file__).resolve().parents[2] / 'cvengine_scanner' / 'fixtures' / 'key_exchange'


class _Proc:
    pid = 4242

    def __init__(self, argv, text='', code=0, slow=False, **kwargs):
        import io
        self.argv, self.kwargs, self.returncode, self.slow = argv, kwargs, code, slow
        self.stdout = io.BytesIO(text.encode())

    def wait(self, timeout=None):
        if self.slow:
            self.slow = False
            raise subprocess.TimeoutExpired('openssl', timeout)
        return self.returncode

    def poll(self):
        return self.returncode


class RunKeyExchangeTests(unittest.TestCase):
    def run_with(self, text, code=0, **kw):
        seen = {}

        def popen(argv, **kwargs):
            seen['argv'], seen['kwargs'] = argv, kwargs
            return _Proc(argv, text, code, **kw)
        with mock.patch('client.tools.subprocess.Popen', side_effect=popen), mock.patch('client.tools.os.killpg'):
            got = tools.run_key_exchange('www.example.test', '8.8.8.8', 443)
        return got, seen

    def test_one_fixed_handshake_and_its_reading(self):
        got, seen = self.run_with((RECORDED / 'cloudflare.txt').read_text(encoding='utf-8'))
        self.assertEqual(seen['argv'], ['openssl', 's_client', '-brief', '-connect', '8.8.8.8:443', '-servername', 'www.example.test', '-groups',
                                        '*X25519MLKEM768:*X25519:secp256r1:secp384r1'])
        self.assertIs(seen['kwargs']['stdin'], subprocess.DEVNULL)  # nothing is sent after the handshake
        self.assertEqual(seen['kwargs']['stderr'], subprocess.STDOUT)  # -brief writes its report to stderr
        self.assertTrue(seen['kwargs']['start_new_session'])
        self.assertEqual((got['group'], got['hybrid']), ('X25519MLKEM768', True))

    def test_a_classical_server(self):
        got, _ = self.run_with((RECORDED / 'pref.txt').read_text(encoding='utf-8'))
        self.assertEqual((got['group'], got['hybrid']), ('X25519', False))

    def test_a_refused_handshake_or_a_timeout_is_an_error_not_classical(self):
        got, _ = self.run_with((RECORDED / 'weak.txt').read_text(encoding='utf-8'), code=1)
        self.assertEqual(set(got), {'offered', 'error'})
        got, _ = self.run_with('', slow=True)
        self.assertEqual(got['error'], 'no handshake within 20 seconds')

    def test_a_print_port_or_a_bad_starttls_never_starts_openssl(self):
        with mock.patch('client.tools.subprocess.Popen') as popen:
            for port, starttls in ((9100, None), (515, None), (25, 'smtp; id')):
                got = tools.run_key_exchange('www.example.test', '8.8.8.8', port, starttls)
                self.assertIn('error', got)
        popen.assert_not_called()

    def test_the_testssl_proxy_is_used(self):
        with mock.patch('client.tools._proxy_args', return_value=['--proxy', 'proxy.example.test:3128']):
            _, seen = self.run_with((RECORDED / 'classic.txt').read_text(encoding='utf-8'))
        self.assertEqual(seen['argv'][-2:], ['-proxy', 'proxy.example.test:3128'])

    def test_a_proxy_that_does_not_suit_is_an_error_and_no_direct_run(self):
        with mock.patch('client.tools._proxy_args', side_effect=tools.TargetError('no proxy suits')), mock.patch('client.tools.subprocess.Popen') as popen:
            got = tools.run_key_exchange('www.example.test', '8.8.8.8', 443)
        self.assertEqual(got['error'], 'no proxy suits')
        popen.assert_not_called()


class TestsslCarriesTheHandshakeTests(unittest.TestCase):
    class _Testssl:
        pid = 98765

        def __init__(self, argv, report, **kwargs):
            import json
            self.returncode = 0
            with open(argv[argv.index('--jsonfile') + 1], 'w', encoding='utf-8') as handle:
                json.dump(report, handle)

        def communicate(self, timeout=None):
            return ('', '')

    def run_testssl(self, report):
        with mock.patch('client.tools.subprocess.Popen', side_effect=lambda argv, **kw: self._Testssl(argv, report, **kw)), \
                mock.patch('client.tools.run_key_exchange', return_value={'offered': ['X25519MLKEM768'], 'group': 'X25519', 'hybrid': False}) as kex:
            return tools.run_testssl('www.example.test', '8.8.8.8', 443, starttls=None), kex

    def test_a_run_with_a_handshake_carries_the_key_exchange(self):
        got, kex = self.run_testssl([{'id': 'TLS1_3', 'severity': 'OK', 'finding': 'offered with final'},
                                     {'id': 'FS_KEMs', 'severity': 'LOW', 'finding': 'No KEMs offered'}])
        kex.assert_called_once_with('www.example.test', '8.8.8.8', 443, None, register=None)
        self.assertEqual(got['key_exchange'], {'offered': ['X25519MLKEM768'], 'group': 'X25519', 'hybrid': False})
        self.assertIn({'id': 'FS_KEMs', 'severity': 'LOW', 'finding': 'No KEMs offered', 'cve': ''}, got['items'])

    def test_a_run_with_no_handshake_asks_nothing_more(self):
        got, kex = self.run_testssl([{'id': 'TLS1_3', 'severity': 'OK', 'finding': 'not offered'}])
        kex.assert_not_called()
        self.assertNotIn('key_exchange', got)


if __name__ == '__main__':
    unittest.main()
