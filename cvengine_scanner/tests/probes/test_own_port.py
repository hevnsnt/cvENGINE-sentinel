"""The answer of a port is its own (``version_probes.same_origin``, ``own_answer``): a redirect to another port of the same name is not followed for a read that
names a port's software, a result says so (``own_port``), and an error page rule reads an error page only."""
import unittest

from cvengine_scanner import contract
from cvengine_scanner.probes import java_runtime, version_probes, version_read
from cvengine_scanner.probes.policy import ScopePolicy
from cvengine_scanner.tests.probes.test_java_runtime import SCOPE, answer

try:
    from jsonschema import Draft202012Validator
except ImportError:  # pragma: no cover - the test extra installs it
    Draft202012Validator = None

HOST = 'app.example.com'
TOMCAT = '<h3>Apache Tomcat/9.0.30</h3></body></html>'


class TwoPorts:
    """Port 80 is an Apache that sends everyone to the same name on 443, where nginx 1.27.5 answers. ``asked`` records every URL."""

    def __init__(self, status=404):
        self.asked, self.status = [], status

    def __call__(self, url, policy, **kwargs):
        self.asked.append(url)
        scheme, rest = url.split('://', 1)
        path = '/' + rest.partition('/')[2]
        if scheme == 'http' and path != '/stay' and path != '/moved':
            return {**answer(301, '', {'Server': 'Apache'}), 'url': url, 'location': f'https://{HOST}{path}'}
        if path == '/moved':
            return {**answer(302, '', {'Server': 'Apache'}), 'url': url, 'location': '/stay'}
        if path == '/stay':
            return {**answer(200, 'here', {'Server': 'Apache'}), 'url': url}
        return {**answer(self.status, '<html><hr><center>nginx/1.27.5</center></html>', {'Server': 'nginx/1.27.5'}), 'url': url}


class OwnPortTests(unittest.TestCase):
    def read(self, base, *paths, kind=version_read.KIND, read='text', web=None):
        web = web or TwoPorts()
        target = {'reads': [{'id': 'r', 'host': HOST, 'base': base, 'allowed': [HOST],
                             'requests': [{'path': p, 'read': read, 'headers': ['server']} for p in paths]}], 'scope': SCOPE}
        return version_read.run_batch(target, probe=web, sleep=lambda s: None, kind=kind), web

    def probe(self, probe_id, base, web=None):
        web = web or TwoPorts()
        target = {'probes': [{'id': 'p', 'host': HOST, 'probe': probe_id, 'base': base, 'allowed': [HOST]}], 'scope': SCOPE}
        return version_probes.run_batch(target, probe=web, sleep=lambda s: None), web

    def test_port_80_answers_with_its_own_redirect_and_443_is_not_asked(self):
        result, web = self.read(f'http://{HOST}', '/', '/missing')
        self.assertEqual([(a['status'], a['headers'], a['text']) for a in result['reads'][0]['answers']], [(301, {'server': 'Apache'}, '')] * 2)
        self.assertEqual(web.asked, [f'http://{HOST}/', f'http://{HOST}/missing'])
        self.assertIs(result['own_port'], True)

    def test_a_redirect_on_the_same_port_is_followed(self):
        result, web = self.read(f'http://{HOST}', '/moved')
        self.assertEqual([(a['status'], a['text']) for a in result['reads'][0]['answers']], [(200, 'here')])
        self.assertEqual(web.asked, [f'http://{HOST}/moved', f'http://{HOST}/stay'])

    def test_no_digest_is_read_from_a_redirect_that_was_not_followed(self):
        result, _web = self.read(f'http://{HOST}', '/icon.png', kind=version_read.DIGEST_KIND, read='digest')
        got = result['reads'][0]['answers'][0]
        self.assertTrue(got['redirected'])
        self.assertNotIn('digest', got)

    def test_the_probes_read_the_port_they_asked(self):
        for probe_id in ('headers-root', 'error-page', 'nginx-variants'):
            result, web = self.probe(probe_id, f'http://{HOST}')
            self.assertNotIn('1.27.5', [o['version'] for o in result['probes'][0]['observations']], probe_id)
            self.assertFalse([u for u in web.asked if u.startswith('https://')], probe_id)
            self.assertIs(result['own_port'], True)
        result, _web = self.probe('headers-root', f'http://{HOST}')
        self.assertIn('Apache HTTP Server', [o['product'] for o in result['probes'][0]['observations']])
        result, _web = self.probe('error-page', f'https://{HOST}')
        self.assertIn('1.27.5', [o['version'] for o in result['probes'][0]['observations']])

    def test_what_belongs_to_the_site_still_follows_to_the_site(self):
        _result, web = self.probe('wordpress-detect', f'http://{HOST}')
        self.assertIn(f'https://{HOST}/', web.asked)

    def test_an_explicit_default_port_is_the_same_port(self):
        self.assertTrue(version_probes.same_origin(f'https://{HOST}:443/a', f'https://{HOST}'))
        for other in (f'http://{HOST}/', f'https://{HOST}:8443/', 'https://www.example.com/', 'https://[bad'):
            self.assertFalse(version_probes.same_origin(other, f'https://{HOST}'), other)

    def test_a_try_later_is_asked_once_by_a_version_read(self):
        web = TwoPorts(status=503)
        self.read(f'https://{HOST}', '/', web=web)
        self.assertEqual(web.asked, [f'https://{HOST}/'])
        pauses = []
        version_probes.fetch(f'https://{HOST}/', ScopePolicy(SCOPE), probe=web, sleep=pauses.append)
        self.assertEqual(len(web.asked), 3)  # every other caller still asks a second time

    def test_a_java_page_of_another_port_is_not_this_ports(self):
        web = TwoPorts()
        java_runtime.run_batch({'web': [{'id': 'j', 'host': HOST, 'base': f'http://{HOST}', 'checks': ['actuator'], 'allowed': [HOST]}], 'scope': SCOPE},
                               probe=web, sleep=lambda s: None)
        self.assertTrue(web.asked)
        self.assertFalse([u for u in web.asked if u.startswith('https://')])

    @unittest.skipIf(Draft202012Validator is None, 'jsonschema is not installed')
    def test_the_results_are_in_contract(self):
        for kind, result in (('version_read', self.read(f'http://{HOST}', '/')[0]), ('http_probe', self.probe('headers-root', f'http://{HOST}')[0])):
            errors = list(Draft202012Validator(contract.result_schema(kind)).iter_errors({'outcome': 'done', **result}))
            self.assertEqual(errors, [], kind)


class ErrorPageRuleTests(unittest.TestCase):
    def versions(self, body, status=404):
        found = version_probes.apply_rules(version_probes.BY_ID['error-page'], [{'status': status, 'headers': {}, 'body': body, 'title': ''}])
        return [(o['product'], o['version']) for o in found if o['version']]

    def test_a_page_that_mentions_a_server_is_no_reading(self):
        for body in ('<p>Known issue: Apache Tomcat/9.0.1 fails to start.</p>', '<p>Apache/2.4.1 (Unix) Server at the origin.</p>',
                     '<p>We are Powered by Jetty:// 9.4.1 and more</p>'):
            for status in (200, 404):
                self.assertEqual(self.versions(body, status), [], body)

    def test_the_servers_own_error_page_is_read_and_the_same_page_answered_200_is_not(self):
        pages = {TOMCAT: ('Apache Tomcat', '9.0.30'), '<address>Apache/2.4.41 (Ubuntu) Server at app.example.com Port 80</address>': ('Apache HTTP Server', '2.4.41'),
                 '<hr><a href="http://eclipse.org/jetty">Powered by Jetty:// 9.4.31.v20200723</a><hr/>': ('Jetty', '9.4.31.v20200723')}
        for body, expected in pages.items():
            self.assertEqual(self.versions(body), [expected])
            self.assertEqual(self.versions(body, 200), [])


if __name__ == '__main__':
    unittest.main()
