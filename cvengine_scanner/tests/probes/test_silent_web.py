"""A web probe of which no request got an answer says so (``version_probes.run_batch``): an empty list without an error reads as "asked, and it states nothing",
and the cvENGINE server then counted a dead host as read."""
import unittest

from cvengine_scanner import contract
from cvengine_scanner.probes import version_probes
from cvengine_scanner.tests.probes.test_java_runtime import SCOPE, answer

try:
    from jsonschema import Draft202012Validator
except ImportError:  # pragma: no cover - the test extra installs it
    Draft202012Validator = None

HOST = 'app.example.com'
PROBES = sorted(version_probes.HTTP_PROBES)


def page(url, status=200):
    return {**answer(status, '<html><title>x</title></html>', {}), 'url': url}


def run(answer, probes=PROBES):
    target = {'probes': [{'id': name, 'host': HOST, 'probe': name, 'base': f'https://{HOST}', 'allowed': [HOST]} for name in probes], 'scope': SCOPE}
    result = version_probes.run_batch(target, probe=lambda url, policy=None, **kw: answer(url), sleep=lambda s: None)
    return {row['id']: row for row in result['probes']}, result


class SilentWebTests(unittest.TestCase):
    def test_no_answer_to_any_request_is_an_error_of_every_probe(self):
        for error in (TimeoutError('timed out'), ConnectionRefusedError('refused'), OSError('Name or service not known')):
            def dead(url, error=error):
                raise error
            rows, result = run(dead)
            self.assertEqual(set(rows), set(PROBES))
            for name, row in rows.items():
                with self.subTest(error=type(error).__name__, probe=name):
                    self.assertEqual((row['observations'], row.get('error')), ([], f'no answer: {type(error).__name__}'))
            if Draft202012Validator is not None:
                self.assertEqual(list(Draft202012Validator(contract.result_schema('http_probe')).iter_errors({'outcome': 'done', **result})), [])

    def test_a_host_that_answers_and_states_nothing_is_no_error(self):
        for status in (200, 404, 500):
            rows, _result = run(lambda url, status=status: page(url, status))
            self.assertEqual([name for name, row in rows.items() if 'error' in row], [], status)

    def test_one_answer_is_enough(self):
        def half(url):
            if url.endswith('/wp-login.php'):
                return page(url, 404)
            raise TimeoutError('timed out')
        rows, _result = run(half, probes=['wordpress-detect'])
        self.assertNotIn('error', rows['wordpress-detect'])

    def test_a_refused_destination_is_no_answer_either(self):
        def refused(url):
            raise ValueError('probe destination is not allowed')
        rows, _result = run(refused, probes=['headers-root'])
        self.assertEqual(rows['headers-root']['error'], 'no answer: ValueError')


if __name__ == '__main__':
    unittest.main()
