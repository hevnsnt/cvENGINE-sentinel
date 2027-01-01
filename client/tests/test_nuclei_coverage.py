"""Which targets of a nuclei run answered throughout, and which ones nuclei gave up on in the middle (``parsers.nuclei_coverage``). The server ends a finding that
was not reported again only when that is certain."""
import json
import unittest
from unittest import mock

from client import tools
from cvengine_scanner import flags
from cvengine_scanner.parsers import NUCLEI_GIVES_UP_AFTER, nuclei_coverage, nuclei_had_callbacks, parse_nuclei_errors

HOST = '192.0.2.10'
SLOW = 'context deadline exceeded (Client.Timeout exceeded while awaiting headers)'


def log(*rows):
    return parse_nuclei_errors('\n'.join(json.dumps({'template': 't', 'type': 'http', 'input': HOST, 'address': f'{HOST}:{port}', 'error': text}) for port, text in rows))


def hit(url=f'https://{HOST}/login', **extra):
    return {'host': HOST, 'matched_at': url, **extra}


class CoverageTests(unittest.TestCase):
    def test_a_target_with_a_finding_and_no_failed_request_answered(self):
        self.assertEqual(nuclei_coverage([HOST], log(), [hit()]), ([HOST], []))
        # one web port refused and the other answered: a finding on the first was not looked for, so not "answered throughout", and nuclei did not give up on the host
        self.assertEqual(nuclei_coverage([HOST], log((80, 'connection refused')), [hit()]), ([], []))
        self.assertEqual(nuclei_coverage([f'{HOST}:443'], log((80, 'connection refused')), [hit()]), ([f'{HOST}:443'], []))  # only 443 was the target
        self.assertEqual(nuclei_coverage([HOST], log((8009, 'connection refused')), [hit(port=443)]), ([HOST], []))  # only a template asked for that one

    def test_a_target_that_stopped_answering_after_a_finding_is_cut_off(self):
        refused = 'cause="dial tcp 192.0.2.10:443: connect: connection refused"'
        self.assertEqual(nuclei_coverage([HOST], log((443, refused)), [hit()]), ([], [HOST]))  # nuclei drops it at the first one
        self.assertEqual(nuclei_coverage([HOST], log(*[(443, SLOW)] * NUCLEI_GIVES_UP_AFTER), [hit()]), ([], [HOST]))
        self.assertEqual(nuclei_coverage([f'{HOST}:8443'], log((8443, refused), (8443, 'malformed response')), []), ([], [f'{HOST}:8443']))

    def test_what_is_not_certain_is_in_neither_list(self):
        for errors, findings in ((log((443, SLOW)), [hit()]), (log(), []), (log((80, 'connection refused'), (443, 'malformed response')), [])):
            self.assertEqual(nuclei_coverage([HOST], errors, findings), ([], []))

    def test_a_missing_interactsh_client_means_no_callbacks(self):
        self.assertTrue(nuclei_had_callbacks(log((443, SLOW))))
        self.assertFalse(nuclei_had_callbacks(log((443, 'interactsh client not initialized'))))


class RunTests(unittest.TestCase):
    def run_nuclei(self, rows=(), findings=True, oast=(), **kwargs):
        def fake_run(argv, timeout, register=None, **kw):
            with open(argv[argv.index('-elog') + 1], 'w', encoding='utf-8') as handle:
                handle.write('\n'.join(json.dumps({'input': HOST, 'address': f'{HOST}:{port}', 'error': text}) for port, text in rows))
            return json.dumps({'template-id': 'a', 'info': {'name': 'a', 'severity': 'info'}, 'host': HOST, 'matched-at': f'https://{HOST}/'}) if findings else ''
        with mock.patch('client.tools._run', side_effect=fake_run), mock.patch('client.tools.nuclei_oast_flags', return_value=list(oast)), \
                mock.patch('client.tools._judged_targets', side_effect=lambda targets, resolve, external: (list(targets), {})), \
                mock.patch('client.tools._credential_exclusion', return_value=(None, 0, 0)):
            return tools.run_nuclei([HOST], **kwargs)

    def test_the_result_says_who_answered_and_whether_callbacks_were_on(self):
        out = self.run_nuclei()
        self.assertEqual((out['answered'], out['callbacks'], out['unreachable']), ([HOST], True, []))
        self.assertIs(self.run_nuclei(oast=['-ni'])['callbacks'], False)
        self.assertIs(self.run_nuclei(rows=[(443, 'interactsh client not initialized')])['callbacks'], False)

    def test_a_target_nuclei_gave_up_on_is_not_fully_checked_and_keeps_its_findings(self):
        out = self.run_nuclei(rows=[(443, 'dial tcp: connection refused')])
        self.assertEqual((out['answered'], out['unreachable'], len(out['findings'])), ([], [HOST], 1))
        self.assertEqual(out['not_checked'], [{'target': HOST, 'reason': tools.CUT_OFF_REASON}])

    def test_the_web_runs_use_nuclei_s_own_limit(self):
        self.assertNotIn('-mhe', flags.nuclei_web_flags())  # else NUCLEI_GIVES_UP_AFTER must follow it


if __name__ == '__main__':
    unittest.main()
