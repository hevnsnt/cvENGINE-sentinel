"""The rule for a check nobody judged (``cvengine_scanner.request_rule``): pages known to be read and nothing else. The cvENGINE server carries the same file and
tests it against the same corpus (its ``tests.test_request_rule``)."""
import hashlib
import json
import pathlib
import tempfile
import unittest
from unittest import mock

from cvengine_scanner import check_allowlist, checks, contract, request_rule

CASES = [c for c in json.loads((contract.FIXTURES / 'checks' / 'corpus.json').read_text(encoding='utf-8'))['cases'] if 'unjudged' in c]
# The sha256 of the five files both repositories ship, in this order. The test suite of the other repository holds the same line: change both together.
SHARED = ('request_rule.py', 'check_allowlist.py', 'data/read_pages.json', 'data/check_judgments.json', 'corpus.json')
SHARED_SHA256 = 'cd092205fd789f2c01177b95e0ff018609e70ab76b466bb25415b7e2fb19f291'


class RuleTests(unittest.TestCase):
    def test_the_files_both_repositories_ship_are_the_ones_the_other_one_has(self):
        here = pathlib.Path(request_rule.__file__).parent
        found = hashlib.sha256(b''.join((contract.FIXTURES / 'checks' / name if name == 'corpus.json' else here / name).read_bytes() for name in SHARED)).hexdigest()
        self.assertEqual(found, SHARED_SHA256, 'copy the changed file to the cvENGINE server and write this digest in the tests of both')

    def test_a_page_that_is_not_listed_is_refused_for_that_and_not_for_a_word(self):
        cases = [c for c in CASES if c['name'].startswith('unjudged_unlisted_')]
        self.assertGreaterEqual(len(cases), 40)
        for case in cases:
            with self.subTest(case=case['name']):
                self.assertIn('not on the list of pages known to only be read', request_rule.problem(case['template']))

    def test_a_target_with_a_path_of_its_own_is_refused(self):
        text = next(c['template'] for c in CASES if c['name'] == 'unjudged_plain_front_page')
        for target in ('www.example.com', 'www-1.example-2.com', '1-2.example.com', 'HTTPS://www.example.com', 'www.example.com:8443', 'https://www.example.com', 'https://www.example.com/', 'http://192.0.2.1:8080', '[2001:db8::1]:443'):
            self.assertEqual(request_rule.problem(text, [target]), '', target)
        for target in ('https://www.example.com/reboot', 'www.example.com/reboot', 'https://www.example.com/?cmd=1', 'https://www.example.com#a', 'https://a@www.example.com', 'https://', '', None, 'gopher://www.example.com',
                       'file://www.example.com', 'ftp://www.example.com:21', '//www.example.com', 'www.example.com,192.0.2.9', 'www.example.com;192.0.2.9', '192.0.2.1-192.0.2.254',
                       '192.0.2.1-254', '192.0.2.0/24', 'https://192.0.2.1-9:443'):
            self.assertIn('target', request_rule.problem(text, ['www.example.com', target]), target)

    def test_every_case_of_the_shared_corpus(self):
        self.assertGreaterEqual(sum(not c['unjudged'] for c in CASES), 70)
        self.assertGreaterEqual(sum(c['unjudged'] for c in CASES), 15)
        for case in CASES:
            with self.subTest(case=case['name']):
                problem = request_rule.problem(case['template'])
                self.assertEqual(problem == '', case['unjudged'], problem)
                self.assertTrue(not problem or problem.startswith('template not validated: '), problem)

    def test_a_judgment_holds_for_exactly_its_text_and_only_from_a_person_or_a_fixed_reading(self):
        text = next(c['template'] for c in CASES if c['name'] == 'unjudged_control_delete_first_word')
        self.addCleanup(request_rule._entries.cache_clear)
        for row, holds in (({'by': 'person', 'why': 'read'}, True), ({'by': 'reading', 'why': 'read'}, True), ({'by': 'ai', 'why': 'read'}, False),
                           ({'by': 'person', 'why': ' '}, False), ({'why': 'read'}, False), (True, False)):
            with self.subTest(row=row), tempfile.TemporaryDirectory() as folder:
                path = pathlib.Path(folder) / 'check_judgments.json'
                path.write_text(json.dumps({'checks': {request_rule.digest(text): row}}), encoding='utf-8')
                request_rule._entries.cache_clear()
                with mock.patch.object(request_rule, 'JUDGMENTS', path):
                    self.assertEqual(request_rule.problem(text) == '', holds)
                    self.assertTrue(request_rule.problem(text + '\n'))

    def test_the_shipped_list_is_readable_and_every_entry_counts(self):
        request_rule._entries.cache_clear()
        self.assertEqual(set(json.loads(request_rule.JUDGMENTS.read_text(encoding='utf-8'))['checks']), set(request_rule._entries()))

    def test_it_refuses_and_never_raises(self):
        for text in (None, '', 'id: [', '- a', 'id: x\nhttp: 1\n'):
            with self.subTest(text=text):
                self.assertTrue(request_rule.problem(text))


class NamesOfTheTargetTests(unittest.TestCase):
    """A check may not give a value to a name nuclei fills from the target: a later step would go to another host or port."""
    PAGE = 'id: cve-2026-99999\ninfo: {name: Sample, author: x, severity: high}\n%shttp:\n  - method: GET\n    path: ["{{BaseURL}}/login"]\n%s    matchers:\n      - type: word\n        words: [x]\n'

    def extractor(self, name, internal='true'):
        return self.PAGE % ('', f'    extractors:\n      - {{type: regex, name: {name}, internal: {internal}, regex: ["v[0-9]+"]}}\n')

    def refused(self, text):
        """By the rule for every check (also an installed template) and by the one for a text nobody judged."""
        return [bool(gate(text)) for gate in (checks.check_problem, request_rule.problem)]

    def test_no_extractor_and_no_variable_takes_such_a_name_in_any_letter_case(self):
        self.assertEqual(len(check_allowlist.TARGET_NAMES), 16)
        for name in sorted(check_allowlist.TARGET_NAMES) + ['randstr', 'randstr_1']:
            for spelled in {name, name.lower(), name.upper(), name.swapcase(), f'"{name} "'} - {'hostname'}:
                texts = [self.extractor(spelled, internal) for internal in ('true', 'false')] + [self.PAGE % (f'variables:\n  {spelled}: x\n', '')]
                for text in texts:
                    with self.subTest(name=spelled, text=text):
                        self.assertEqual(self.refused(text), [True, True])

    def test_no_judgment_lifts_it(self):
        for text in (self.extractor('Host'), self.extractor('hostname'), self.PAGE % ('constants:\n  Port: "1"\n', ''), self.PAGE % ('', '    payloads:\n      BaseURL: [x]\n')):
            with self.subTest(text=text), mock.patch.object(request_rule, 'judged', return_value=True):
                self.assertIn('fills from the target', request_rule.problem(text))

    def test_a_name_of_its_own_passes(self):
        for name in ('version', 'release_host', 'hosts', 'ports', 'ip_address'):
            with self.subTest(name=name):
                self.assertEqual(self.refused(self.extractor(name)), [False, False])

    def test_an_installed_template_may_read_a_text_under_hostname_in_lower_case(self):
        self.assertEqual(self.refused(self.extractor('hostname')), [False, True])  # nuclei tells letter cases apart; two installed templates do this


if __name__ == '__main__':
    unittest.main()
