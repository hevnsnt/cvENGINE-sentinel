"""The rule for a check nobody judged (``cvengine_scanner.request_rule``): pages known to be read and nothing else. The cvENGINE server carries the same file and
tests it against the same corpus (its ``tests.test_request_rule``)."""
import hashlib
import json
import pathlib
import tempfile
import unittest
from unittest import mock

from cvengine_scanner import contract, request_rule

CASES = [c for c in json.loads((contract.FIXTURES / 'checks' / 'corpus.json').read_text(encoding='utf-8'))['cases'] if 'unjudged' in c]
# The sha256 of the four files both repositories ship, in this order. The test suite of the other repository holds the same line: change both together.
SHARED = ('request_rule.py', 'data/read_pages.json', 'data/check_judgments.json', 'corpus.json')
SHARED_SHA256 = '34de50055995072d24cf1ace98023f9eebd4ef21212e78a08669d6ba0726c22d'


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
        for target in ('www.example.com', 'www.example.com:8443', 'https://www.example.com', 'https://www.example.com/', 'http://192.0.2.1:8080', '[2001:db8::1]:443'):
            self.assertEqual(request_rule.problem(text, [target]), '', target)
        for target in ('https://www.example.com/reboot', 'www.example.com/reboot', 'https://www.example.com/?cmd=1', 'https://www.example.com#a', 'https://a@www.example.com', 'https://', '', None):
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


if __name__ == '__main__':
    unittest.main()
