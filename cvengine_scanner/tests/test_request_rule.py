"""The rule for a check nobody judged (``cvengine_scanner.request_rule``): one plain page and nothing else. The cvENGINE server carries the same file and
tests it against the same corpus (its ``tests.test_request_rule``)."""
import json
import pathlib
import tempfile
import unittest
from unittest import mock

from cvengine_scanner import contract, request_rule

CASES = [c for c in json.loads((contract.FIXTURES / 'checks' / 'corpus.json').read_text(encoding='utf-8'))['cases'] if 'unjudged' in c]


class RuleTests(unittest.TestCase):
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
