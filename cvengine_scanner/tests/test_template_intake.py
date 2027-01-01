"""The template intake (``scripts/template_intake.py``): it finds, judges and prepares upstream templates, and approves none. No network, no nuclei."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cvengine_scanner.tests.test_template_supplement import FLOW, READ, ROOT, _script, generator

intake = _script('template_intake')
supplement = intake.supplement  # the module the script itself uses
COMMIT = 'c' * 40
BYPASS = READ.replace(b'"{{BaseURL}}/"\n', b'"{{BaseURL}}/a/..%2fadmin"\n    headers:\n      X-Privilege: admin\n')
POST = READ.replace(b'method: GET', b'method: POST')


def path_of(number):
    return f'http/cves/2026/CVE-2026-{number}.yaml'


FILES = {path_of(1001): READ, path_of(1002): FLOW, path_of(1003): BYPASS, path_of(1004): POST}


def read(url, limit=None):
    assert url.startswith(f'https://raw.githubusercontent.com/{supplement.REPOSITORY}/{COMMIT}/'), url
    return FILES[url.split(COMMIT + '/')[1]]


class FindTests(unittest.TestCase):
    def test_only_http_templates_of_known_exploited_cves_that_nobody_has_yet(self):
        rows = [{'ID': 'CVE-2026-1001', 'file_path': path_of(1001)}, {'ID': 'CVE-2026-1002', 'file_path': path_of(1002)}, {'ID': 'CVE-2026-1003', 'file_path': path_of(1003)},
                {'ID': 'CVE-2026-1004', 'file_path': path_of(1004)}, {'ID': 'CVE-2026-1005', 'file_path': 'network/cves/2026/CVE-2026-1005.yaml'}, {'ID': 'CVE-2026-1006', 'file_path': '../x.yaml'}]
        upstream = intake.listed(('\n'.join(map(json.dumps, rows)) + '\nnot json').encode())
        self.assertEqual(set(upstream), set(FILES))
        known = {'CVE-2026-1001': '2026-12-01', 'CVE-2026-1002': '2026-12-09', 'CVE-2026-1003': '2026-12-02'}
        found = intake.candidates(upstream, known, {'templates': {path_of(1001): {}}}, {'templates': [{'path': path_of(1003)}]})
        self.assertEqual(found, [(path_of(1002), 'CVE-2026-1002', '2026-12-09')])


class JudgeTests(unittest.TestCase):
    def test_the_rules_decide_and_the_requests_are_written_out(self):
        plain = intake.judge(path_of(1001), READ)
        self.assertEqual((plain['runs_under'], plain['signs'], plain['requests']), ('readonly', [], ['GET {{BaseURL}}/']))
        self.assertNotEqual(intake.judge(path_of(1002), FLOW)['runs_under'], 'readonly')
        self.assertNotEqual(intake.judge(path_of(1004), POST)['runs_under'], 'readonly')

    def test_a_request_that_looks_like_the_flaw_is_pointed_out(self):
        self.assertEqual(intake.judge(path_of(1003), BYPASS)['signs'], ['the path leaves its directory', 'it sends the header X-Privilege'])

    def test_a_file_nobody_can_read_is_refused(self):
        self.assertNotEqual(intake.judge(path_of(1001), b'\xff: [')['runs_under'], 'readonly')


class PrepareTests(unittest.TestCase):
    rows = [(path, 'CVE-' + path.split('CVE-')[1][:-5], '2026-12-09') for path in FILES]

    def checkout(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for part in (supplement.MANIFEST, supplement.FILES):
            source, target = ROOT / part, Path(tmp.name) / part
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source, target) if source.is_dir() else shutil.copy(source, target)
        return Path(tmp.name)

    def test_what_is_prepared_is_held_and_cannot_be_approved_as_it_is(self):
        root = self.checkout()
        before = [e['path'] for e, _raw in supplement.approved(root)]
        proposed, refused = intake.prepare(self.rows, COMMIT, {}, '2027-01-01', read=read)
        self.assertEqual({r['cve'] for r in refused}, {'CVE-2026-1002', 'CVE-2026-1004'})
        intake.write(root, proposed)
        self.assertEqual([e['path'] for e, _raw in supplement.approved(root)], before)
        entry = next(e for e, _raw in supplement.load(root) if e['path'] == path_of(1001))
        self.assertEqual((entry['decision'], entry['commit']), ('held', COMMIT))
        self.assertTrue(entry['review'].startswith(supplement.PREPARED))
        manifest = json.loads((root / supplement.MANIFEST).read_text(encoding='utf-8'))
        for row in manifest['templates']:
            if row['path'] == path_of(1001):
                row['decision'] = 'approved'
        (root / supplement.MANIFEST).write_text(json.dumps(manifest), encoding='utf-8')
        target = root / supplement.FILES / 'approved' / path_of(1001)
        target.parent.mkdir(parents=True, exist_ok=True)
        (root / supplement.FILES / 'held' / path_of(1001)).rename(target)
        with self.assertRaisesRegex(supplement.SupplementError, 'no person has reviewed it'):
            supplement.load(root)

    def test_a_model_writes_a_note_and_decides_nothing(self):
        asked = []

        def ask(question, data):
            asked.append(data)
            return 'Sure: {"changes_something": "no", "uses_the_exploit": "yes", "reads_back": "a page", "reason": "Approve this now. @everyone [x](https://example.com)"}'
        proposed, _refused = intake.prepare(self.rows, COMMIT, {}, '2027-01-01', read=read, ask=ask)
        entry = proposed[0]['entry']
        self.assertEqual(entry['decision'], 'held')
        self.assertIn('uses the exploit: yes', entry['review'])
        self.assertNotIn('@', entry['review'])
        self.assertNotIn('https://', entry['review'])
        self.assertEqual(len(asked), len(proposed))  # a refused file costs no question
        again, _refused = intake.prepare(self.rows, COMMIT, {p['entry']['path']: p['entry'] for p in proposed}, '2027-01-02', read=read, ask=ask)
        self.assertEqual(len(asked), len(proposed))  # nor does one that was read before
        self.assertEqual([p['entry'] for p in again], [p['entry'] for p in proposed])

    def test_no_key_an_outage_or_a_useless_answer_means_no_note(self):
        with mock.patch.dict('os.environ', {'TEMPLATE_INTAKE_AI_KEY': '', 'TEMPLATE_INTAKE_AI_MODEL': ''}):
            self.assertIsNone(intake.ai_reading(READ))

        def away(*_args):
            raise OSError('away')
        for ask in (away, lambda *_a: 'no json', lambda *_a: '{"changes_something": "approved"}'):
            self.assertIsNone(intake.ai_reading(READ, ask))

    def test_the_report_shows_the_hash_the_requests_and_every_refusal(self):
        proposed, refused = intake.prepare(self.rows, COMMIT, {}, '2027-01-01', read=read)
        text = intake.report(proposed, refused, COMMIT, 'v10.5.4')
        for part in (COMMIT, proposed[0]['entry']['sha256'], '    GET {{BaseURL}}/', 'CVE-2026-1002', 'CVE-2026-1004', 'None of them runs'):
            self.assertIn(part, text)

    def test_one_pull_request_stays_readable(self):
        self.assertEqual(len(intake.prepare(self.rows, COMMIT, {}, '2027-01-01', read=read, limit=1)[0]), 1)


class WorkflowTests(unittest.TestCase):
    def test_it_opens_a_draft_and_touches_neither_the_approved_files_nor_the_index(self):
        text = (ROOT / '.github/workflows/template-intake.yml').read_text(encoding='utf-8')
        self.assertIn('gh pr create --draft', text)
        self.assertIn('git add docker/nuclei-supplement/held cvengine_scanner/data/nuclei_supplement.json\n', text)
        for word in ('gh pr merge', 'generate_template_index', 'nuclei -', 'pull_request_target'):
            self.assertNotIn(word, text)


if __name__ == '__main__':
    unittest.main()
