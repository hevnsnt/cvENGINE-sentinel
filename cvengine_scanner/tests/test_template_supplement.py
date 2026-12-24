"""The template supplement (``scripts/template_supplement.py``): only a reviewed, unchanged and approved file reaches the image and the template index."""
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

from cvengine_scanner import template_index as ti

ROOT = Path(__file__).resolve().parent.parent.parent
FORTIWEB = 'http/cves/2026/CVE-2026-142383.yaml'
READ = b'id: r\ninfo:\n  name: r\n  severity: info\n  tags: cve,kev\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/"\n'
FLOW = READ.replace(b'http:\n', b'flow: http(1)\nhttp:\n')


def _script(name):
    if str(ROOT / 'scripts') not in sys.path:
        sys.path.insert(0, str(ROOT / 'scripts'))
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


supplement, generator = _script('template_supplement'), _script('generate_template_index')


class ShippedSupplementTests(unittest.TestCase):
    def test_every_entry_matches_its_file_and_only_an_approved_one_is_in_the_index(self):
        for entry, _raw in supplement.load():
            with self.subTest(path=entry['path']):
                recorded = ti.entry_for(entry['path'])
                if entry['decision'] == supplement.APPROVED:
                    self.assertEqual(recorded['sha256'], entry['sha256'])
                else:
                    self.assertIsNone(recorded)

    def test_the_rules_give_the_policy_each_entry_names(self):
        for entry, raw in supplement.load():
            generator.add_supplement({}, [], [(entry, raw)])  # raises when they differ

    def test_the_image_gets_the_approved_directory_and_not_the_held_one(self):
        copies = [line for line in (ROOT / 'Dockerfile').read_text(encoding='utf-8').splitlines() if line.startswith('COPY') and 'nuclei-supplement' in line]
        self.assertEqual(copies, ['COPY --chown=sentinel:sentinel docker/nuclei-supplement/approved/ /home/sentinel/nuclei-templates/'])


class LoadTests(unittest.TestCase):
    def checkout(self, raw=READ, where='held', **changes):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        entry = {'path': 'http/cves/2026/CVE-2026-1.yaml', 'commit': 'a' * 40, 'sha256': hashlib.sha256(READ).hexdigest(), 'decision': 'held',
                 'runs_under': 'readonly', 'reviewed': '2026-12-24', 'review': 'read', **changes}
        file = root / supplement.FILES / where / 'http/cves/2026/CVE-2026-1.yaml'
        file.parent.mkdir(parents=True)
        file.write_bytes(raw)
        (root / supplement.MANIFEST).parent.mkdir(parents=True)
        (root / supplement.MANIFEST).write_text(json.dumps({'repository': supplement.REPOSITORY, 'templates': [entry]}), encoding='utf-8')
        return root

    def test_a_reviewed_file_loads_and_a_held_one_is_not_approved(self):
        root = self.checkout()
        self.assertEqual(len(supplement.load(root)), 1)
        self.assertEqual(supplement.approved(root), [])
        self.assertEqual(len(supplement.approved(self.checkout(where='approved', decision='approved'))), 1)

    def test_anything_unreviewed_or_changed_is_refused(self):
        cases = {'changed bytes': {'raw': READ + b'#'}, 'a branch': {'commit': 'main'}, 'no review': {'review': ' '}, 'wrong directory': {'where': 'approved'},
                 'path out of the tree': {'path': 'http/../../x.yaml'}, 'a service template': {'path': 'network/cves/2026/CVE-2026-1.yaml'},
                 'unknown decision': {'decision': 'maybe'}, 'an edit with no upstream hash': {'edits': 'flow removed'}, 'an upstream hash with no edit': {'upstream_sha256': 'a' * 64}}
        for name, changes in cases.items():
            with self.subTest(name), self.assertRaises(supplement.SupplementError):
                supplement.load(self.checkout(**changes))

    def test_a_file_with_no_entry_is_refused(self):
        root = self.checkout()
        (root / supplement.FILES / 'approved').mkdir()
        (root / supplement.FILES / 'approved' / 'stray.yaml').write_bytes(READ)
        with self.assertRaises(supplement.SupplementError):
            supplement.load(root)


class IndexTests(unittest.TestCase):
    def listed(self, runs_under='readonly'):
        return {'path': FORTIWEB, 'runs_under': runs_under}

    def test_an_approved_template_is_recorded_with_the_verdicts_of_the_rules(self):
        templates, reasons = {}, []
        generator.add_supplement(templates, reasons, [(self.listed('all'), FLOW)])
        index = {'reasons': reasons}
        self.assertTrue(ti.policy_problem(templates[FORTIWEB], True, False, index))
        self.assertFalse(ti.policy_problem(templates[FORTIWEB], False, False, index))

    def test_an_edited_template_replaces_the_release_file_only_while_the_default_policy_refuses_that_one(self):
        listed, reasons = {**self.listed(), 'edits': 'flow removed'}, []
        refused, accepted = generator.entry_for(FLOW, reasons), generator.entry_for(READ + b'# release', reasons)
        templates = {FORTIWEB: refused}
        generator.add_supplement(templates, reasons, [(listed, READ)])
        self.assertEqual(templates[FORTIWEB]['sha256'], hashlib.sha256(READ).hexdigest())
        with self.assertRaises(SystemExit):
            generator.add_supplement({FORTIWEB: accepted}, reasons, [(listed, READ)])

    def test_a_template_the_release_has_or_a_wrong_policy_stops_the_run(self):
        for templates, listed, raw in (({FORTIWEB: {}}, self.listed(), READ), ({}, self.listed(), FLOW), ({}, self.listed('all'), READ)):
            with self.subTest(listed=listed, had=bool(templates)), self.assertRaises(SystemExit):
                generator.add_supplement(templates, [], [(listed, raw)])
