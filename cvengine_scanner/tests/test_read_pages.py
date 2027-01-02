"""The list of pages known to be read (``cvengine_scanner/data/read_pages.json``) and the script that makes it (``scripts/generate_read_pages.py``). CI makes the
list again from the pinned nuclei-templates release (``--check``); here the script runs on templates written for the test."""
import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cvengine_scanner import request_rule, template_index

ROOT = Path(__file__).resolve().parent.parent.parent
LISTED = json.loads(request_rule.PAGES.read_text(encoding='utf-8'))


def _generator():
    spec = importlib.util.spec_from_file_location('generate_read_pages', ROOT / 'scripts' / 'generate_read_pages.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


make = _generator()


def http(path='/a-page', method='GET', more=''):
    return f'id: x\ninfo:\n  name: x\nhttp:\n  - method: {method}\n    path:\n      - "{{{{BaseURL}}}}{path}"\n{more}'


def raw(text):
    return 'id: x\ninfo:\n  name: x\nhttp:\n  - raw:\n      - |\n' + ''.join(f'        {line}\n' for line in text.split('\n'))


class ListTests(unittest.TestCase):
    def test_it_describes_the_release_of_the_template_index(self):
        self.assertEqual(LISTED['nuclei_templates'], template_index.release())
        self.assertGreater(len(LISTED['pages']), 500)
        for path in LISTED['held']:
            self.assertIsNotNone(template_index.entry_for(path), path)

    def test_what_the_script_says_by_itself_is_what_ships(self):
        self.assertEqual((LISTED['standard'], LISTED['shapes'], LISTED['left_out'], LISTED['about']), (make.STANDARD, make.SHAPES, make.LEFT_OUT, make.ABOUT))
        self.assertEqual(LISTED['noted'], make.NOTED)

    def test_what_the_second_reading_took_out_is_off_the_list_and_what_it_noted_is_on_it(self):
        self.assertEqual((len(make.READ_AGAIN), len(make.NOTED)), (43, 63))
        for page, why in make.READ_AGAIN.items():
            with self.subTest(page=page):
                self.assertIn('not on the list', request_rule.path_problem('{{BaseURL}}' + page))
                self.assertGreater(len(why), 20)
        for page in make.NOTED:
            with self.subTest(page=page):
                self.assertTrue(request_rule.known_page(page))

    def test_every_page_passes_the_words_as_well_and_none_is_left_out_and_listed(self):
        for page in [*LISTED['pages'], *LISTED['standard'], *(shape.replace('*', 'example') for shape in LISTED['shapes'])]:
            with self.subTest(page=page):
                self.assertEqual(request_rule.path_problem('{{BaseURL}}' + page), '')
        for page in LISTED['left_out']:
            with self.subTest(page=page):
                self.assertIn('not on the list', request_rule.path_problem(page))
        self.assertLessEqual(len(LISTED['standard']), 25)  # a short list: it has no template behind it

    def test_a_page_is_known_letter_by_letter(self):
        for page, known in (('/login', True), ('/LOGIN', False), ('/login/x', False), ('/shop/login', False), ('/robots.txt', True), ('/robots.txt/', False), ('/phppgadmin/', True),
                            ('/phppgadmin', False), ('', False), ('/', True), ('/wp-content/plugins/contact-form-7/readme.txt', True), ('/wp-content/plugins/contact-form-7/readme.html', False),
                            ('/wp-content/plugins/a/b/readme.txt', False), ('/wp-content/plugins//readme.txt', False), ('/blog/wp-content/plugins/a/readme.txt', False),
                            ('/wp-content/plugins/a/readme.txt\n', False), ('/login\n', False)):
            with self.subTest(page=page):
                self.assertEqual(request_rule.known_page(page), known)
        self.assertEqual(request_rule.path_problem('{{BaseURL}}'), '')  # no path is the front page

    def test_the_words_hold_on_top_of_the_list(self):
        with mock.patch.object(request_rule, '_pages', return_value=(frozenset({'/reboot', '/app.log', '/a?b=1', '/fine'}), [])):
            self.assertEqual(request_rule.path_problem('/fine'), '')
            for page in ('/reboot', '/app.log', '/a?b=1'):
                self.assertTrue(request_rule.path_problem(page), page)

    def test_without_the_list_nothing_may_be_asked(self):
        self.addCleanup(request_rule._pages.cache_clear)
        with tempfile.TemporaryDirectory() as folder:
            for text in (None, '{', '[]', '{"pages": 1, "standard": {}, "shapes": {}}', '{"pages": ["/login"]}'):
                file = Path(folder) / 'read_pages.json'
                if text is not None:
                    file.write_text(text, encoding='utf-8')
                request_rule._pages.cache_clear()
                with self.subTest(text=text), mock.patch.object(request_rule, 'PAGES', file):
                    self.assertTrue(request_rule.path_problem('/login'))
                    self.assertTrue(request_rule.path_problem('/'))


class ScriptTests(unittest.TestCase):
    def build(self, files, held=(), index=None, left_out=None, read=None):
        with tempfile.TemporaryDirectory() as folder:
            for path, text in files.items():
                file = Path(folder) / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(text, encoding='utf-8')
            index = index or {'nuclei_templates': 'v1', 'reasons': ['why'], 'templates': {path: {'sha256': 'x'} for path in files}}
            with mock.patch.object(make, 'LEFT_OUT', left_out or {}):
                everything = {page for text in files.values() for page in make.asked_pages(text)}
                listed, self.pending = make.build(folder, set(held), index, everything if read is None else read)
                return listed

    def test_only_a_read_only_template_nobody_holds_gives_a_page(self):
        files = {f'http/cves/{n}.yaml': http(f'/page-{n}') for n in ('fine', 'ro', 'cred', 'refuse', 'ctag', 'held')}
        files |= {'http/exposures/x.yaml': http('/exposed'), 'http/misconfiguration/x.yaml': http('/open'), 'http/exposures/y.yaml': http('/both'), 'http/technologies/y.yaml': http('/both')}
        index = {'nuclei_templates': 'v1', 'reasons': ['why'],
                 'templates': {path: {'sha256': 'x', **({name: 0} if (name := path.rsplit('/', 1)[1][:-5]) in template_index.VERDICTS else {})} for path in files}}
        listed = self.build(files, held={'http/cves/held.yaml'}, index=index)
        self.assertEqual((listed['pages'], listed['held']), (['/both', '/page-fine'], ['http/cves/held.yaml']))

    def test_only_a_plain_get_or_head_of_a_fixed_path_gives_a_page(self):
        for text, pages in ((http(), ['/a-page']), (http(method='HEAD'), ['/a-page']), (http(method='POST'), []), (http(more='    body: "a=1"\n'), []),
                            (http(more='    headers:\n      User-Agent: x\n'), ['/a-page']), (http(more='    headers:\n      X-Forwarded-For: x\n'), []), (http('/a?b=1'), []),
                            (http('/{{name}}'), []), (http('/a%2fb'), []), (http('/../a'), []), (http('/reboot'), []), (http('/app.log'), []), (http('/users'), []), (http('/users/login'), ['/users/login']),
                            (raw('GET /a-page HTTP/1.1\nHost: {{Hostname}}'), ['/a-page']), (raw('GET /a-page HTTP/1.1\nHost: {{Hostname}}\n\na=1'), []),
                            (raw('GET /a-page HTTP/1.1\nHost: {{Hostname}}\nX-Act: 1'), []), (raw('DELETE /a-page HTTP/1.1\nHost: {{Hostname}}'), [])):
            with self.subTest(text=text):
                self.assertEqual(self.build({'http/cves/x.yaml': text})['pages'], pages)

    def test_a_page_read_and_left_out_stays_out_and_an_entry_that_does_nothing_stops_the_script(self):
        self.assertEqual(self.build({'http/cves/x.yaml': http()}, left_out={'/a-page': 'it acts'})['pages'], [])
        with self.assertRaises(SystemExit):
            self.build({'http/cves/x.yaml': http()}, left_out={'/other': 'it acts'})

    def test_a_page_nobody_read_waits_outside_the_list(self):
        files = {'http/cves/a.yaml': http('/known'), 'http/cves/b.yaml': http('/later-page'), 'http/technologies/c.yaml': http('/later-page'), 'http/cves/d.yaml': http('/')}
        self.assertEqual(self.build(files, read={'/known', '/gone'})['pages'], ['/known'])
        self.assertEqual(self.pending['pages'], {'/later-page': ['http/cves/b.yaml', 'http/technologies/c.yaml']})
        with mock.patch.dict('os.environ', {'GITHUB_ACTIONS': 'true'}), contextlib.redirect_stdout(io.StringIO()) as out:
            make.say_pending(self.pending)
        self.assertIn('::warning title=A page nobody read::/later-page (asked for by http/cves/b.yaml', out.getvalue())
        self.assertIn('NOT on the list', out.getvalue())

    def test_a_reading_without_a_reader_a_day_or_pages_counts_for_nothing(self):
        good = {'by': 'a person', 'date': '2027-01-01', 'pages': ['/a']}
        for row, read in ((good, {'/a'}), ({**good, 'by': ' '}, set()), ({**good, 'date': 'soon'}, set()), ({**good, 'pages': []}, set()), ('/a', set())):
            with self.subTest(row=row):
                self.assertEqual(make.read_pages({'readings': [row]}), read)

    def test_every_listed_page_was_read_and_no_pending_one_may_be_asked_for(self):
        self.assertEqual(set(LISTED['pages']) - make.read_pages(), set())
        pending = json.loads(make.PENDING.read_text(encoding='utf-8'))
        self.assertEqual(pending['nuclei_templates'], LISTED['nuclei_templates'])
        for page in pending['pages']:
            self.assertFalse(request_rule.known_page(page), page)

    def test_the_held_templates_come_from_the_servers_own_files(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, rows in (('template_judgments.json', {'a': {'verdict': 'changes'}, 'b': {'verdict': 'unsure'}, 'c': {'verdict': 'does not change'}}), ('template_logins.json', {'d': {}}),
                               ('template_unread.json', {'e': []})):
                (Path(folder) / name).write_text(json.dumps({'templates': rows}), encoding='utf-8')
            self.assertEqual(make.held_templates(folder), {'a', 'b', 'd', 'e'})


if __name__ == '__main__':
    unittest.main()
