"""Which installed templates can do more than read, and which a judged set lets run (contract 16)."""
import unittest

from cvengine_scanner import template_index
from cvengine_scanner.template_writes import writes

GET = """id: x
info: {name: x, author: x, severity: high}
http:
  - method: GET
    path: ["{{BaseURL}}/a"]
"""


def raw(request, more=''):
    body = ''.join(f'        {line}\n' for line in request.split('\n'))
    return f'id: x\ninfo: {{name: x, author: x, severity: high}}\n{more}http:\n  - raw:\n      - |\n{body}'


class WritesTests(unittest.TestCase):
    def test_a_template_that_only_reads(self):
        for text in (GET, GET.replace('GET', 'HEAD'), raw('GET /a HTTP/1.1\nHost: {{Hostname}}'), raw('@timeout: 10s\nGET /a HTTP/1.1\nHost: x'),
                     'id: x\ninfo: {}\ndns:\n  - name: "{{FQDN}}"\n    type: A\n', 'id: x\ninfo: {}\nssl:\n  - address: "{{Host}}:{{Port}}"\n'):
            self.assertEqual(writes(text), '', text)

    def test_a_template_that_can_do_more(self):
        for text in (GET.replace('GET', 'POST'), GET.replace('GET', 'OPTIONS'), GET.replace('GET', 'put'), raw('POST /a HTTP/1.1\nHost: x\n\na=1'),
                     raw('GET /a HTTP/1.1\nHost: x\n\nDELETE /b HTTP/1.1'),
                     GET + '    headers: {X-HTTP-Method-Override: DELETE}\n', GET.replace('/a"', '/a?_method=PUT"'), GET + 'javascript:\n  - code: x\n',
                     GET + 'code:\n  - engine: [sh]\n', GET + 'headless:\n  - steps: []\n', GET + 'tcp:\n  - inputs: []\n', GET + 'network:\n  - inputs: []\n',
                     GET + 'workflows:\n  - template: a.yaml\n', GET + '    fuzzing: [{part: query}]\n', 'id: x\ninfo: {}\n', 'a: [', '', '- a', 'id: x\nhttp: 3\n'):
            self.assertNotEqual(writes(text), '', text)


class ReviewedTests(unittest.TestCase):
    INDEX = {'nuclei_templates': 'v', 'rules': 1, 'reasons': ['not read-only', 'a credential', 'too large'], 'templates': {}, 'sha256': 'e' * 64}
    READ, LOOSE, WRITE = {'sha256': 'a' * 64}, {'sha256': 'b' * 64, 'ro': 0}, {'sha256': 'c' * 64, 'ro': 0}

    def allows(self, entry, text, credentials=False, **said):
        reviewed = {'set': 'all', 'writing': [], 'leave_out': [], **said}
        self.assertEqual(template_index.reviewed_problem(reviewed), '')
        return template_index.reviewed_allows('http/x.yaml', entry, text.encode(), reviewed, credentials, self.INDEX)

    def test_a_writing_template_runs_only_when_the_task_names_it(self):
        post = GET.replace('GET', 'POST')
        self.assertFalse(self.allows(self.WRITE, post))
        self.assertTrue(self.allows(self.WRITE, post, writing=['c' * 16]))
        self.assertFalse(self.allows(self.WRITE, post, writing=['c' * 16], set='read_only'))
        self.assertFalse(self.allows(self.WRITE, post, writing=['d' * 16]))

    def test_a_reading_template_runs_unless_it_is_left_out(self):
        for entry in (self.READ, self.LOOSE):
            self.assertTrue(self.allows(entry, GET))
            self.assertFalse(self.allows(entry, GET, leave_out=['http/x.yaml'], writing=[entry['sha256'][:16]]))
        self.assertFalse(self.allows(self.LOOSE, GET, set='read_only'))

    def test_a_template_that_moved_is_left_out_by_its_text(self):
        for entry in (self.READ, self.LOOSE, self.WRITE):
            short = entry['sha256'][:16]
            self.assertFalse(self.allows(entry, GET, leave_out=['http/old/place.yaml', short]))
            self.assertFalse(self.allows(entry, GET, leave_out=[short], writing=[short]))  # left out wins over named
        self.assertTrue(self.allows(self.READ, GET, leave_out=['http/old/place.yaml', 'b' * 16]))

    def test_naming_a_template_never_lifts_the_rest_of_the_policy(self):
        self.assertFalse(self.allows({**self.WRITE, 'refuse': 2}, GET, credentials=True, writing=['c' * 16]))
        self.assertFalse(self.allows({**self.WRITE, 'cred': 1}, GET, writing=['c' * 16]))
        self.assertTrue(self.allows({**self.WRITE, 'cred': 1}, GET, credentials=True, writing=['c' * 16]))

    def test_a_list_that_cannot_be_read_is_a_problem(self):
        good = {'set': 'all', 'writing': [], 'leave_out': []}
        for bad in (None, [], {}, {**good, 'set': 'x'}, {**good, 'writing': 'x'}, {**good, 'writing': ['X' * 16]}, {**good, 'leave_out': ['../x']}, {**good, 'leave_out': [1]},
                    {**good, 'other': 1}, {**good, 'leave_out': ['a'] * 5001}):
            self.assertNotEqual(template_index.reviewed_problem(bad), '', bad)
