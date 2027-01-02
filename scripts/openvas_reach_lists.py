#!/usr/bin/env python3
"""Work out from a copy of Greenbone's community feed which OpenVAS tests cannot speak when a part of a scan is off, and print ``client/openvas_reach_lists.py``.

    python3 -m scripts.openvas_reach_lists FEED_DIRECTORY FEED_VERSION > client/openvas_reach_lists.py
    python3 -m scripts.openvas_reach_lists FEED_DIRECTORY FEED_VERSION check

Run it for every release: the Sentinel vouches for no test that Greenbone changed after the feed the lists were made from. Nothing is scanned, the files are read.

The rule, by cause and not by test. A test starts only when other tests wrote the knowledge base entries it needs (``script_mandatory_keys``,
``script_require_keys``). A part of the scan that is off silences the tests that belong to it:

- ``attacks``: the tests ``openvas_rule`` does not let run, the excluded families, and the ones Greenbone's options against known passwords stop;
- ``snmp``: the family SNMP and every test that needs UDP 161 or an entry under ``SNMP/``;
- ``controllers``: every test that only looks at ports a safe scan does not visit.

From there it follows who needs whom, through any number of tests. ``only``: every writer of an entry the test needs is silent, so the test is silent too.
``may``: one of the writers is, so the product may have been known through it alone. A needed entry nobody in the feed seems to write is a dependency this script
cannot see: such a test is listed as ``unseen`` and not vouched for.

What it cannot see: an entry whose name is put together at run time from nothing but variables, an entry a test reads in its body without declaring that it
needs it, and entries the scanner itself writes (``PROVIDED``).
"""
import collections
import os
import re
import sys
import textwrap

from client import openvas, openvas_rule
from cvengine_scanner import flags

STRING = re.compile(r'"([^"]*)"|\'((?:[^\'\\]|\\.)*)\'', re.S)  # both kinds of quotes: a list made from double quotes alone missed 43 tests
WORD = re.compile(r'[A-Za-z_]\w*')
CALL = re.compile(r'\b([A-Za-z_]\w*)\s*\(')
NO_CALL = {'if', 'foreach', 'for', 'while', 'function', 'return', 'include', 'exit'}
WRITERS = ('set_kb_item', 'replace_kb_item')
CATEGORIES = {name: str(number) for number, name in enumerate((
    'ACT_INIT', 'ACT_SCANNER', 'ACT_SETTINGS', 'ACT_GATHER_INFO', 'ACT_ATTACK', 'ACT_MIXED_ATTACK', 'ACT_DESTRUCTIVE_ATTACK', 'ACT_DENIAL', 'ACT_KILL_HOST',
    'ACT_FLOOD', 'ACT_END'))}
WINDOWS = 'Host/runs_windows'  # os_detection.nasl writes it when something recognized Windows; when nothing did, it calls the host Unix-like
# Entries about the service on one port. What is known of the port came from the port itself, and the finding names it, so a left-out test that writes one as
# well takes nothing away from the others.
ONE_PORT = re.compile(r'(Services/|www/|telnet/banner/available|smtp/auth_methods/available)', re.I)
PROVIDED = re.compile(r'(Ports/|Host/(?!runs_)|Settings/|global_settings/|keys/|Secret/|login/|SMB/|ssh/login|ICA/|Tools/|Transport|TCP/|UDP/)', re.I)


def strip_comments(text):
    out, i, quote = [], 0, ''
    while i < len(text):
        c = text[i]
        if quote:
            out.append(c)
            if c == '\\' and quote == "'" and i + 1 < len(text):
                i += 1
                out.append(text[i])
            elif c == quote:
                quote = ''
        elif c == '#':
            while i < len(text) and text[i] != '\n':
                i += 1
            continue
        else:
            quote = c if c in '"\'' else ''
            out.append(c)
        i += 1
    return ''.join(out)


def arguments(text, i):
    """The arguments of the call whose bracket opens at ``i`` as ``[(name or '', expression)]``, and where it ends."""
    depth, quote, now, parts = 0, '', [], []
    while i < len(text):
        c = text[i]
        if quote:
            now.append(c)
            if c == '\\' and quote == "'" and i + 1 < len(text):
                i += 1
                now.append(text[i])
            elif c == quote:
                quote = ''
        elif c in ')]}' and depth == 1:
            break
        elif c == ',' and depth == 1:
            parts.append(''.join(now))
            now = []
        else:
            if depth:
                now.append(c)
            depth += (c in '([{') - (c in ')]}')
            quote = c if c in '"\'' else ''
        i += 1
    parts.append(''.join(now))
    named = [re.match(r'\s*([A-Za-z_]\w*)\s*:(.*)$', part, re.S) for part in parts]
    return [(m[1], m[2].strip()) if m else ('', part.strip()) for m, part in zip(named, parts)], i


def strings(expression):
    return [m[1] if m[1] is not None else m[2] for m in STRING.finditer(expression)]


def pattern(expression, known):
    """A regular expression for the text ``expression`` makes: strings as they are, a variable by its ``known`` values, anything else as ``.*``."""
    out, i = [], 0
    while i < len(expression):
        text, word = STRING.match(expression, i), WORD.match(expression, i)
        if text:
            out.append(re.escape(text[1] if text[1] is not None else text[2]))
            i = text.end()
        elif word:
            i = word.end()
            bracket = re.compile(r'\s*[(\[]').match(expression, i)
            if bracket:
                inner, i = arguments(expression, bracket.end() - 1)
                i += 1
                out.append(''.join(pattern(e, known) for _n, e in inner) if word[0] in ('string', 'strcat', 'tolower') else '.*')
            else:
                out.append(known.get(word[0], '.*'))
        else:
            i += 1
    return re.sub(r'(\.\*)+', '.*', ''.join(out))


def calls(text):
    return [(m[1], m.end() - 1) for m in CALL.finditer(text) if m[1] not in NO_CALL]


def plain_values(text):
    """``{variable: pattern}`` of the variables that only ever hold plain strings, lists of them and the loops over such a list included."""
    got, other = {}, set()

    def read(expression):
        rest = STRING.sub('', expression)
        found = strings(expression)
        return found if found and '+' not in rest and re.fullmatch(r'[\s,()]*(make_list(_unique)?[\s,()]*)?', rest) else None
    for m in re.finditer(r'(?<![\w\[.])([A-Za-z_]\w*)\s*(\+?=)(?!=)\s*([^;]*);', text):
        values = read(m[3]) if m[2] == '=' else None
        if values is not None:
            got.setdefault(m[1], set()).update(values)
        elif m[3].strip() not in ('', 'FALSE', 'NULL', 'TRUE', '0'):
            other.add(m[1])
    lists = {name: set(values) for name, values in got.items()}
    for m in re.finditer(r'\bforeach\s+(\w+)\s*\(', text):
        over = ','.join(e for _n, e in arguments(text, m.end() - 1)[0]).strip()
        values = read(over) or (lists.get(over) if over not in other else None)
        if values:
            got.setdefault(m[1], set()).update(values)
        else:
            other.add(m[1])
    return {name: '(?:' + '|'.join(map(re.escape, sorted(values))) + ')' for name, values in got.items() if name not in other and len(values) < 60}


class Feed:
    """What every test of the feed needs and writes."""

    def __init__(self, directory):
        paths = [os.path.join(where, name) for where, _dirs, names in sorted(os.walk(directory)) for name in sorted(names)]
        self.functions, self._seen = {}, {}
        for path in paths:
            if path.endswith('.inc'):
                text = strip_comments(self._read(path))
                starts = list(re.finditer(r'^\s*function\s+(\w+)\s*\(([^)]*)\)', text, re.M))
                for here, after in zip(starts, [*starts[1:], None]):
                    self.functions[here[1]] = ([p.strip() for p in here[2].split(',') if p.strip()], text[here.end():after.start() if after else len(text)])
        self.writing, before = {n for n, (_p, body) in self.functions.items() if any(c in WRITERS for c, _i in calls(body))}, None
        while before != self.writing:
            before = set(self.writing)
            self.writing |= {n for n, (_p, body) in self.functions.items() if any(c in before for c, _i in calls(body))}
        self.tests = {}
        for path in paths:
            if path.endswith('.nasl'):
                test = self._test(self._read(path))
                if test and not test['family'].lower().endswith('local security checks'):  # no target has a login: they never spoke
                    self.tests[test['oid']] = test

    @staticmethod
    def _read(path):
        with open(path, encoding='latin-1') as handle:
            return handle.read()

    def writes(self, text, known, depth=4):
        """Patterns of the entries ``text`` writes, the functions of the include files followed."""
        out = set()
        for name, i in calls(text):
            if name in WRITERS:
                given = arguments(text, i)[0]
                out.add(pattern(dict(given).get('name') or given[0][1], known))
            elif name in self.writing and depth:
                parameters, body = self.functions[name]
                inner = {given_name or (parameters[n] if n < len(parameters) else ''): pattern(e, known) for n, (given_name, e) in enumerate(arguments(text, i)[0])}
                key = (name, tuple(sorted(inner.items())))
                if key not in self._seen:
                    self._seen[key] = set()  # a function that calls itself
                    self._seen[key] = self.writes(body, inner, depth - 1)
                out |= self._seen[key]
        return out

    def _test(self, text):
        text = strip_comments(text)
        end = re.search(r'exit\s*\(\s*0\s*\)\s*;\s*\}', text)
        head, body = (text[:end.end()], text[end.end():]) if end else (text, text)

        def said(function, take=strings):
            return [value for m in re.finditer(rf'\b{function}\s*\(', head) for _n, e in arguments(head, m.end() - 1)[0] for value in take(e)]

        def numbers(expression):
            return re.findall(r'(?<![\w/])\d+(?![\w/])', expression)
        oid = (said('script_oid') or [''])[0]
        if not oid:
            return None
        category = (said('script_category', lambda e: [e]) or [''])[0]
        return {'oid': oid, 'family': (said('script_family') or [''])[0], 'category': CATEGORIES.get(category, ''), 'cve': bool(said('script_cve_id')),
                'needs': [k.removeprefix('re:').split('=')[0] for k in said('script_mandatory_keys') + said('script_require_keys')],
                'not_with': said('script_exclude_keys'), 'tcp': set(said('script_require_ports', numbers)), 'udp': set(said('script_require_udp_ports', numbers)),
                'writes': sorted(self.writes(body, plain_values(body)))}


def left_out(tests):
    """The tests no safe scan selects. One that is selected and then stops at the options against known passwords is not among them: it has to be listed."""
    excluded = {name.lower() for name in (*openvas.MIN_EXCLUDED_FAMILIES, *openvas.LOGIN_FAMILIES)}
    return {oid for oid, test in tests.items() if test['family'].lower() in excluded or not openvas_rule.may_run(oid, test['category'])}


def silent_by(tests):
    """``{cause: {oid}}``: the tests that belong to a part of the scan that is off."""
    tcp, udp = {str(p) for p in flags.INDUSTRIAL_PORTS}, {str(p) for p in flags.INDUSTRIAL_UDP_PORTS}
    out = {'attacks': left_out(tests), 'snmp': set(), 'controllers': set()}
    for oid, test in tests.items():
        if test['family'] in openvas.SNMP_FAMILIES or any(k.lower().startswith('snmp/') for k in test['needs']) or str(openvas.SNMP_PORT) in test['udp']:
            out['snmp'].add(oid)
        if any('default_credentials/disable' in k for k in test['not_with']):
            out['attacks'].add(oid)
        if (test['tcp'] or test['udp']) and test['tcp'] <= tcp and test['udp'] <= udp:
            out['controllers'].add(oid)
    return out


class Needs:
    """Who writes what the tests need."""

    def __init__(self, tests):
        self.tests = tests
        literal, patterns = collections.defaultdict(set), []
        for oid, test in tests.items():
            for text in test['writes']:
                if text.startswith('.*'):
                    continue  # the name starts with something only known at run time: not seen, see the top of this file
                if '.*' in text or '(?:' in text:
                    patterns.append((re.compile(text, re.S), oid))
                else:
                    literal[re.sub(r'\\(.)', r'\1', text)].add(oid)
        keys = {k for test in tests.values() for k in test['needs']}
        self.writers = {k: literal.get(k, set()) | {oid for p, oid in patterns if p.fullmatch(k)} for k in keys}

    def _grow(self, start, touched):
        out = set(start)
        while True:
            more = {oid for oid, test in self.tests.items() if oid not in out and any(touched(self.writers[k] - {oid}, out, k) for k in test['needs'])}
            if not more:
                return out
            out |= more

    def only(self, start):
        return self._grow(start, lambda writers, out, _k: writers and writers <= out)

    def may(self, start):
        return self._grow(self.only(start), lambda writers, out, k: writers & out and not ONE_PORT.match(k))

    def unseen(self):
        return {oid for oid, test in self.tests.items() if any(not self.writers[k] and not PROVIDED.match(k) for k in test['needs'])}


def lists(tests):
    """``{name: {oid}}`` of the tests that run, name a CVE and may be silent."""
    needs, silent = Needs(tests), silent_by(tests)
    every = set().union(*silent.values())
    could = {oid for oid, test in tests.items() if test['cve']} - left_out(tests)
    return {'NEEDS_ATTACKS': needs.may(silent['attacks']) & could, 'NEEDS_CONTROLLERS': needs.may(silent['controllers']) & could,
            'ONLY_THROUGH_SNMP': (needs.only(silent['snmp']) | needs.only(every)) & could - needs.only(silent['attacks'] | silent['controllers']),
            'THROUGH_SNMP': (needs.may(silent['snmp']) - needs.only(silent['snmp'])) & could,
            'NEEDS_WINDOWS': needs.only({oid for oid, test in tests.items() if WINDOWS in test['needs']}) & could, 'UNSEEN': needs.unseen() & could}


def main(directory, version='', check=''):
    """Print the module, or with ``check`` what differs from the one that is there."""
    made = lists(Feed(directory).tests)
    if check:
        from client import openvas_reach_lists as there
        for name, oids in made.items():
            now, before = {oid.rpartition('.')[2] for oid in oids}, set(getattr(there, name).split())
            print(name, len(now), 'the same' if now == before else f'new {sorted(now - before)}, gone {sorted(before - now)}')
        return
    from client import openvas_reach_lists as there
    print(f'"""{there.__doc__}"""\nFEED = {version!r}')
    for name, oids in made.items():
        numbers = ' '.join(map(str, sorted(int(oid.rpartition('.')[2]) for oid in oids)))
        print(f"\n{name} = '''\n" + '\n'.join(textwrap.wrap(numbers, 154)) + "\n'''")


if __name__ == '__main__':
    main(*sys.argv[1:4])
