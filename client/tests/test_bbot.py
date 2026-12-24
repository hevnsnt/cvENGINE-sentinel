"""bbot discovery as a streamed task (client/bbot.py): the command, the scope, the batches and how the run ends."""
import base64
import io
import ipaddress
import json
import os
import re
import tempfile
import threading
import unittest
from unittest import mock

from jsonschema import Draft202012Validator

from client import bbot, httpclient
from cvengine_scanner import contract

TARGET = json.loads((contract.FIXTURES / 'targets' / 'bbot_discovery.json').read_text(encoding='utf-8'))
PNG = base64.b64decode(json.loads((contract.FIXTURES / 'partials' / 'bbot_discovery.json').read_text(encoding='utf-8'))['screenshots'][0]['data'])


def event(etype, data, host='', **extra):
    return {'type': etype, 'data': data, 'host': host, 'scope_distance': 0, **extra}


class FakeClient:
    def __init__(self, answers=None, keys=None):
        self.calls, self.answers, self.keys = [], list(answers or []), keys

    def call(self, method, path, body=None, timeout=None):
        self.calls.append((method, path, json.loads(json.dumps(body)) if body is not None else None))
        if path.endswith('/secret'):
            return {'bbot_config': self.keys, 'task_id': 7}
        if self.answers:
            answer = self.answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
        return {'accepted': True}

    def batches(self):
        return [body for _m, path, body in self.calls if path.endswith('/partial')]


class FakeProc:
    """A bbot that prints ``lines`` (JSON events) and exits with ``code``."""

    pid = 999999

    def __init__(self, lines, code=0, stderr=''):
        self.stdout = io.StringIO(''.join(json.dumps(line) + '\n' if isinstance(line, dict) else line for line in lines))
        self.stderr = io.StringIO(stderr)
        self.returncode, self._code = None, code

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = self._code
        return self._code


class PolicyTests(unittest.TestCase):
    def test_the_scope_keeps_the_target_and_drops_excluded_names_and_denied_ranges(self):
        policy = bbot.Policy(TARGET['scope'])
        self.assertEqual(policy.name('WWW.Example.com.'), 'www.example.com')
        for name in ('example.org', 'badexample.com', 'intranet.example.com', 'a.intranet.example.com', 'old.example.com', '../x'):
            self.assertIsNone(policy.name(name), name)
        self.assertEqual(policy.name('a.old.example.com'), 'a.old.example.com')  # only the name itself was excluded
        self.assertIsNone(policy.address('10.20.1.1'))
        self.assertEqual(policy.address('2001:0db8::1'), '2001:db8::1')
        self.assertIsNone(policy.url('https://u:p@www.example.com/'))
        self.assertIsNone(bbot.Policy({**TARGET['scope'], 'exact_host': True}).name('www.example.com'))

    def test_bbots_blacklist_holds_the_denied_ranges_every_exclusion_and_the_floor(self):
        external, internal = bbot.Policy(TARGET['scope']).blacklist(), bbot.Policy(TARGET['scope'], internal=True).blacklist()
        for entry in ('10.20.0.0/16', '198.51.100.7', 'intranet.example.com', 'old.example.com', '127.0.0.0/8', '169.254.0.0/16', 'localhost'):
            self.assertIn(entry, external)
        self.assertIn('192.168.0.0/16', external)
        self.assertNotIn('192.168.0.0/16', internal)  # private space only for an internal Sentinel

    def test_no_single_address_is_written_as_a_slash_32_or_slash_128(self):
        # bbot sorts its blacklist by (size, text); a one-address network has size 0, the same as the (0, 0) of the regex entry the kitchen-sink preset
        # adds, and the tie compares text with 0: ``TypeError: '<' not supported between instances of 'int' and 'str'`` before anything is scanned (a
        # deep discovery, which always runs kitchen-sink, died in under a second). Bare addresses sort as size -1.
        for internal in (False, True):
            for entry in bbot.Policy({**TARGET['scope'], 'deny_ranges': ['203.0.113.9/32', '2001:db8:1::5/128']}, internal=internal).blacklist():
                if '/' in entry:
                    net = ipaddress.ip_network(entry)
                    self.assertLess(net.prefixlen, net.max_prefixlen, entry)
        entries = bbot.Policy({'in_scope_domains': ['example.com'], 'deny_ranges': ['203.0.113.9/32']}).blacklist()
        for entry in ('::1', '::', '203.0.113.9'):
            self.assertIn(entry, entries)
        self.assertIn('fe80::/10', entries)  # a real range stays a range

    def test_a_task_with_no_domain_in_scope_is_refused(self):
        with self.assertRaises(bbot.RunError):
            bbot.Policy({'in_scope_domains': ['../etc']})


class CommandTests(unittest.TestCase):
    def test_the_command_is_the_servers_mode_and_nothing_free_form(self):
        cmd = bbot.build_command(TARGET, '/w/scans', '/w/blacklist.txt', '/w/keys.yml')
        self.assertEqual(cmd[:8], [bbot.BBOT_BIN, '-t', 'example.com', '-p', 'subdomain-enum', 'web', 'web-screenshots', '/w/keys.yml'])
        for part in (['-em', 'trufflehog'], ['-rf', 'safe'], ['--force'], ['-b', '/w/blacklist.txt'], ['-o', '/w/scans'], ['--json', '-y', '--no-color']):
            self.assertTrue(any(cmd[i:i + len(part)] == part for i in range(len(cmd))), part)
        odd = {**TARGET, 'presets': ['subdomain-enum', '; rm -rf /'], 'exclude_modules': ['x y'], 'require_flags': ['aggressive'], 'force': 'yes',
               'trufflehog': True, 'strict_scope': True}
        cmd = bbot.build_command(odd, '/o', '/b')
        self.assertNotIn('; rm -rf /', cmd)
        self.assertNotIn('x y', cmd)
        self.assertNotIn('-rf', cmd)
        self.assertNotIn('--force', cmd)
        self.assertIn('--strict-scope', cmd)
        self.assertNotIn('trufflehog', cmd)  # the task allows it
        bounty = {**odd, 'scope': {**TARGET['scope'], 'bounty': True}}
        self.assertIn('trufflehog', bbot.build_command(bounty, '/o', '/b'))  # never for a bug bounty project, whatever the task says
        for bad in ('-x.example.com', '--help', 'localhost', '192.0.2.1', 'a b.example.com'):
            with self.assertRaises(bbot.RunError, msg=bad):
                bbot.build_command({**TARGET, 'domain': bad}, '/o', '/b')

    def test_a_module_bbot_no_longer_has_is_never_named(self):
        """Every server up to 1.5.4.2 names gitdumper in the default discovery; bbot 3.1.1 removed it and refuses to start on a name it does not know."""
        task = {**TARGET, 'trufflehog': True, 'modules': ['dnsbrute', 'trufflehog', 'git_clone', 'gitdumper', 'docker_pull', 'dockerhub'],
                'exclude_modules': ['gitdumper', 'ipneighbor']}
        cmd = bbot.build_command(task, '/o', '/b')
        self.assertNotIn('gitdumper', cmd)
        named = cmd[cmd.index('-m') + 1:cmd.index('-em')]
        self.assertEqual(named, ['dnsbrute', 'trufflehog', 'git_clone', 'docker_pull', 'dockerhub'])
        self.assertIn('ipneighbor', self.excluded(cmd))

    def config_of(self, cmd):
        """The ``-c key=value ...`` options of a command as a dict."""
        self.assertIn('-c', cmd)
        out = {}
        for part in cmd[cmd.index('-c') + 1:]:
            if part.startswith('-'):
                break
            key, _, value = part.partition('=')
            out[key] = value
        return out

    def excluded(self, cmd):
        if '-em' not in cmd:
            return []
        out = []
        for part in cmd[cmd.index('-em') + 1:]:
            if part.startswith('-'):
                break
            out.append(part)
        return out

    def test_bbot_3_1_is_held_to_the_3_0_2_dns_pace(self):
        """3.1.0 raised dns.threads from 10 to 50 (and 25 for subdomain-enum, which no longer sets it), added a 256 ceiling and brute force through up to 600
        resolvers with no rate limit and 20 retries. A Sentinel inside a customer network must not send more DNS than 3.0.2 did."""
        for presets, threads in ((['subdomain-enum', 'web'], '25'), (['kitchen-sink'], '25'), (['web'], '10'), (['web-screenshots'], '10')):
            config = self.config_of(bbot.build_command({**TARGET, 'presets': presets}, '/o', '/b'))
            self.assertEqual(config['dns.threads'], threads, presets)
            self.assertEqual(config['dns.max_concurrency'], threads, presets)  # the ceiling over all resolvers is one resolver's 3.0.2 share
            self.assertLessEqual(float(config['dns.brute_rate_limit']), 1000, presets)
            self.assertGreater(float(config['dns.brute_rate_limit']), 0, presets)  # 0 is unlimited
            self.assertLessEqual(int(config['dns.brute_retries']), 3, presets)

    def test_baddns_runs_every_check_in_every_mode(self):
        """NS (a dangling delegation hands over the whole zone), the mail authentication checks and DELEGATION run in the default mode too."""
        every = '[CNAME,NS,MX,TXT,references,DMARC,SPF,MTA-STS,WILDCARD,DELEGATION]'
        for presets in (['subdomain-enum', 'web', 'web-screenshots'], ['subdomain-enum'], ['kitchen-sink']):
            config = self.config_of(bbot.build_command({**TARGET, 'presets': presets, 'require_flags': []}, '/o', '/b'))
            self.assertEqual(config['modules.baddns.enabled_submodules'], every, presets)

    def test_extra_modules_the_task_names_are_added_and_nothing_else(self):
        cmd = bbot.build_command({**TARGET, 'trufflehog': True, 'exclude_modules': [], 'modules': ['dnsbrute', 'waf_bypass', 'trufflehog', 'git_clone', 'docker_pull',
                                                                            'fingerprintx', 'nowafpls', 'jadx', 'lightfuzz', '--force', 'dnsbrute']},
                                 '/o', '/b')
        added = cmd[cmd.index('-m') + 1:cmd.index('-em')]
        self.assertEqual(added, ['dnsbrute', 'waf_bypass', 'trufflehog', 'git_clone', 'docker_pull', 'fingerprintx'])
        self.assertNotIn('trufflehog', self.excluded(cmd))

    def test_trufflehog_named_by_a_task_that_may_not_run_it_stays_out(self):
        for target in ({**TARGET, 'trufflehog': False, 'exclude_modules': [], 'modules': ['trufflehog']},
                       {**TARGET, 'trufflehog': True, 'exclude_modules': [], 'modules': ['trufflehog'], 'scope': {**TARGET['scope'], 'bounty': True}}):
            cmd = bbot.build_command(target, '/o', '/b')
            self.assertIn('trufflehog', self.excluded(cmd))
            self.assertNotIn('-m', cmd)

    def test_a_stored_key_turns_its_module_on(self):
        """A keyed module no preset of the mode runs (dehashed, credshed, ipstack...) runs when the project stored its key, and only then."""
        keys = {'modules': {'dehashed': {'api_key': 'k'}, 'credshed': {'username': 'u', 'password': 'p', 'credshed_url': 'https://c.example'},
                            'ipstack': {'api_key': ''}, 'shodan_dns': {'api_key': 'j'}}}
        cmd = bbot.build_command({**TARGET, 'exclude_modules': []}, '/o', '/b', None, keys)
        added = cmd[cmd.index('-m') + 1:cmd.index('-em')]
        self.assertEqual(added, ['dehashed', 'credshed'])
        excluded = bbot.build_command({**TARGET, 'exclude_modules': ['dehashed']}, '/o', '/b', None, keys)
        self.assertNotIn('dehashed', excluded[excluded.index('-m') + 1:excluded.index('-em')])
        self.assertNotIn('-m', bbot.build_command({**TARGET, 'exclude_modules': []}, '/o', '/b'))

    def test_waf_bypass_never_tries_neighbouring_addresses(self):
        """An origin candidate is only an address an in-scope name resolves to: the neighbours of that address are nobody's shown property."""
        config = self.config_of(bbot.build_command({**TARGET, 'modules': ['waf_bypass']}, '/o', '/b'))
        self.assertEqual(config['modules.waf_bypass.search_ip_neighbors'], 'false')
        self.assertEqual(config['modules.waf_bypass.scan_targets_only'], 'false')

    def test_a_deep_scan_keeps_waf_fronted_hosts_out_of_lightfuzz(self):
        """3.1.0 fuzzes WAF-tagged hosts by default (avoid_wafs: try_bypasses) and pads request bodies with nowafpls to get past the WAF; 3.0.2 skipped them."""
        for presets in (['subdomain-enum'], ['kitchen-sink']):
            cmd = bbot.build_command({**TARGET, 'presets': presets, 'require_flags': []}, '/o', '/b')
            self.assertEqual(self.config_of(cmd)['modules.lightfuzz.avoid_wafs'], 'always')
            self.assertIn('nowafpls', self.excluded(cmd))

    def test_modules_new_in_3_1_that_send_more_than_3_0_2_or_need_a_key_are_left_out(self):
        cmd = bbot.build_command(TARGET, '/o', '/b')
        for module in ('js_unpacker', 'dnsdumpster', 'otilabs', 'nowafpls', 'trufflehog'):
            self.assertIn(module, self.excluded(cmd), module)
        # a project that stored a key for one of them gets it back; the other stays out
        keyed = bbot.build_command(TARGET, '/o', '/b', None, {'modules': {'dnsdumpster': {'api_key': 'k'}, 'shodan_dns': {'api_key': 'j'}}})
        self.assertNotIn('dnsdumpster', self.excluded(keyed))
        self.assertIn('otilabs', self.excluded(keyed))
        self.assertIn('nowafpls', self.excluded(keyed))
        # a key under another name does not count, and a task that excludes a module itself does not list it twice
        dup = bbot.build_command({**TARGET, 'exclude_modules': ['otilabs', 'dnsdumpster']}, '/o', '/b')
        self.assertEqual(self.excluded(dup).count('otilabs'), 1)
        self.assertEqual(self.excluded(dup).count('dnsdumpster'), 1)

    def test_jadx_never_runs_because_the_image_carries_neither_it_nor_java(self):
        """kitchen-sink names jadx, which needs a Java runtime the image does not have; the image does not carry jadx either, so it is always left out."""
        for presets in (['kitchen-sink'], ['subdomain-enum'], ['web', 'web-screenshots']):
            cmd = bbot.build_command({**TARGET, 'presets': presets, 'require_flags': []}, '/o', '/b')
            self.assertIn('jadx', self.excluded(cmd), presets)
        self.assertIn('jadx', self.excluded(bbot.build_command({**TARGET, 'presets': ['kitchen-sink'], 'exclude_modules': ['jadx']}, '/o', '/b')))
        self.assertEqual(self.excluded(bbot.build_command({**TARGET, 'exclude_modules': ['jadx']}, '/o', '/b')).count('jadx'), 1)

    def test_the_settings_never_come_from_the_task(self):
        odd = {**TARGET, 'config': {'dns': {'threads': 500}}, 'dns_threads': 500, 'exclude_modules': ['x=1']}
        cmd = bbot.build_command(odd, '/o', '/b')
        self.assertNotIn('500', ' '.join(cmd))
        self.assertEqual(self.config_of(cmd)['dns.threads'], '25')


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(self.dir, ignore_errors=True))

    def test_a_finding_keeps_bbots_confidence(self):
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        c.add(event('FINDING', {'name': 'Dangling NS', 'description': 'Dangling NS record', 'host': 'www.example.com', 'severity': 'HIGH',
                                'confidence': 'confirmed'}, 'www.example.com', module='baddns'))
        c.add(event('FINDING', {'description': 'Something', 'host': 'www.example.com', 'severity': 'LOW', 'confidence': 'sure'}, 'www.example.com'))
        batch = c.take(1)
        self.assertEqual(batch['findings'][0]['confidence'], 'CONFIRMED')
        self.assertNotIn('confidence', batch['findings'][1])  # a value bbot does not define is not passed on
        self.assertEqual(list(Draft202012Validator(contract.partial_schema('bbot_discovery')).iter_errors(batch)), [])

    def test_a_secret_in_a_downloaded_repository_is_the_domains_finding(self):
        """trufflehog names the provider's host (github.com) for a secret in a repository git_clone downloaded: never in scope, so the finding is
        the scanned domain's, with where it was found in the text. Any other module's out-of-scope finding is still dropped."""
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        c.add(event('FINDING', {'name': 'TruffleHog - AWS', 'description': 'Verified Secret Found. Detector Type: [AWS]', 'host': 'github.com',
                                'severity': 'HIGH', 'confidence': 'CONFIRMED'}, 'github.com', module='trufflehog', scope_distance=2))
        c.add(event('FINDING', {'description': 'Open thing', 'host': 'other.example.net', 'severity': 'HIGH'}, 'other.example.net',
                    module='nuclei', scope_distance=1))
        batch = c.take(1)
        self.assertEqual(len(batch['findings']), 1)
        row = batch['findings'][0]
        self.assertEqual((row['host'], row['module'], row['confidence'], row['severity']), ('example.com', 'trufflehog', 'CONFIRMED', 3))
        self.assertIn('downloaded from github.com', row['description'])
        self.assertEqual(row['name'], 'Verified Secret Found. Detector Type')  # named as an in-scope trufflehog finding is
        self.assertEqual(list(Draft202012Validator(contract.partial_schema('bbot_discovery')).iter_errors(batch)), [])

    def test_organization_assets_become_inventory_items(self):
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        for e in (event('AZURE_TENANT', {'tenant-id': 'a1b2c3d4-0000-0000-0000-000000000001', 'tenant-names': ['exampleco'],
                                         'domains': ['example.com', 'example-group.net', 'exampleco.onmicrosoft.com']}, '', module='azure_tenant', scope_distance=1),
                  event('DNS_NAME', 'example-holdings.org', 'example-holdings.org', tags=['affiliate'], module='sslcert', scope_distance=1),
                  event('DNS_NAME', 'cdn.vendor.net', 'cdn.vendor.net', scope_distance=1),  # a neighbour, not an affiliate
                  event('STORAGE_BUCKET', {'name': 'example-backups', 'url': 'https://example-backups.s3.amazonaws.com/'}, 'example-backups.s3.amazonaws.com',
                        tags=['cloud-amazon'], module='bucket_amazon', scope_distance=1),
                  event('CODE_REPOSITORY', {'url': 'https://github.com/exampleco/api'}, 'github.com', tags=['git'], module='github_org', scope_distance=1),
                  event('EMAIL_ADDRESS', 'Jane.Doe@example.com', 'example.com', module='hunterio'),
                  event('EMAIL_ADDRESS', 'someone@gmail.com', 'gmail.com', module='hunterio'),
                  event('ASN', {'asn': 64500, 'name': 'EXAMPLE-AS', 'description': 'Example', 'country': 'US', 'subnets': ['192.0.2.0/24']}, '', module='asn')):
            c.add(e)
        batch = c.take(1)
        got = {(a['kind'], a['value']) for a in batch['assets']}
        self.assertEqual(got, {('azure_tenant', 'a1b2c3d4-0000-0000-0000-000000000001'), ('affiliate_domain', 'example-group.net'),
                               ('affiliate_domain', 'exampleco.onmicrosoft.com'), ('affiliate_domain', 'example-holdings.org'),
                               ('storage_bucket', 'https://example-backups.s3.amazonaws.com/'), ('code_repository', 'https://github.com/exampleco/api'),
                               ('email', 'jane.doe@example.com'), ('asn', 'AS64500')})
        bucket = next(a for a in batch['assets'] if a['kind'] == 'storage_bucket')
        self.assertEqual(bucket['detail'], {'name': 'example-backups', 'provider': 'amazon'})
        self.assertNotIn('example-holdings.org', batch['subdomains'])  # inventory, never a host to scan
        self.assertEqual(list(Draft202012Validator(contract.partial_schema('bbot_discovery')).iter_errors(batch)), [])

    def test_a_wildcard_zone_adds_no_made_up_host_and_no_resolution(self):
        """bbot tags a name that only resolves through a wildcard with ``wildcard`` and can emit ``_wildcard.<parent>``. Neither is a host (review M5)."""
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        for e in (event('DNS_NAME', 'www.example.com', 'www.example.com', resolved_hosts=['192.0.2.10']),
                  event('DNS_NAME', 'random-a1b2.example.com', 'random-a1b2.example.com', tags=['a-record', 'wildcard'], resolved_hosts=['192.0.2.55']),
                  event('DNS_NAME', '_wildcard.example.com', '_wildcard.example.com', resolved_hosts=['192.0.2.55']),
                  event('DNS_NAME', 'mail.example.com', 'mail.example.com', tags=['wildcard'], resolved_hosts=['192.0.2.55']),
                  event('DNS_NAME', 'example.com', 'example.com', tags=['wildcard-domain'])):  # the zone that has the wildcard is a real name
            c.add(e)
        batch = c.take(1)
        self.assertEqual(sorted(batch['subdomains']), ['example.com', 'www.example.com'])
        self.assertEqual(batch['resolutions'], [{'name': 'www.example.com', 'ip': '192.0.2.10'}])
        self.assertNotIn('192.0.2.55', batch['ips'])

    def test_an_ipv6_resolution_is_kept_in_its_canonical_form(self):
        """SN-5: a name's AAAA answer is a resolution like an A answer; an IPv6-only host is not left without an address. A denied one is still dropped."""
        c = bbot.Collector(bbot.Policy({**TARGET['scope'], 'deny_ranges': [*TARGET['scope']['deny_ranges'], 'fd00::/8']}), self.dir)
        c.add(event('DNS_NAME', 'www.example.com', 'www.example.com', resolved_hosts=['2001:0db8::1', '192.0.2.10', 'fd00::5', '::ffff:10.20.0.1']))
        c.add(event('DNS_NAME', 'v6.example.com', 'v6.example.com', resolved_hosts=['2001:db8::2']))
        batch = c.take(1)
        self.assertEqual(sorted(batch['ips']), ['192.0.2.10', '2001:db8::1', '2001:db8::2'])
        self.assertEqual(sorted((r['name'], r['ip']) for r in batch['resolutions']),
                         [('v6.example.com', '2001:db8::2'), ('www.example.com', '192.0.2.10'), ('www.example.com', '2001:db8::1')])
        self.assertEqual(list(Draft202012Validator(contract.partial_schema('bbot_discovery')).iter_errors(batch)), [])

    def test_events_become_a_batch_in_contract_held_to_the_scope(self):
        os.makedirs(os.path.join(self.dir, 'demo_scan', 'gowitness'))
        with open(os.path.join(self.dir, 'demo_scan', 'gowitness', 'shot.png'), 'wb') as handle:
            handle.write(PNG)
        with open(os.path.join(self.dir, 'secret.png'), 'wb') as handle:
            handle.write(PNG)
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        for e in (event('SCAN', {'name': 'demo_scan'}),
                  event('DNS_NAME', 'www.example.com', 'www.example.com', id='1', resolved_hosts=['192.0.2.10', '10.20.0.5']),
                  event('DNS_NAME', 'mail.example.org', 'mail.example.org'),
                  event('DNS_NAME', 'ns.example.com', 'ns.example.com', scope_distance=1),
                  event('OPEN_TCP_PORT', 'www.example.com:443', 'www.example.com', parent='1'),
                  event('URL', 'https://www.example.com/', 'www.example.com', tags=['status-200']),
                  event('TECHNOLOGY', {'host': 'www.example.com', 'technology': 'nginx'}, 'www.example.com'),
                  event('HTTP_RESPONSE', {'url': 'https://www.example.com/', 'status_code': 200, 'title': 'Hi', 'header': {'server': 'nginx'}}, 'www.example.com'),
                  event('FINDING', {'description': 'Possible takeover: x', 'host': 'www.example.com', 'severity': 'MEDIUM'}, 'www.example.com', module='baddns'),
                  event('WEBSCREENSHOT', {'path': 'gowitness/shot.png', 'url': 'https://www.example.com/'}, 'www.example.com'),
                  event('WEBSCREENSHOT', {'path': '../secret.png', 'url': 'https://www.example.com/'}, 'www.example.com')):
            c.add(e)
        batch = c.take(1)
        self.assertEqual(list(Draft202012Validator(contract.partial_schema('bbot_discovery')).iter_errors(batch)), [])
        self.assertEqual(batch['subdomains'], ['www.example.com'])
        self.assertEqual((batch['ips'], batch['resolutions']), (['192.0.2.10'], [{'name': 'www.example.com', 'ip': '192.0.2.10'}]))
        self.assertEqual(batch['ports'], [{'host': 'www.example.com', 'port': 443}])
        self.assertEqual(batch['urls'], [{'url': 'https://www.example.com/', 'status': 200}])
        self.assertEqual(batch['http'][0]['webserver'], 'nginx')
        self.assertEqual((batch['findings'][0]['name'], batch['findings'][0]['severity']), ('Possible takeover', 2))
        self.assertEqual(len(batch['screenshots']), 1)
        self.assertEqual(base64.b64decode(batch['screenshots'][0]['data']), PNG)
        self.assertEqual(batch['scan_name'], 'demo_scan')
        self.assertEqual(c.waiting(), 0)

    def test_a_long_screenshot_name_keeps_its_extension(self):
        """gowitness names a picture after its URL, which can be far past the contract's 120 characters: the stem is cut, never the extension, because
        the server drops a screenshot whose extension is not its content type. A name with the wrong extension or none gets the type's own."""
        folder = os.path.join(self.dir, 'demo_scan', 'gowitness')
        os.makedirs(folder)
        long_png = 'https---www.example.com-' + 'a' * 200 + '.png'
        names = {long_png: PNG, 'page.html': PNG, 'noext': PNG, 'b' * 150 + '.jpeg': b'\xff\xd8\xff\xe0' + b'\0' * 16}
        for name, raw in names.items():
            with open(os.path.join(folder, name), 'wb') as handle:
                handle.write(raw)
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        c.add(event('SCAN', {'name': 'demo_scan'}))
        for name in names:
            c.add(event('WEBSCREENSHOT', {'path': f'gowitness/{name}', 'url': 'https://www.example.com/'}, 'www.example.com'))
        batch = c.take(1)
        self.assertEqual(list(Draft202012Validator(contract.partial_schema('bbot_discovery')).iter_errors(batch)), [])
        got = [(s['filename'], s['content_type']) for s in batch['screenshots']]
        self.assertEqual(got, [(long_png[:116] + '.png', 'image/png'), ('page.html.png', 'image/png'), ('noext.png', 'image/png'),
                               ('b' * 115 + '.jpeg', 'image/jpeg')])
        self.assertTrue(all(len(name) <= 120 for name, _ in got))

    def test_a_technology_that_bbot_3_1_names_by_product_still_carries_its_version_for_the_server(self):
        """bbot 3.1 sends ``technology: openssh`` and the CPE in a new ``cpe`` field; 3.0.2 sent the CPE itself. The server reads a product and version out of a
        CPE (``correlation.split_name_version``) but would see only a product name with no version, so an application CPE is stored as before."""
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        for e in (event('TECHNOLOGY', {'host': 'www.example.com', 'technology': 'openssh', 'cpe': 'cpe:/a:openbsd:openssh:7.2p2'}, 'www.example.com'),
                  event('TECHNOLOGY', {'host': 'www.example.com', 'technology': 'tomcat', 'cpe': 'cpe:2.3:a:apache:tomcat:9.0.50:*:*:*:*:*:*:*'}, 'www.example.com'),
                  event('TECHNOLOGY', {'host': 'www.example.com', 'technology': 'linux_kernel', 'cpe': 'cpe:/o:linux:linux_kernel:5.4'}, 'www.example.com'),
                  event('TECHNOLOGY', {'host': 'www.example.com', 'technology': 'nginx'}, 'www.example.com'),
                  event('TECHNOLOGY', {'host': 'www.example.com', 'technology': 'odd', 'cpe': 'not a cpe'}, 'www.example.com')):
            c.add(e)
        names = sorted(t['technology'] for t in c.take(1)['technologies'])
        self.assertEqual(names, ['cpe:/a:openbsd:openssh:7.2p2', 'cpe:2.3:a:apache:tomcat:9.0.50:*:*:*:*:*:*:*', 'linux_kernel', 'nginx', 'odd'])

    def test_every_technology_name_the_collector_stores_is_one_the_server_can_split(self):
        """The server's own parser, ``cveFeed.correlation.split_name_version`` (copied here: the Sentinel library does not import the server), on what is stored."""
        cpe = re.compile(r"^cpe:(?:/a:|2\.3:a:)([^:\s]*):([^:\s]+)(?::([^:\s]+))?", re.IGNORECASE)
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        c.add(event('TECHNOLOGY', {'host': 'www.example.com', 'technology': 'openssh', 'cpe': 'cpe:/a:openbsd:openssh:7.2p2'}, 'www.example.com'))
        stored = c.take(1)['technologies'][0]['technology']
        match = cpe.match(stored)
        self.assertEqual((match.group(2), match.group(3)), ('openssh', '7.2p2'))

    def test_a_finding_carries_its_port(self):
        """SN-9: a bbot FINDING names a port (a TLS or TCP finding): it is kept, from the payload, the event or the URL, else left out."""
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        c.add(event('FINDING', {'description': 'Weak cipher: x', 'host': 'www.example.com', 'port': 8443, 'severity': 'LOW'}, 'www.example.com', module='sslcert'))
        c.add(event('FINDING', {'description': 'Open admin: y', 'host': 'www.example.com', 'severity': 'LOW'}, 'www.example.com', module='x', port=2222))
        c.add(event('FINDING', {'description': 'Bad page: z', 'host': 'www.example.com', 'url': 'https://www.example.com:9443/a', 'severity': 'LOW'}, 'www.example.com', module='x'))
        c.add(event('FINDING', {'description': 'Bad page: w', 'host': 'www.example.com', 'url': 'https://www.example.com/a', 'severity': 'LOW'}, 'www.example.com', module='x'))
        c.add(event('FINDING', {'description': 'No port: v', 'host': 'www.example.com', 'severity': 'INFO'}, 'www.example.com', module='x'))
        c.add(event('FINDING', {'description': 'Absurd: u', 'host': 'www.example.com', 'port': 99999, 'severity': 'INFO'}, 'www.example.com', module='x'))
        batch = c.take(1)
        self.assertEqual([f.get('port') for f in batch['findings']], [8443, 2222, 9443, 443, None, None])
        self.assertEqual(list(Draft202012Validator(contract.partial_schema('bbot_discovery')).iter_errors(batch)), [])

    def test_a_list_cut_at_the_run_cap_is_counted(self):
        """SN-6: events, http responses and screenshots past the run's cap are dropped, and the collector says how many."""
        os.makedirs(os.path.join(self.dir, 'demo_scan', 'gowitness'))
        with open(os.path.join(self.dir, 'demo_scan', 'gowitness', 'shot.png'), 'wb') as handle:
            handle.write(PNG)
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        c.add(event('SCAN', {'name': 'demo_scan'}))
        with mock.patch.object(bbot, 'MAX_EVENTS', 3), mock.patch.object(bbot, 'MAX_HTTP', 2), mock.patch.object(bbot, 'MAX_SCREENSHOTS', 1):
            for i in range(5):
                c.add(event('DNS_NAME', f'h{i}.example.com', f'h{i}.example.com'))
                c.add(event('HTTP_RESPONSE', {'url': f'https://www.example.com/{i}', 'status_code': 200}, 'www.example.com'))
                c.add(event('WEBSCREENSHOT', {'path': 'gowitness/shot.png', 'url': f'https://www.example.com/{i}'}, 'www.example.com'))
        got = {row['what']: row for row in c.cuts.as_list()}
        self.assertEqual({k: (v['kind'], v['dropped']) for k, v in got.items()}, {'events': ('items', 7), 'http': ('items', 3), 'screenshots': ('items', 4)})
        self.assertEqual(got['events']['limit'], 3)

    def test_a_repeated_event_past_the_cap_is_counted_once(self):
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        with mock.patch.object(bbot, 'MAX_EVENTS', 1):
            for _ in range(3):
                c.add(event('DNS_NAME', 'a.example.com', 'a.example.com'))
                c.add(event('DNS_NAME', 'b.example.com', 'b.example.com'))
        self.assertEqual([r['dropped'] for r in c.cuts.as_list()], [1])

    def test_a_list_over_its_cap_spills_into_the_next_batch(self):
        c = bbot.Collector(bbot.Policy(TARGET['scope']), self.dir)
        for i in range(bbot.LIMITS['subdomains'] + 5):
            c.add(event('DNS_NAME', f'h{i}.example.com', f'h{i}.example.com'))
        self.assertEqual(len(c.take(1)['subdomains']), bbot.LIMITS['subdomains'])
        self.assertEqual(len(c.take(2)['subdomains']), 5)

    def test_the_caps_equal_the_contracts(self):
        props = contract.load()['$defs']['partials']['bbot_discovery']['properties']
        self.assertEqual({k: props[k]['maxItems'] for k in bbot.LIMITS}, bbot.LIMITS)
        self.assertEqual(tuple(props['events']['items']['properties']['type']['enum']), bbot.INTERESTING)


class SenderTests(unittest.TestCase):
    def test_a_batch_is_retried_until_taken_and_a_409_stops_the_run(self):
        client = FakeClient([httpclient.ApiError(503, 'busy'), httpclient.ApiError(429, 'later')])
        sender = bbot.Sender(client, 7, sleep=lambda s: False)
        sender.send({'subdomains': []})
        self.assertEqual(sender.seq, 1)
        self.assertEqual([b['seq'] for b in client.batches()], [1, 1, 1])
        sender = bbot.Sender(FakeClient([httpclient.ApiError(409, 'stop')]), 7, sleep=lambda s: False)
        with self.assertRaises(bbot.Stopped):
            sender.send({})
        with self.assertRaises(bbot.RunError):
            bbot.Sender(FakeClient([httpclient.ApiError(400, 'bad')]), 7, sleep=lambda s: False).send({})


class RunTests(unittest.TestCase):
    LINES = [event('SCAN', {'name': 'demo_scan'}), event('DNS_NAME', 'www.example.com', 'www.example.com'),
             event('DNS_NAME', 'api.example.com', 'api.example.com')]

    def run_with(self, proc, client=None, target=None):
        client = client or FakeClient()
        seen = {}

        def popen(cmd, **kwargs):
            seen['cmd'] = cmd
            work = os.path.dirname(cmd[cmd.index('-b') + 1])
            with open(cmd[cmd.index('-b') + 1], encoding='utf-8') as handle:
                seen['blacklist'] = handle.read()
            seen['keys'] = None
            if os.path.exists(os.path.join(work, 'keys.yml')):
                with open(os.path.join(work, 'keys.yml'), encoding='utf-8') as handle:
                    seen['keys'] = handle.read()
            seen['work'] = work
            return proc
        with mock.patch.object(bbot, '_stop'):
            result = bbot.run_bbot_discovery(target or TARGET, client, 7, halted=threading.Event(), popen=popen)
        return result, client, seen

    def test_a_whole_run_posts_its_batches_and_closes_with_their_count(self):
        result, client, seen = self.run_with(FakeProc(self.LINES))
        self.assertEqual(client.batches()[0]['subdomains'], ['www.example.com', 'api.example.com'])
        self.assertEqual(result['partials'], len(client.batches()))
        self.assertEqual((result['outcome'], result['mode'], result['incomplete'], result['scan_name']), ('done', 'standard', '', 'demo_scan'))
        self.assertEqual(list(Draft202012Validator(contract.result_schema('bbot_discovery')).iter_errors(result)), [])
        self.assertIn('10.20.0.0/16', seen['blacklist'])
        self.assertIsNone(seen['keys'])
        self.assertFalse(os.path.exists(seen['work']))  # the private directory goes with the run

    def test_keys_are_read_once_and_reach_bbot_only_through_the_private_file(self):
        client = FakeClient(keys={'modules': {'shodan_dns': {'api_key': 'KEY-1234567'}}})
        stderr = 'Setup soft-failed for shodan_dns: Error with API (401) key KEY-1234567\n'
        result, client, seen = self.run_with(FakeProc(self.LINES, stderr=stderr), client=client, target={**TARGET, 'api_keys': True})
        self.assertEqual([p for _m, p, _b in client.calls if p.endswith('/secret')], ['sentinel/tasks/7/secret'])
        self.assertIn('KEY-1234567', seen['keys'])
        self.assertNotIn('KEY-1234567', json.dumps(seen['cmd']))
        self.assertEqual(result['problems'][0]['module'], 'shodan_dns')
        self.assertNotIn('KEY-1234567', json.dumps(result))

    def test_the_builtin_scanners_proxy_reaches_bbot_only_through_the_private_file(self):
        with mock.patch.object(bbot.egress, 'for_tool', return_value=['http://user:pw-secret@proxy.example:3128']):
            result, _client, seen = self.run_with(FakeProc(self.LINES))
        self.assertEqual(json.loads(seen['keys'])['config']['web']['http_proxy'], 'http://user:pw-secret@proxy.example:3128')
        self.assertNotIn('pw-secret', json.dumps(seen['cmd']))
        with mock.patch.object(bbot.egress, 'for_tool', side_effect=bbot.egress.ProxyUnavailable('no proxy suits bbot')):
            with self.assertRaises(bbot.RunError):
                self.run_with(FakeProc(self.LINES))

    def test_a_run_that_hit_a_cap_or_its_time_limit_says_so_in_its_result(self):
        class InstantTimer:  # the time limit passes as soon as the run starts
            def __init__(self, seconds, function):
                self.function, self.daemon = function, True

            def start(self):
                self.function()

            def cancel(self):
                pass
        with mock.patch.object(bbot, 'MAX_EVENTS', 1), mock.patch.object(bbot.threading, 'Timer', InstantTimer):
            result, _client, _seen = self.run_with(FakeProc(self.LINES))
        self.assertIn('time limit', result['incomplete'])
        self.assertEqual(sorted((c['what'], c['kind']) for c in result['cuts']), [('events', 'items'), ('time_limit', 'time')])
        self.assertEqual([c for c in result['cuts'] if c['what'] == 'events'][0]['dropped'], 1)
        self.assertEqual(list(Draft202012Validator(contract.result_schema('bbot_discovery')).iter_errors(result)), [])
        whole, _c, _s = self.run_with(FakeProc(self.LINES))
        self.assertNotIn('cuts', whole)

    def test_a_run_that_fails_part_way_is_incomplete_and_one_that_found_nothing_is_an_error(self):
        result, _client, _seen = self.run_with(FakeProc(self.LINES, code=-9))
        self.assertIn('memory', result['incomplete'])
        with self.assertRaises(bbot.RunError):
            self.run_with(FakeProc([], code=1, stderr='Traceback\nValueError: boom\n'))

    def test_bbot_never_installs_dependencies_in_a_running_sentinel(self):
        # bbot keys its record of installed dependencies by hostname, so the one written at image build never matches in a container, and bbot then
        # wants root (sudo -K) to install again. The image installs them at build; the command must say not to look.
        self.assertIn('--no-deps', bbot.build_command(TARGET, '/o', '/b'))
        self.assertIn('--no-deps', bbot.build_command({**TARGET, 'presets': ['kitchen-sink'], 'require_flags': []}, '/o', '/b'))

    def test_a_bbot_that_cannot_start_for_want_of_root_says_so_in_plain_words(self):
        traceback = ('Traceback (most recent call last):\n  File "installer.py", line 437, in ensure_root\n'
                     "PermissionError: [Errno 13] Permission denied: 'sudo'\n")
        with self.assertRaises(bbot.RunError) as caught:
            self.run_with(FakeProc([], code=1, stderr=traceback))
        message = str(caught.exception)
        self.assertIn('bbot cannot start', message)
        self.assertIn('needs root', message)
        self.assertNotIn('Permission denied', message)
        self.assertLessEqual(len(message), 300)
        self.assertEqual(bbot.start_failure(['ValueError: boom']), '')

    def test_a_bbot_that_dies_at_start_names_the_exception_and_where_it_came_from(self):
        traceback = ('[INFO] Reading blacklist from file: /tmp/b.txt\n[ERRR] Unhandled exception: \'<\' not supported between instances of \'str\' and \'int\'\n'
                     '[CRIT] Unhandled exception: \'<\' not supported between instances of \'str\' and \'int\'\n[DBUG] Traceback (most recent call last):\n'
                     '  File "/opt/bbot-venv/lib/python3.14/site-packages/bbot/cli.py", line 429, in main\n'
                     '  File "/opt/bbot-venv/lib/python3.14/site-packages/bbot/scanner/target.py", line 117, in add\n'
                     "TypeError: '<' not supported between instances of 'str' and 'int'\n")
        with self.assertLogs('sentinel.bbot', 'ERROR') as logged, self.assertRaises(bbot.RunError) as caught:
            self.run_with(FakeProc([], code=1, stderr=traceback))
        message = str(caught.exception)
        self.assertIn("TypeError: '<' not supported", message)
        self.assertIn('bbot/scanner/target.py:117 in add', message)
        self.assertLessEqual(len(message), 300)
        self.assertIn('Reading blacklist from file', logged.output[0])  # the whole tail is in the log, not only its last line
        self.assertIn('[module paramminer_headers.handle_event]', bbot.crash_summary(['[ERRR] Error in paramminer_headers.handle_event', 'ValueError: x']))
        self.assertEqual(bbot.crash_summary(['just a log line']), '')

    def test_a_stop_from_the_server_ends_the_run(self):
        client = FakeClient([httpclient.ApiError(409, 'the scan was stopped')])
        with self.assertRaises(bbot.Stopped):
            self.run_with(FakeProc(self.LINES), client=client)

class KeyHandlingTests(unittest.TestCase):
    """A key value reaches bbot only through the 0600 file; it is in no batch, no result, no error, no log, and its directory is gone afterwards."""

    LINES = RunTests.LINES
    run_with = RunTests.run_with
    KEY = 'FAKE-KEY-0123456789abcdef'
    KEYS = {'modules': {'shodan_dns': {'api_key': KEY}, 'censys': {'api_id': 'FAKE-ID-aaaa1111', 'api_secret': 'FAKE-SECRET-bbbb2222'}}}

    def leaky_lines(self):
        k = self.KEY
        return [event('SCAN', {'name': 'demo_scan'}), event('DNS_NAME', 'www.example.com', 'www.example.com'),
                event('FINDING', {'description': f'shodan_dns said key={k} was bad', 'host': 'www.example.com', 'severity': 'LOW'}, 'www.example.com', module='shodan_dns'),
                event('TECHNOLOGY', {'technology': f'Thing {k}', 'host': 'www.example.com'}, 'www.example.com'),
                event('HTTP_RESPONSE', {'url': f'https://www.example.com/?apikey={k}', 'host': 'www.example.com', 'title': f'T {k}', 'status_code': 200},
                      'www.example.com')]

    def test_no_key_value_in_any_batch_or_result_or_error(self):
        client = FakeClient(keys=self.KEYS)
        stderr = f'Setup soft-failed for shodan_dns: 401 for key {self.KEY} and FAKE-SECRET-bbbb2222\n'
        with self.assertLogs('sentinel.bbot', 'ERROR') as logged:
            result, client, seen = self.run_with(FakeProc(self.leaky_lines(), code=1, stderr=stderr + f'ValueError: bad {self.KEY}\n'), client=client,
                                                 target={**TARGET, 'api_keys': True})
            logging_text = '\n'.join(logged.output)
        self.assertIn(self.KEY, seen['keys'])  # the file bbot reads has them
        wire = json.dumps(client.batches()) + json.dumps(result) + logging_text + json.dumps(seen['cmd'])
        for value in ('FAKE-KEY-0123456789abcdef', 'FAKE-ID-aaaa1111', 'FAKE-SECRET-bbbb2222'):
            self.assertNotIn(value, wire)
        self.assertTrue(client.batches())
        self.assertIn('***', json.dumps(client.batches()))  # masked, not dropped

    def test_a_run_error_message_carries_no_key(self):
        client = FakeClient(keys=self.KEYS)
        with self.assertRaises(bbot.RunError) as caught:
            self.run_with(FakeProc([], code=1, stderr=f'ValueError: refused for {self.KEY}\n'), client=client, target={**TARGET, 'api_keys': True})
        self.assertNotIn(self.KEY, str(caught.exception))

    def test_the_key_file_is_private_and_the_directory_is_removed_on_every_path(self):
        modes = {}

        def popen(cmd, **kwargs):
            work = os.path.dirname(cmd[cmd.index('-b') + 1])
            modes['dir'], modes['file'] = os.stat(work).st_mode & 0o777, os.stat(os.path.join(work, 'keys.yml')).st_mode & 0o777
            modes['work'] = work
            return FakeProc(self.leaky_lines())
        with mock.patch.object(bbot, '_stop'):
            bbot.run_bbot_discovery({**TARGET, 'api_keys': True}, FakeClient(keys=self.KEYS), 7, halted=threading.Event(), popen=popen)
        self.assertEqual((modes['dir'], modes['file']), (0o700, 0o600))
        self.assertFalse(os.path.exists(modes['work']))
        # a crash inside the run (the server stopped the task) removes it too
        modes.clear()

        def popen2(cmd, **kwargs):
            modes['work'] = os.path.dirname(cmd[cmd.index('-b') + 1])
            return FakeProc(self.leaky_lines())
        with mock.patch.object(bbot, '_stop'), self.assertRaises(bbot.Stopped):
            bbot.run_bbot_discovery({**TARGET, 'api_keys': True}, FakeClient([httpclient.ApiError(409, 'stopped')], keys=self.KEYS), 7,
                                    halted=threading.Event(), popen=popen2)
        self.assertFalse(os.path.exists(modes['work']))

    def test_the_secret_is_read_once_and_a_task_without_the_flag_reads_none(self):
        client = FakeClient(keys=self.KEYS)
        self.run_with(FakeProc(self.LINES), client=client, target=TARGET)
        self.assertEqual([p for _m, p, _b in client.calls if p.endswith('/secret')], [])

    def test_an_unreadable_secret_runs_without_keys(self):
        client = FakeClient(keys=None)
        result, _c, seen = self.run_with(FakeProc(self.LINES), client=client, target={**TARGET, 'api_keys': True})
        self.assertIsNone(seen['keys'])
        self.assertEqual(result['outcome'], 'done')

    def test_scrub_masks_nested_text_and_leaves_image_data_alone(self):
        body = {'a': [{'b': f'x {self.KEY} y'}], 'screenshots': [{'content_type': 'image/png', 'data': 'AAAA' + self.KEY[:8], 'filename': self.KEY + '.png'}], 'n': 3}
        out = bbot.scrub(body, bbot.secrets_of(self.KEYS))
        self.assertNotIn(self.KEY, json.dumps(out))
        self.assertEqual(out['screenshots'][0]['data'], 'AAAA' + self.KEY[:8])
        self.assertEqual(out['n'], 3)

    def test_stale_work_directories_are_swept_at_start(self):
        with tempfile.TemporaryDirectory() as root:
            stale = os.path.join(root, bbot.WORK_PREFIX + 'abc')
            os.mkdir(stale, 0o700)
            with open(os.path.join(stale, 'keys.yml'), 'w', encoding='utf-8') as handle:
                handle.write('FAKE-KEY')
            other = os.path.join(root, 'something-else')
            os.mkdir(other)
            link = os.path.join(root, bbot.WORK_PREFIX + 'link')
            os.symlink(other, link)
            plain = os.path.join(root, bbot.WORK_PREFIX + 'file')
            open(plain, 'w').close()
            self.assertEqual(bbot.sweep_stale(root), 1)
            self.assertFalse(os.path.exists(stale))
            self.assertTrue(os.path.isdir(other) and os.path.islink(link) and os.path.exists(plain))
            self.assertEqual(bbot.sweep_stale(os.path.join(root, 'missing')), 0)


if __name__ == '__main__':
    unittest.main()
