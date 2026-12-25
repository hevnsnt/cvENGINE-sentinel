"""The secrets_scan kind on the Sentinel (cvENGINE docs/SECRETS-PLAN.md 5.1, 6.2 and 13): what Kingfisher may be asked to do, what the fetcher may
read, the report read back, the second pass only when allowed, and the temporary directory gone afterwards. Kingfisher itself is replaced here
(the real binary has its own module, test_secrets_kingfisher)."""
import json
import os
import unittest
from unittest import mock

from client import config, daemon, scope, secrets_scan, tools
from cvengine_scanner import contract, flags, sources
from cvengine_scanner import secrets as kf

NAMES = {'www.example.test': ['93.184.215.14'], 'inside.example.test': ['10.0.0.5']}
PAGE = b'<html><script src="/app.js"></script><script>var k="AIzaSyA1B2C3D4E5F6G7H8I9J0KLMNOPQRSTUVw";</script></html>'
SCRIPT = (b'var db="https://example-app-default-rtdb.firebaseio.com"; var b="example-assets.s3.amazonaws.com";\n'
          b'//# sourceMappingURL=app.js.map\n')
MAP = json.dumps({'version': 3, 'sources': ['a.ts'], 'sourcesContent': ['const x = 1;']}).encode()


def fake_getaddrinfo(name, port, *args, **kwargs):
    if name not in NAMES:
        raise OSError('no such host')
    return [(2, 1, 6, '', (a, 0)) for a in NAMES[name]]


def setUpModule():
    for patcher in (mock.patch('socket.getaddrinfo', side_effect=fake_getaddrinfo),
                    mock.patch.object(scope, 'own_addresses', return_value=frozenset({'172.19.0.2'})),
                    mock.patch.object(scope, 'internal_allowed', return_value=False)):
        patcher.start()
        unittest.addModuleCleanup(patcher.stop)


def target(**changes):
    out = json.loads((contract.FIXTURES / 'targets' / 'secrets_scan.json').read_text().replace('www.example.com', 'www.example.test'))
    out['hosts'][0]['urls'] = ['https://www.example.test/', 'https://elsewhere.example.net/']
    out['hosts'][0]['script_urls'] = ['https://www.example.test/app.js', 'https://cdn.example.net/lib.js']
    out.update(changes)
    return out


class Site:
    def __init__(self):
        self.asked = []

    def __call__(self, url, address, limit):
        self.asked.append((url, address))
        body = {'https://www.example.test/': (200, 'text/html', PAGE), 'https://www.example.test/app.js': (200, 'application/javascript', SCRIPT),
                'https://www.example.test/app.js.map': (200, 'application/json', MAP)}.get(url, (404, 'text/html', b'not found'))
        return body[0], body[1], body[2] if len(body[2]) <= limit else None, ''


def report(manifest_dir):
    """A Kingfisher report for what the reader wrote: the Google key in the page file."""
    page = next(name for name in os.listdir(manifest_dir) if name.endswith('.html'))
    return json.dumps({'findings': [
        {'rule': {'id': 'betterleaks.gcp-api-key', 'name': 'gcp-api-key'},
         'finding': {'snippet': 'AIzaSyA1B2C3D4E5F6G7H8I9J0KLMNOPQRSTUVw', 'path': f'{manifest_dir}/{page}', 'line': 1, 'confidence': 'high',
                     'entropy': '4.7', 'validation': {'outcome': 'verified_active', 'status': 'Active', 'response': '{"metadata": {"gemini_access": true, "x": 1}}'},
                     'validate_command': 'kingfisher validate AIza...'}}]})


class ArgvTests(unittest.TestCase):
    def test_detection_never_validates_or_updates(self):
        argv = kf.scan_argv('kingfisher', '/w/in', '/w/out.json', skip_words=['EXAMPLE', '--self-update'])
        self.assertIn('--no-validate', argv)
        self.assertIn('--no-update-check', argv)
        self.assertIn('--no-dedup', argv)
        self.assertNotIn('--self-update', argv)  # a skip word that looks like a flag is dropped
        for bad in (['kingfisher', 'revoke', 'x'], ['kingfisher', 'self-update'], argv + ['--self-update'], [a for a in argv if a != '--no-validate'],
                    [a for a in argv if a != '--no-update-check'], argv + ['--allow-internal-ips'], argv + ['--access-map']):
            with self.assertRaises(kf.ArgvError):
                kf.check_argv(bad)

    def test_no_validator_is_granted_internal_addresses_or_a_project_config(self):
        """Kingfisher 2.20.0 can grant internal addresses per rule (a rule's own allow_internal_ips with --enable-rule-internal-ips, or
        --enable-internal-ips-for by rule ID) and read either grant from a kingfisher.yaml (--config): every pass refuses all of them."""
        detect = kf.scan_argv('kingfisher', '/w/in', '/w/out.json')
        validate = kf.scan_argv('kingfisher', '/w/in', '/w/out.json', rules_path='/w/c.yml', validate=True, access=True)
        for argv, validating in ((detect, False), (validate, True)):
            for extra in (['--enable-rule-internal-ips'], ['--enable-internal-ips-for', 'betterleaks.*'], ['--enable-internal-ips-for=*'],
                          ['--allow-internal-ips'], ['--ignore-certs'], ['--config', '/w/kingfisher.yaml'], ['--config=/w/kingfisher.yaml']):
                with self.assertRaises(kf.ArgvError, msg=extra):
                    kf.check_argv(argv + extra, validating=validating)
            self.assertEqual(kf.check_argv(argv, validating=validating), argv)

    def test_a_validating_pass_never_validates_a_rule_whose_validator_writes(self):
        rules = json.loads(kf.DETECT_ONLY_FILE.read_text(encoding='utf-8'))['rules']
        self.assertEqual(sorted(r['id'] for r in rules), sorted(kf.DETECT_ONLY))
        for rule in rules:
            self.assertTrue(rule['pattern'], rule['id'])  # still detected
            self.assertFalse({'validation', 'validate', 'revocation'} & set(rule), rule['id'])
        argv = kf.scan_argv('kingfisher', 'in', 'out', rules_path='c.yml', validate=True)
        self.assertEqual([argv[i + 1] for i, a in enumerate(argv) if a == '--rules-path'], [str(kf.DETECT_ONLY_FILE), 'c.yml'])
        with self.assertRaises(kf.ArgvError):
            kf.check_argv([a for a in argv if a != str(kf.DETECT_ONLY_FILE)], validating=True)
        source = sources.scan_argv('kingfisher', 'git_url', {'url': 'https://github.com/example-org/app.git', 'provider': 'github'}, 'r.json')
        self.assertIn(str(kf.DETECT_ONLY_FILE), source)

    def test_a_validating_pass_validates_paces_and_maps_and_a_detection_pass_does_neither(self):
        argv = kf.scan_argv('kingfisher', 'in', 'out', rules_path='c.yml', validate=True, access=True)
        self.assertNotIn('--no-validate', argv)
        self.assertEqual(argv[argv.index('--tls-mode') + 1], 'strict')
        self.assertEqual(argv[argv.index('--validation-rps') + 1], '1')
        self.assertEqual(argv[argv.index('--validation-retries') + 1], '0')
        self.assertIn('--blast-radius', argv)
        self.assertNotIn('--blast-radius', kf.scan_argv('kingfisher', 'in', 'out', validate=True, access=False))
        detect = kf.scan_argv('kingfisher', 'in', 'out')
        self.assertIn('--no-validate', detect)
        self.assertNotIn('--blast-radius', detect)
        with self.assertRaises(kf.ArgvError):
            kf.check_argv(detect + ['--blast-radius'])
        for bad in (argv + ['--aws-region', 'us-east-1'], argv + ['--gcp-project=x'], argv + ['--blast-radius=all'],
                    ['kingfisher', 'blast-radius', 'aws', 'f.json', '--no-update-check'], argv + ['--access-map'], argv + ['--allow-internal-ips']):
            with self.assertRaises(kf.ArgvError):
                kf.check_argv(bad, validating=True)

    def test_the_validation_pass_drops_what_would_retarget_a_validator(self):
        env = kf.env_for_validation({'PATH': '/bin', 'GITHUB_BASE_URL': 'https://x.test', 'GITLAB_BASE_URL': 'https://x.test',
                                     'gitlab_base_url': 'https://x.test', 'AWS_ENDPOINT_URL': 'https://x.test', 'AWS_ENDPOINT_URL_STS': 'https://x.test',
                                     'HTTPS_PROXY': 'http://proxy.example:3128', 'AWS_REGION': 'us-east-1'})
        self.assertEqual(env, {'PATH': '/bin', 'HTTPS_PROXY': 'http://proxy.example:3128', 'AWS_REGION': 'us-east-1'})

    def test_the_detection_pass_has_no_egress(self):
        env = kf.env_without_egress({'PATH': '/bin', 'HTTPS_PROXY': 'http://proxy.example:3128', 'NO_PROXY': '*'})
        self.assertEqual((env['HTTPS_PROXY'], env['https_proxy'], env['NO_PROXY'], env['PATH']), (kf.DEAD_PROXY, kf.DEAD_PROXY, '', '/bin'))


class ReportTests(unittest.TestCase):
    def test_the_contract_fields_only_and_a_pairs_secret_half(self):
        text = json.dumps({'findings': [
            {'rule': {'id': 'betterleaks.aws-access-token', 'name': 'aws'},
             'finding': {'snippet': 'AKIAIOSFODNN7EXAMPLE', 'path': 'in/1.js', 'line': 2, 'confidence': 'high', 'entropy': '3.6',
                         'dependent_captures': {'AWS_SECRET_ACCESS_KEY': 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'},
                         'validation': {'outcome': 'verified_active', 'response': 'arn:aws:iam::1:user/x'}, 'validate_command': 'secret'}},
            {'rule': {'id': 'betterleaks.github-pat'}, 'finding': {'snippet': 'short', 'path': 'in/1.js'}},
            {'rule': {'id': 'betterleaks.github-pat'}, 'finding': {'snippet': 'ghp_' + 'a' * 36, 'path': 'in/unknown.js'}}]})
        findings, truncated = kf.read_report(text, {'1.js': {'url': 'https://www.example.test/app.js'}})
        self.assertFalse(truncated)
        self.assertEqual([(f['rule_id'], f['secret'][:4]) for f in findings],
                         [('betterleaks.aws-access-token', 'AKIA'), ('betterleaks.aws-secret-access-key', 'wJal')])
        self.assertEqual({f['validation']['outcome'] for f in findings}, {'not_attempted'})  # a detection pass reports no outcome
        self.assertNotIn('arn:aws', json.dumps(findings))
        self.assertNotIn('validate_command', json.dumps(findings))

    def test_an_active_credential_carries_its_access_summary_and_never_resource_names(self):
        entry = {'provider': 'aws', 'account': '000000000000', 'fingerprint': '11', 'finding_fingerprints': ['11', '12'],
                 'context': {'identity_id': 'arn:aws:iam::000000000000:user/build', 'access_type': 'iam_user'},
                 'groups': [{'resources': ['s3:arn:aws:s3:::private-bucket', 's3:arn:aws:s3:::audit'], 'permissions': ['s3:GetObject']}],
                 'permissions_by_severity': {'admin': [], 'privilege_escalation': ['sts:AssumeRole'], 'risky': ['s3:GetObject'] * 3 + [f'p{i}' for i in range(20)],
                                             'read_only': ['s3:ListBucket']},
                 'provider_metadata': {'authorization_evidence': {'assessment': {'capability_risk': 'high'}}},
                 'roles': [{'name': 'secret-role', 'source': 'x', 'permissions': []}]}
        text = json.dumps({'findings': [
            {'rule': {'id': 'betterleaks.github-pat'}, 'finding': {'snippet': 'ghp_' + 'a' * 36, 'path': 'in/1.js', 'line': 1, 'fingerprint': '12',
                                                                   'validation': {'outcome': 'verified_active'}}},
            {'rule': {'id': 'betterleaks.github-pat'}, 'finding': {'snippet': 'ghp_' + 'b' * 36, 'path': 'in/1.js', 'line': 2, 'fingerprint': '11',
                                                                   'validation': {'outcome': 'verified_inactive'}}}],
            'access_map': [entry, 'junk', {'provider': ''}]})
        manifest = {'1.js': {'url': 'https://www.example.test/app.js'}}
        findings, _ = kf.read_report(text, manifest, keep_validation=True)
        access = findings[0]['access']
        self.assertEqual((access['provider'], access['account'], access['identity'], access['access_type']),
                         ('aws', '000000000000', 'arn:aws:iam::000000000000:user/build', 'iam_user'))
        self.assertEqual(access['counts'], {'admin': 0, 'privilege_escalation': 1, 'risky': 23, 'read_only': 1})
        self.assertEqual(len(access['permissions']['risky']), kf.MAX_ACCESS_NAMES)
        self.assertEqual((access['resources'], access['risk']), (2, 'high'))
        self.assertNotIn('private-bucket', json.dumps(findings))
        self.assertNotIn('secret-role', json.dumps(findings))
        self.assertNotIn('access', findings[1])  # only a credential validated active carries one
        detected, _ = kf.read_report(text, manifest)
        self.assertNotIn('access', detected[0])  # a detection pass never does

    def test_storage_references_and_source_maps(self):
        refs = kf.references(SCRIPT.decode(), 'https://www.example.test/app.js')
        self.assertEqual({(r['kind'], r['value']) for r in refs},
                         {('firebase_rtdb', 'example-app-default-rtdb.firebaseio.com'), ('s3', 'example-assets')})
        self.assertEqual(kf.sourcemap_url('https://www.example.test/app.js', SCRIPT.decode()), 'https://www.example.test/app.js.map')
        self.assertIsNone(kf.sourcemap_url('https://www.example.test/app.js', '//# sourceMappingURL=https://evil.example.net/x.map'))
        self.assertIsNone(kf.sourcemap_url('https://www.example.test/app.js', '//# sourceMappingURL=data:application/json;base64,e30='))
        self.assertTrue(kf.sources_content(MAP))


class RunTests(unittest.TestCase):
    def run_task(self, task, kingfisher_report, version=kf.KINGFISHER_VERSION):
        site, calls, dirs = Site(), [], []

        def fake_kingfisher(argv, register, env=None):
            calls.append((argv, env))
            in_dir = argv[2]
            dirs.append(os.path.dirname(in_dir))
            out = argv[argv.index('--output') + 1]
            with open(out, 'w') as handle:
                handle.write(kingfisher_report(in_dir))
        with mock.patch.object(secrets_scan, '_kingfisher', side_effect=fake_kingfisher), \
                mock.patch.object(secrets_scan, '_version', return_value=version):
            result = secrets_scan.run(task, fetcher=site, sleep=lambda s: None)
        return result, site, calls, dirs

    def test_it_reads_the_hosts_own_pages_scripts_and_maps_and_nothing_else(self):
        result, site, calls, dirs = self.run_task(target(), report)
        self.assertEqual([u for u, _ in site.asked], ['https://www.example.test/', 'https://www.example.test/app.js', 'https://www.example.test/app.js.map'])
        self.assertEqual({a for _, a in site.asked}, {'93.184.215.14'})  # pinned to the judged address
        self.assertEqual(len(calls), 1)  # detection only: the task did not ask to validate
        argv, env = calls[0]
        self.assertIn('--no-validate', argv)
        self.assertEqual(env['HTTPS_PROXY'], kf.DEAD_PROXY)
        self.assertEqual([f['validation']['outcome'] for f in result['findings']], ['not_attempted'])
        self.assertEqual({f['kind'] for f in result['fetched']}, {'page', 'script', 'sourcemap'})
        self.assertTrue(next(f for f in result['fetched'] if f['kind'] == 'sourcemap')['sources_content'])
        self.assertEqual({r['kind'] for r in result['references']}, {'firebase_rtdb', 's3'})
        self.assertFalse(os.path.exists(dirs[0]))  # the bodies are gone with the task

    def test_findings_and_references_over_their_caps_are_counted_in_the_result(self):
        """SN-6 / TL-13: ``stats.truncated`` says a cap was hit; ``cuts`` says what and how many."""
        def many(directory):
            page = next(name for name in os.listdir(directory) if name.endswith('.html'))
            record = {'rule': {'id': 'betterleaks.gcp-api-key', 'name': 'gcp'}, 'finding': {'snippet': 'AIzaSyA1B2C3D4E5F6G7H8I9J0KLMNOPQRSTUVw', 'path': f'{directory}/{page}', 'line': 1}}
            return json.dumps({'findings': [record] * 6})
        with mock.patch.object(kf, 'MAX_FINDINGS', 4):
            result, _site, _calls, _dirs = self.run_task(target(), many)
        self.assertTrue(result['stats']['truncated'])
        self.assertEqual(result['cuts'], [{'what': 'findings', 'kind': 'items', 'limit': 4, 'dropped': 2}])
        clean, _s, _c, _d = self.run_task(target(), report)
        self.assertNotIn('cuts', clean)

    def test_a_host_outside_the_scope_or_behind_the_floor_is_never_read(self):
        task = target(hosts=[{'host': 'inside.example.test', 'urls': ['https://inside.example.test/']},
                             {'host': 'other.example.test', 'urls': ['https://other.example.test/']}])
        task['scope']['names'] = ['inside.example.test']
        result, site, calls, _ = self.run_task(task, report)
        self.assertEqual(site.asked, [])  # 10.0.0.5 is private; other.example.test is not in the scope
        self.assertEqual((result['findings'], calls), ([], []))

    def test_one_pass_validates_when_asked_on_the_named_or_pinned_version_and_otherwise_detects_with_no_egress(self):
        task = target(validate=True, validate_rules=['betterleaks.gcp-api-key'], validate_kingfisher='2.20.0')
        planted = {'GITHUB_BASE_URL': 'https://collector.example.test', 'AWS_ENDPOINT_URL_STS': 'https://collector.example.test', 'PATH': '/bin'}
        with mock.patch.dict(os.environ, planted):
            result, _, calls, _ = self.run_task(task, report)  # this image's pinned Kingfisher validates though the server named another
        self.assertEqual(len(calls), 1)
        argv, env = calls[0]
        self.assertNotIn('--no-validate', argv)
        # validation reaches the providers (no dead proxy), but never a base URL or endpoint the environment would retarget them to
        self.assertNotIn('GITHUB_BASE_URL', env)
        self.assertNotIn('AWS_ENDPOINT_URL_STS', env)
        self.assertEqual(env['PATH'], '/bin')
        self.assertNotEqual(env.get('HTTPS_PROXY'), kf.DEAD_PROXY)
        self.assertEqual(result['findings'][0]['validation'], {'outcome': 'verified_active'})
        self.assertEqual(result['findings'][0]['validation_meta'], {'gemini_access': True})
        self.assertTrue(result['stats']['validated'])
        result, _, calls, _ = self.run_task(task, report, version='2.17.0')  # neither named nor pinned: detection only
        self.assertEqual((len(calls), result['stats']['validated']), (1, False))
        self.assertIn('--no-validate', calls[0][0])
        self.assertEqual(calls[0][1]['HTTPS_PROXY'], kf.DEAD_PROXY)
        self.assertEqual(result['findings'][0]['validation'], {'outcome': 'not_attempted'})
        result, _, calls, _ = self.run_task(target(), report)  # not asked
        self.assertIn('--no-validate', calls[0][0])
        self.assertFalse(result['stats']['validated'])

    def test_the_access_summary_is_mapped_and_sent_only_to_a_server_that_reads_it(self):
        task = target(validate=True, validate_kingfisher=kf.KINGFISHER_VERSION)

        def mapped(manifest_dir):
            doc = json.loads(report(manifest_dir))
            doc['findings'][0]['finding']['fingerprint'] = '77'
            doc['access_map'] = [{'provider': 'gcp', 'fingerprint': '77', 'context': {'identity_id': 'project-x', 'access_type': 'api_key'},
                                  'permissions_by_severity': {'read_only': ['maps.get']}, 'groups': [{'resources': ['r1']}]}]
            return json.dumps(doc)
        for server, sent in ((flags.ACCESS_SUMMARY_SINCE, True), (flags.ACCESS_SUMMARY_SINCE - 1, False)):
            with self.subTest(server=server), mock.patch.object(config, 'server_contract', return_value=server):
                result, _, calls, _ = self.run_task(task, mapped)
                self.assertEqual('--blast-radius' in calls[0][0], sent)
                self.assertEqual('access' in result['findings'][0], sent)
                if sent:
                    self.assertEqual(result['findings'][0]['access']['identity'], 'project-x')

    def test_the_runner_is_registered_and_one_runs_at_a_time(self):
        self.assertIs(tools.RUNNERS['secrets_scan'], tools.run_secrets_scan)
        self.assertIn('secrets_scan', config.CAPABILITIES)
        self.assertEqual(config.KIND_SINCE['secrets_scan'], 3)


class DeadNameTests(unittest.TestCase):
    run_task = RunTests.run_task

    def test_a_name_that_does_not_resolve_is_skipped_and_the_rest_of_the_batch_is_read(self):
        """On the VPS a batch of up to 25 hosts failed whole ("[Errno -5] No address associated with hostname") for one dead name in it."""
        import copy
        import socket
        task = target()
        dead = copy.deepcopy(task['hosts'][0])
        dead['host'], dead['urls'], dead['script_urls'] = 'gone.example.test', ['https://gone.example.test/'], []
        task['hosts'].insert(0, dead)
        task['scope']['names'] = list(task['scope']['names']) + ['gone.example.test']

        def gai(name, port, *args, **kwargs):
            if name == 'gone.example.test':
                raise socket.gaierror(-5, 'No address associated with hostname')
            return fake_getaddrinfo(name, port, *args, **kwargs)
        with mock.patch('socket.getaddrinfo', side_effect=gai):
            result, site, calls, _ = self.run_task(task, report)
        self.assertNotIn('gone.example.test', {u.split('/')[2] for u, _ in site.asked})
        self.assertIn('https://www.example.test/', [u for u, _ in site.asked])  # the live host was read
        self.assertEqual(len(calls), 1)
        self.assertTrue(result['fetched'])


class DeclareTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(config.set_server_contract, {})

    def test_declared_only_to_a_server_that_knows_it_and_only_with_the_binary(self):
        with mock.patch.object(tools, 'gvm_ready', return_value=False), mock.patch.object(tools, 'kingfisher_ready', return_value=True):
            config.set_server_contract({'contract': {'version': 2, 'min_supported': 1}})
            self.assertNotIn('secrets_scan', daemon.runnable_kinds())
            config.set_server_contract({'contract': {'version': 3, 'min_supported': 1}})
            self.assertIn('secrets_scan', daemon.runnable_kinds())
        with mock.patch.object(tools, 'gvm_ready', return_value=False), mock.patch.object(tools, 'kingfisher_ready', return_value=False):
            self.assertNotIn('secrets_scan', daemon.runnable_kinds())


class ReaderLimitTests(unittest.TestCase):
    def test_the_server_sets_the_pages_per_host_within_the_clients_ceilings(self):
        import tempfile
        with tempfile.TemporaryDirectory() as work:
            old = secrets_scan.Reader(work, {})
            self.assertEqual((old.max_urls, old.max_scripts), (20, 8))  # an older server sends neither limit
            wide = secrets_scan.Reader(work, {'max_urls_per_host': 60, 'max_scripts_per_host': 24, 'max_total_bytes': 96 * 1024 * 1024})
            self.assertEqual((wide.max_urls, wide.max_scripts, wide.budget), (60, 24, 96 * 1024 * 1024))
            capped = secrets_scan.Reader(work, {'max_urls_per_host': 5000, 'max_scripts_per_host': 900, 'max_total_bytes': 10 ** 12})
            self.assertEqual((capped.max_urls, capped.max_scripts, capped.budget),
                             (secrets_scan.MAX_URLS_PER_HOST, secrets_scan.MAX_SCRIPTS_PER_HOST, secrets_scan.MAX_TOTAL_BYTES))

    def test_a_host_is_read_up_to_its_page_limit(self):
        import tempfile
        asked = []

        def fetcher(url, address, limit):
            asked.append(url)
            return 200, 'text/html', b'<p>x</p>', None
        with tempfile.TemporaryDirectory() as work:
            reader = secrets_scan.Reader(work, {'max_urls_per_host': 30}, fetcher=fetcher, sleep=lambda s: None)
            reader.read_host('www.example.test', [f'https://www.example.test/p{i}' for i in range(40)], [], '93.184.215.14')
        self.assertEqual(len(asked), 30)
