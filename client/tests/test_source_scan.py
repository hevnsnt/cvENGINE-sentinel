"""The source_scan kind on the Sentinel: the credential read once and kept in memory, ambient identity never used, the scope floor on every host the
task names, the caps (clone limit by exclusion, object budget), the preview, incremental history and its fallback, and the temporary directory gone
afterwards. Kingfisher is replaced by a small program that answers with the real 2.20.0 output recorded per kind
(cvengine_scanner/tests/fixtures/kingfisher_sources); the real binary has its own module, test_source_kingfisher."""
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from client import config, daemon, scope, source_scan, tools
from cvengine_scanner import contract
from cvengine_scanner import sources as src
from cvengine_scanner.secrets import KINGFISHER_VERSION
from cvengine_scanner.tests.test_contract import validator

RECORDED = Path(src.__file__).resolve().parent / 'tests' / 'fixtures' / 'kingfisher_sources'
TOKEN = 'ghp_' + 'Fx' * 18  # built here, never a string a scanner would take for a real token
NAMES = {'gitea.example.test': ['93.184.215.14'], 'inside.example.test': ['127.0.0.1'], 'wiki.example.test': ['93.184.215.15']}

FAKE = textwrap.dedent('''\
    #!{python}
    import json, os, shutil, subprocess, sys, time
    plan = json.load(open(os.environ['FAKE_KF_PLAN']))
    argv = sys.argv[1:]
    if argv == ['--version']:
        print('kingfisher ' + plan.get('version', '{version}'))
        sys.exit(0)
    keep = {{k: v for k, v in os.environ.items() if k.startswith(('KF_', 'AWS_', 'GCE_', 'GOOGLE_', 'GITHUB_', 'HOME', 'TMPDIR', 'DOCKER_', 'GIT_'))}}
    def value(flag):
        return argv[argv.index(flag) + 1] if flag in argv else None
    sa = value('--service-account')
    entry = {{'argv': argv, 'env': keep, 'cwd': os.getcwd()}}
    if sa:
        entry['service_account_mode'] = oct(os.stat(sa).st_mode & 0o777)
        entry['service_account'] = open(sa).read()
    with open(plan['log'], 'a') as handle:
        handle.write(json.dumps(entry) + '\\n')
    if '--list-only' in argv:
        sys.stdout.write(open(plan['list']).read())
        sys.exit(0)
    if plan.get('fail_changelog') and '--include-changelog' in argv:
        sys.stderr.write('Error: Failed to run scan command\\n    1: Jira API returned HTTP 404; check --url and API permissions\\n')
        sys.exit(1)
    if plan.get('bloat_mb'):
        target = value('--object-cache-dir') or os.getcwd()
        with open(os.path.join(target, 'object.bin'), 'wb') as handle:
            handle.write(b'0' * plan['bloat_mb'] * 1024 * 1024)
        time.sleep(30)
        sys.exit(0)
    clones = value('--git-clone-dir')
    if clones and plan.get('clone'):
        repo = os.path.join(clones, 'https___example.test_app.git')
        env = dict(os.environ, GIT_AUTHOR_NAME='a', GIT_AUTHOR_EMAIL='a@example.test', GIT_COMMITTER_NAME='a', GIT_COMMITTER_EMAIL='a@example.test')
        subprocess.run(['git', 'init', '-q', '--bare', repo], check=True, env=env)
        tree = subprocess.run(['git', '--git-dir', repo, 'hash-object', '-w', '-t', 'tree', '/dev/null'], check=True, capture_output=True, text=True, env=env).stdout.strip()
        commit = subprocess.run(['git', '--git-dir', repo, 'commit-tree', tree, '-m', 'x'], check=True, capture_output=True, text=True, env=env).stdout.strip()
        ref = subprocess.run(['git', '--git-dir', repo, 'symbolic-ref', 'HEAD'], check=True, capture_output=True, text=True, env=env).stdout.strip()
        subprocess.run(['git', '--git-dir', repo, 'update-ref', ref, commit], check=True, env=env)
        open(plan['log'] + '.head', 'w').write(commit)
        os.makedirs(os.path.join(clones, 'https___example.test_app.wiki.git'))
    report = plan['since_report'] if value('--since-commit') and plan.get('since_report') else plan['report']
    text = open(report).read()
    for old, new in plan.get('replace', {{}}).items():
        text = text.replace(old, new)
    with open(value('--output'), 'w') as handle:
        handle.write(text)
    sys.exit(200 if json.loads(text)['findings'] else 0)
''')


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


class Fake:
    """A Kingfisher stand-in in a temporary directory: ``plan`` says what it answers, ``calls()`` what it was run with."""

    def __init__(self, test, **plan):
        self.dir = tempfile.mkdtemp(prefix='fake-kf-')
        test.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.bin = os.path.join(self.dir, 'kingfisher')
        with open(self.bin, 'w') as handle:
            handle.write(FAKE.format(python=sys.executable, version=KINGFISHER_VERSION))
        os.chmod(self.bin, stat.S_IRWXU)
        self.log = os.path.join(self.dir, 'log.jsonl')
        plan = {'log': self.log, **plan}
        for key in ('report', 'since_report', 'list'):
            if key in plan and not os.path.isabs(plan[key]):
                plan[key] = str(RECORDED / plan[key])
        self.plan = os.path.join(self.dir, 'plan.json')
        with open(self.plan, 'w') as handle:
            json.dump(plan, handle)
        for patcher in (mock.patch.object(tools, 'KINGFISHER_BIN', self.bin), mock.patch.dict(os.environ, {'FAKE_KF_PLAN': self.plan})):
            patcher.start()
            test.addCleanup(patcher.stop)

    def calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding='utf-8') as handle:
            return [json.loads(line) for line in handle]

    def head(self):
        with open(self.log + '.head', encoding='utf-8') as handle:
            return handle.read().strip()


def target(kind, **changes):
    sources = {'git_url': {'kind': 'git_url', 'url': 'https://github.com/example-org/app.git', 'provider': 'github'},
               'github': {'kind': 'github', 'organization': 'example-org'}, 'bitbucket': {'kind': 'bitbucket', 'workspace': 'atlassian'},
               'gitea': {'kind': 'gitea', 'organization': 'gitea', 'api_url': 'https://gitea.example.test/api/v1/'},
               'jira': {'kind': 'jira', 'url': 'https://jira.atlassian.com', 'jql': 'text ~ "AKIA*"'},
               'confluence': {'kind': 'confluence', 'url': 'https://wiki.example.test/wiki', 'cql': 'type=page'},
               's3': {'kind': 's3', 'bucket': 'example-bucket', 'prefix': 'configs/'}, 'gcs': {'kind': 'gcs', 'bucket': 'example-bucket'},
               'archive': {'kind': 'archive'}, 'docker': {'kind': 'docker', 'images': ['alpine:3.20']},
               'azure_blob': {'kind': 'azure_blob', 'container_url': 'https://devstoreaccount1.blob.core.windows.net/fixtures'}}
    out = {'source': sources[kind], 'limits': {'timeout_seconds': 300}}
    out.update(changes)
    return out


def check_result(test, result):
    errors = list(validator(contract.result_schema('source_scan')).iter_errors({'outcome': 'done', **result}))
    test.assertEqual(errors, [], errors[:1])


class RunTests(unittest.TestCase):
    def test_a_repository_is_read_in_one_validating_pass_and_its_findings_carry_a_locator(self):
        fake = Fake(self, report='git_url.json', clone=True)
        work = []
        real_mkdtemp = tempfile.mkdtemp

        def mkdtemp(*a, **kw):
            work.append(real_mkdtemp(*a, **kw))
            return work[-1]
        with mock.patch.object(source_scan.tempfile, 'mkdtemp', side_effect=mkdtemp):
            result = source_scan.run(target('git_url'))
        check_result(self, result)
        calls = fake.calls()
        self.assertEqual(len(calls), 1)  # one pass (the version is asked with --version separately and not logged)
        argv = calls[0]['argv']
        self.assertEqual(argv[:2], ['scan', 'https://github.com/example-org/app.git'])
        self.assertIn('--blast-radius', argv)
        self.assertNotIn('--no-validate', argv)
        self.assertNotIn('--redact', argv)
        self.assertEqual(calls[0]['cwd'], work[0])
        self.assertEqual(result['stats']['history'], 'full')
        self.assertTrue(result['stats']['validated'])
        self.assertEqual(len(result['findings']), 38)
        self.assertEqual(result['findings'][0]['locator']['type'], 'git')
        self.assertEqual(result['repositories'][0]['head'], fake.head())  # read from the clone kept in the task's directory, never the wiki's
        self.assertFalse(os.path.exists(work[0]))  # the clones, the report and everything else are gone

    def test_incremental_history_reads_after_the_last_head_and_falls_back_to_the_full_history(self):
        since = 'baba6ccb453963d3f6136d1ace843e48d7007c3f'
        fake = Fake(self, report='git_url.json', since_report='git_url_since.json', clone=True)
        result = source_scan.run(target('git_url', history={'since_commit': since}))
        check_result(self, result)
        self.assertEqual(fake.calls()[0]['argv'][fake.calls()[0]['argv'].index('--since-commit') + 1], since)
        self.assertEqual((result['stats']['history'], len(result['findings'])), ('since_commit', 4))
        self.assertEqual(result['repositories'][0]['head'], fake.head())  # a commit range names no tip in the report: the clone says it
        fake = Fake(self, report='git_url_since_gone.1.json', since_report='git_url_since_gone.json')
        result = source_scan.run(target('git_url', history={'since_commit': '0' * 39 + '1'}))
        calls = fake.calls()
        self.assertEqual(len(calls), 2)
        self.assertIn('--since-commit', calls[0]['argv'])
        self.assertNotIn('--since-commit', calls[1]['argv'])
        self.assertEqual((result['stats']['history'], result['stats']['since_commit_missing'], len(result['findings'])), ('full', True, 38))

    def test_the_credential_is_read_once_kept_in_memory_and_never_returned(self):
        fake = Fake(self, report='git_url.json', replace={'"status": "not_run"': '"status": "not_run", "token_echo": "' + TOKEN + '"',
                                                          'No credentials were returned': f'clone with {TOKEN} refused'})
        reads = []

        def reader():
            reads.append(1)
            return {'token': TOKEN, 'ignored': 'x' * 20}
        with mock.patch.dict(os.environ, {'KF_GITHUB_TOKEN': 'machine-token', 'GITHUB_TOKEN': 'machine', 'AWS_ACCESS_KEY_ID': 'machine'}):
            result = source_scan.run(target('git_url', credential=True), credential_reader=reader)
        self.assertEqual(reads, [1])
        env = fake.calls()[0]['env']
        self.assertEqual(env['KF_GITHUB_TOKEN'], TOKEN)  # the task's own token, not the machine's
        self.assertEqual(env['KF_GITHUB_MAX_RETRY_WAIT_SECS'], '300')
        for name in ('GITHUB_TOKEN', 'AWS_ACCESS_KEY_ID'):
            self.assertNotIn(name, env)
        self.assertEqual(env['AWS_EC2_METADATA_DISABLED'], 'true')
        self.assertNotIn(TOKEN, json.dumps(result))
        self.assertIn('clone with *** refused', json.dumps(result))
        self.assertNotIn(TOKEN, ' '.join(fake.calls()[0]['argv']))  # never on a command line
        # without credential: true, nothing is read and nothing is set
        fake = Fake(self, report='git_url.json')
        source_scan.run(target('git_url'), credential_reader=lambda: self.fail('read without being asked'))
        self.assertFalse([k for k in fake.calls()[0]['env'] if k.startswith('KF_') and k != 'KF_GITHUB_MAX_RETRY_WAIT_SECS'])

    def test_a_task_that_needs_a_credential_never_runs_without_one(self):
        fake = Fake(self, report='git_url.json')
        with self.assertRaises(tools.TargetError):
            source_scan.run(target('git_url', credential=True))
        with self.assertRaises(tools.TargetError):
            source_scan.run(target('git_url', credential=True), credential_reader=lambda: {'nothing': 'useful-here'})
        with self.assertRaises(tools.TargetError) as caught:
            source_scan.run(target('git_url', credential=True), credential_reader=lambda: {'token': TOKEN + '\n'})
        self.assertNotIn(TOKEN, str(caught.exception))
        self.assertEqual(fake.calls(), [])

    def test_a_found_value_equal_to_the_token_is_still_the_finding(self):
        doc = json.loads((RECORDED / 'archive.json').read_text())
        value = doc['findings'][0]['finding']['snippet']
        Fake(self, report='archive.json')
        data = b'x'
        upload = {'sha256': hashlib.sha256(data).hexdigest(), 'name': 'app.tar.gz'}

        def download(handle, most):
            handle.write(data)
            return upload['sha256'], 1
        result = source_scan.run({'source': {'kind': 'archive'}, 'upload': upload}, download=download)
        self.assertEqual(result['findings'][0]['secret'], value)
        self.assertEqual(source_scan.redact(result, [value])['findings'][0]['secret'], value)

    def test_a_gcs_service_account_is_a_private_file_for_the_run_only(self):
        account = json.dumps({'type': 'service_account', 'private_key': 'PRIVATE-' + 'k' * 40, 'client_email': 'reader@example.iam'})
        fake = Fake(self, report='gcs.json')
        result = source_scan.run(target('gcs', credential=True), credential_reader=lambda: {'service_account': account})
        call = fake.calls()[0]
        path = call['argv'][call['argv'].index('--service-account') + 1]
        self.assertEqual((call['service_account'], call['service_account_mode']), (account, '0o600'))
        self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(os.path.dirname(path)))
        self.assertNotIn('PRIVATE-', json.dumps(result))

    def test_a_host_the_task_names_is_judged_by_the_scope_floor_before_anything_runs(self):
        fake = Fake(self, report='gitea.json', list='gitea.list.txt')
        with self.assertRaises(tools.Refused):
            source_scan.run(target('gitea', source={'kind': 'gitea', 'organization': 'o', 'api_url': 'https://inside.example.test/api/v1/'}))
        with self.assertRaises(tools.TargetError):
            source_scan.run(target('gitea', source={'kind': 'gitea', 'organization': 'o', 'api_url': 'http://gitea.example.test/api/v1/'}))
        self.assertEqual(fake.calls(), [])

    def test_a_kind_without_a_clone_limit_excludes_the_repositories_past_it(self):
        fake = Fake(self, report='bitbucket.json', list='bitbucket.list.txt')
        result = source_scan.run(target('bitbucket', limits={'repo_clone_limit': 1}))
        check_result(self, result)
        listing, scan = fake.calls()
        self.assertIn('--list-only', listing['argv'])
        self.assertEqual(scan['argv'].count('--bitbucket-exclude'), 406)
        self.assertEqual(result['stats']['excluded'], 406)
        self.assertEqual(result['cuts'][0]['what'], 'repositories')
        self.assertEqual(len(result['findings']), 3)

    def test_github_and_gitlab_use_their_own_clone_limit(self):
        fake = Fake(self, report='git_url.json')
        source_scan.run(target('github', limits={'repo_clone_limit': 3}))
        calls = fake.calls()
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]['argv'][calls[0]['argv'].index('--repo-clone-limit') + 1], '3')

    def test_a_preview_lists_and_scans_nothing(self):
        fake = Fake(self, report='git_url.json', list='bitbucket.list.txt')
        result = source_scan.run(target('bitbucket', mode='list'))
        check_result(self, result)
        self.assertEqual((result['mode'], len(result['listed']), result['stats']['listed_by']), ('list', 407, 'kingfisher'))
        self.assertEqual(len(fake.calls()), 1)
        self.assertNotIn('--output', fake.calls()[0]['argv'])
        result = source_scan.run(target('s3', mode='list'))
        check_result(self, result)
        self.assertEqual((result['listed'], result['stats']['listed_by']), (['s3://example-bucket/configs/'], 'task'))
        self.assertEqual(len(fake.calls()), 1)  # nothing was run for a kind without --list-only

    def test_the_object_budget_stops_the_run_and_fails_the_task(self):
        Fake(self, report='s3.json', bloat_mb=3)
        with mock.patch.object(source_scan, 'BUDGET_TICK_SECONDS', 0.2):
            with self.assertRaises(source_scan.Stopped) as caught:
                source_scan.run(target('s3', limits={'object_budget_mb': 1, 'timeout_seconds': 300}))
        self.assertIn('1 MB budget', str(caught.exception))

    def test_every_recorded_kind_reads_back_into_the_contract(self):
        cases = [('jira', 'jira.json', 'issue'), ('confluence', 'confluence.json', 'page'), ('azure_blob', 'azure_blob.json', 'object'),
                 ('docker', 'docker.json', None), ('s3', 's3.json', None), ('gcs', 'gcs.json', None)]
        for kind, report, place in cases:
            with self.subTest(kind=kind):
                Fake(self, report=report)
                result = source_scan.run(target(kind))
                check_result(self, result)
                if place:
                    self.assertEqual(result['findings'][0]['locator']['type'], place)
                else:
                    self.assertEqual(result['findings'], [])

    def test_a_jira_that_refuses_the_changelog_is_read_without_it(self):
        fake = Fake(self, report='jira.json', fail_changelog=True)
        result = source_scan.run(target('jira'))
        calls = fake.calls()
        self.assertEqual(len(calls), 2)
        self.assertIn('--include-changelog', calls[0]['argv'])
        self.assertNotIn('--include-changelog', calls[1]['argv'])
        self.assertIn('--include-comments', calls[1]['argv'])
        self.assertEqual(result['stats']['changelog_read'], False)
        self.assertEqual(len(result['findings']), 25)

    def test_an_upload_is_held_to_its_hash(self):
        fake = Fake(self, report='docker_archive.json')
        data = b'image bytes'
        good = {'sha256': hashlib.sha256(data).hexdigest(), 'name': '../../etc/kf fixture.tar'}

        def download(handle, most):
            handle.write(data)
            return hashlib.sha256(data).hexdigest(), len(data)
        result = source_scan.run({'source': {'kind': 'docker'}, 'upload': good}, download=download)
        argv = fake.calls()[0]['argv']
        self.assertTrue(argv[argv.index('--archive') + 1].endswith('/upload/kf_fixture.tar'))
        self.assertEqual(result['findings'][0]['locator']['image'], 'kf-fixture.tar')
        with self.assertRaises(tools.TargetError):
            source_scan.run({'source': {'kind': 'archive'}, 'upload': {**good, 'sha256': 'a' * 64}}, download=download)
        with self.assertRaises(tools.TargetError):
            source_scan.run({'source': {'kind': 'archive'}, 'upload': good})
        self.assertEqual(len(fake.calls()), 1)

    def test_a_kingfisher_that_is_not_the_reviewed_version_detects_only(self):
        fake = Fake(self, report='git_url.json', version='2.19.1')
        result = source_scan.run(target('git_url'))
        self.assertIn('--no-validate', fake.calls()[0]['argv'])
        self.assertFalse(result['stats']['validated'])
        self.assertEqual({f['validation']['outcome'] for f in result['findings']}, {'not_attempted'})


class WiringTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(config.set_server_contract, {})

    def test_the_runner_is_registered_and_declared_only_to_a_server_that_knows_it(self):
        self.assertIs(tools.RUNNERS['source_scan'], tools.run_source_scan)
        self.assertIn('source_scan', config.CAPABILITIES)
        self.assertEqual(config.KIND_SINCE['source_scan'], 14)
        with mock.patch.object(tools, 'gvm_ready', return_value=False), mock.patch.object(tools, 'kingfisher_ready', return_value=True):
            config.set_server_contract({'contract': {'version': 13, 'min_supported': 1}})
            self.assertNotIn('source_scan', daemon.runnable_kinds())
            config.set_server_contract({'contract': {'version': 14, 'min_supported': 1}})
            self.assertIn('source_scan', daemon.runnable_kinds())
        with mock.patch.object(tools, 'gvm_ready', return_value=False), mock.patch.object(tools, 'kingfisher_ready', return_value=False):
            self.assertNotIn('source_scan', daemon.runnable_kinds())

    def test_the_daemon_hands_the_runner_the_single_use_reads_of_its_own_task(self):
        from client.tests.test_daemon import FakeClient
        fc = FakeClient()
        fc.script[('POST', 'sentinel/tasks/77/secret')] = [{'source_credential': {'token': TOKEN}}]
        d = daemon.Daemon('https://cve.example.test', 'tok', client=fc)
        seen = {}

        def runner(target, register=None, rules=None, credential_reader=None, download=None):
            seen['credential'] = credential_reader()
            seen['target'] = target
            return {'mode': 'scan', 'findings': [], 'repositories': [], 'stats': {'kind': 'git_url'}}
        with mock.patch.dict(tools.RUNNERS, {'source_scan': runner}):
            out = d._execute({'id': 77, 'kind': 'source_scan', 'target': target('git_url', credential=True)}, None)
        self.assertEqual(seen['credential'], {'token': TOKEN})
        self.assertEqual(fc.count('sentinel/tasks/77/secret'), 1)
        self.assertEqual(out['outcome'], 'done')

    def test_one_source_scan_at_a_time(self):
        from client.tests.test_daemon import FakeClient
        d = daemon.Daemon('https://cve.example.test', 'tok', client=FakeClient())
        with mock.patch.object(d, '_poll_kinds', return_value=['source_scan', 'nmap']):
            d._in_flight[1] = {'kind': 'source_scan'}
            self.assertNotIn('source_scan', d._poll_plan())

    def test_a_credential_read_the_server_refuses_is_an_error_without_a_value(self):
        from client import httpclient
        from client.tests.test_daemon import FakeClient
        fc = FakeClient()
        fc.script[('POST', 'sentinel/tasks/5/secret')] = [httpclient.ApiError(403, 'no')]
        with self.assertRaises(tools.TargetError) as caught:
            source_scan.read_credential(fc, 5)
        self.assertIn('HTTP 403', str(caught.exception))
        fc.script[('POST', 'sentinel/tasks/5/secret')] = [{'credential': {'headers': []}}]
        with self.assertRaises(tools.TargetError):
            source_scan.read_credential(fc, 5)


if __name__ == '__main__':
    unittest.main()
