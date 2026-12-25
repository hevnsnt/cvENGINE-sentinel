"""The ``source_scan`` argv builders, caps and report reader (cvengine_scanner.sources), against Kingfisher 2.20.0 output recorded per kind.

The reports in ``fixtures/kingfisher_sources/`` are the real binary's JSON for each kind, run through the Sentinel's own argv builder (see the README
there for where each was recorded); only the secret values, local paths and commit author details were replaced."""
import json
import unittest
from pathlib import Path

from cvengine_scanner import secrets as kf
from cvengine_scanner import sources as src
from cvengine_scanner.parsers import Cuts

FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'kingfisher_sources'
WORK = '/tmp/cvengine-source-fixture'
SHA = 'f91751ecf7d52cfedbc17d94beef873155a23893'

SOURCES = {
    'github': {'kind': 'github', 'organization': 'example-org', 'exclude': ['example-org/legacy-*']},
    'gitlab': {'kind': 'gitlab', 'group': 'example-group'},
    'azure_repos': {'kind': 'azure_repos', 'organization': 'example-org'},
    'bitbucket': {'kind': 'bitbucket', 'workspace': 'example-team'},
    'gitea': {'kind': 'gitea', 'organization': 'example-org', 'api_url': 'https://gitea.example.com/api/v1/'},
    'huggingface': {'kind': 'huggingface', 'organization': 'example-org'},
    'docker': {'kind': 'docker', 'images': ['registry.example.com/app:1.2']},
    'jira': {'kind': 'jira', 'url': 'https://example.atlassian.net', 'jql': 'project = OPS'},
    'confluence': {'kind': 'confluence', 'url': 'https://example.atlassian.net/wiki', 'cql': 'space = OPS'},
    's3': {'kind': 's3', 'bucket': 'example-bucket', 'prefix': 'configs/'},
    'gcs': {'kind': 'gcs', 'bucket': 'example-bucket'},
    'azure_blob': {'kind': 'azure_blob', 'container_url': 'https://exampleacct.blob.core.windows.net/configs'},
    'git_url': {'kind': 'git_url', 'url': 'https://github.com/example-org/app.git', 'provider': 'github'},
    'archive': {'kind': 'archive'},
}


def argv(kind, **kw):
    kw.setdefault('cache_dir', f'{WORK}/objects')
    if kind == 'archive':
        kw.setdefault('upload_path', f'{WORK}/upload/app.tar.gz')
    return src.scan_argv('kingfisher', kind, SOURCES[kind], f'{WORK}/report.json', **kw)


def report(name):
    return (FIXTURES / f'{name}.json').read_text(encoding='utf-8')


def flag_value(words, flag):
    return words[words.index(flag) + 1]


class ArgvTests(unittest.TestCase):
    def test_every_kind_runs_one_documented_pass_with_validators_and_the_access_map(self):
        for kind in src.KINDS:
            with self.subTest(kind=kind):
                words = argv(kind)
                self.assertEqual(words[:2], ['kingfisher', 'scan'])
                if src.SUBCOMMAND[kind]:
                    self.assertEqual(words[2], src.SUBCOMMAND[kind])
                used = {w for w in words[2:] if w.startswith('--')}
                self.assertEqual(sorted(used - src.documented_flags(kind)), [])
                self.assertEqual(flag_value(words, '--format'), 'json')
                for flag in ('--no-update-check', '--no-dedup', '--blast-radius'):
                    self.assertIn(flag, words)
                for flag in ('--no-validate', '--redact', '--only-valid'):
                    self.assertNotIn(flag, words)
                self.assertEqual((flag_value(words, '--validation-rps'), flag_value(words, '--validation-retries'), flag_value(words, '--tls-mode')),
                                 ('1', '0', 'strict'))
                self.assertEqual(flag_value(words, '--max-file-size'), '8')
                self.assertEqual(flag_value(words, '--git-repo-timeout'), '1800')
                self.assertEqual(sorted(used & src.NEVER), [])

    def test_the_caps_of_each_kind(self):
        for kind in ('github', 'gitlab'):
            self.assertEqual(flag_value(argv(kind), '--repo-clone-limit'), '200')
        for kind in ('azure_repos', 'bitbucket', 'gitea', 'huggingface'):
            self.assertNotIn('--repo-clone-limit', argv(kind))  # not documented there: held by exclusion (overflow_exclusions)
        for kind in ('jira', 'confluence'):
            self.assertEqual(flag_value(argv(kind), '--max-results'), '100')
            self.assertNotIn('--all', argv(kind))
        for kind in ('s3', 'gcs', 'azure_blob', 'huggingface'):
            self.assertEqual(flag_value(argv(kind), '--object-cache-dir'), f'{WORK}/objects')
        limits = src.limits_of({'limits': {'max_file_mb': 2, 'repo_clone_limit': 7, 'git_repo_timeout': 120, 'max_results': 30}})
        words = src.scan_argv('kingfisher', 'github', SOURCES['github'], 'r.json', limits=limits)
        self.assertEqual([flag_value(words, f) for f in ('--max-file-size', '--repo-clone-limit', '--git-repo-timeout')], ['2', '7', '120'])
        self.assertEqual(flag_value(src.scan_argv('kingfisher', 'jira', SOURCES['jira'], 'r.json', limits=limits), '--max-results'), '30')

    def test_the_task_cannot_raise_a_ceiling(self):
        limits = src.limits_of({'limits': {'max_file_mb': 512, 'repo_clone_limit': 10_000, 'git_repo_timeout': 0, 'max_results': 10_000,
                                           'object_budget_mb': 100_000, 'timeout_seconds': 10 ** 9}})
        self.assertEqual(limits, {'max_file_mb': 8, 'repo_clone_limit': 200, 'git_repo_timeout': 60, 'max_results': 1000, 'object_budget_mb': 4096,
                                  'wall_seconds': 4 * 3600})
        self.assertEqual(src.limits_of({'limits': {'max_file_mb': True, 'object_budget_mb': '9'}})['object_budget_mb'], 4096)

    def test_the_widening_flags_are_never_built_whatever_the_source_says(self):
        wide = {'all_organizations': True, 'all_groups': True, 'all_workspaces': True, 'public_events': True, 'include_contributors': True, 'all': True,
                'all_projects': True, 'redact': True, 'user_file': '/etc/passwd', 'profile': 'default', 'role_arn': 'arn:aws:iam::1:role/x'}
        for kind in src.KINDS:
            with self.subTest(kind=kind):
                words = src.scan_argv('kingfisher', kind, {**SOURCES[kind], **wide}, 'r.json', cache_dir='c',
                                      upload_path='u.tar' if kind == 'archive' else None)
                self.assertEqual(sorted({w for w in words if w.startswith('--')} & src.NEVER), [])
        for flag in sorted(src.NEVER):
            with self.subTest(flag=flag):
                with self.assertRaises(kf.ArgvError):
                    src.check_argv(argv('github') + [flag], 'github')

    def test_an_undocumented_or_short_flag_and_every_secrets_refusal_are_refused(self):
        for extra in (['--prefix', 'x'], ['--git-history', 'none']):  # documented elsewhere, not for this subcommand
            with self.assertRaises(kf.ArgvError):
                src.check_argv(argv('github') + extra, 'github')
        with self.assertRaises(kf.ArgvError):
            src.check_argv(argv('github') + ['-r'], 'github')
        for extra in (['--allow-internal-ips'], ['--aws-region', 'us-east-1'], ['--enable-internal-ips-for', 'x']):
            with self.assertRaises(kf.ArgvError):
                src.check_argv(argv('s3') + extra, 's3')
        no_check = argv('gcs')
        no_check.remove('--no-update-check')
        with self.assertRaises(kf.ArgvError):
            src.check_argv(no_check, 'gcs')
        with self.assertRaises(kf.ArgvError):
            src.check_argv(['kingfisher', 'revoke', 'github'], 'github')

    def test_the_task_values_are_checked_before_they_reach_the_argv(self):
        bad = [('github', {'organization': '--all-organizations'}), ('github', {'organization': 'a', 'user': 'b'}), ('github', {}),
               ('gitlab', {'group': 'g', 'api_url': 'http://gitlab.example.com'}), ('gitlab', {'group': 'g', 'api_url': 'https://u:p@gitlab.example.com'}),
               ('jira', {'url': 'https://x.atlassian.net', 'jql': '-x'}), ('jira', {'url': 'https://x.atlassian.net?x=1', 'jql': 'a'}),
               ('s3', {'bucket': 'UPPER'}), ('s3', {'bucket': 'b..', 'prefix': '\x00'}), ('azure_blob', {'container_url': 'https://a.blob.core.windows.net/c?sv=1'}),
               ('azure_blob', {'container_url': 'https://a.blob.core.windows.net/'}), ('docker', {}), ('docker', {'images': ['-x']}),
               ('github', {'organization': 'o', 'repo_type': 'every'}), ('git_url', {'url': 'file:///etc'}), ('huggingface', {}),
               ('github', {'organization': 'o', 'include_gists': 'yes'}), ('gitlab', {'group': 'g', 'exclude': ['-x']})]
        for kind, source in bad:
            with self.subTest(kind=kind, source=source):
                with self.assertRaises(src.SourceError):
                    src.scan_argv('kingfisher', kind, {'kind': kind, **source}, 'r.json', cache_dir='c')
        with self.assertRaises(src.SourceError):
            src.scan_argv('kingfisher', 'slack', {}, 'r.json')
        with self.assertRaises(src.SourceError):
            src.scan_argv('kingfisher', 'docker', {'images': ['a']}, 'r.json', upload_path='u.tar')

    def test_gists_snippets_subgroups_comments_and_history_are_read_by_default(self):
        self.assertIn('--include-gists', src.scan_argv('kingfisher', 'github', {'user': 'someone'}, 'r.json'))
        gitlab = argv('gitlab')
        self.assertIn('--include-subgroups', gitlab)
        self.assertIn('--include-snippets', gitlab)
        self.assertIn('--include-snippets', argv('bitbucket'))
        jira = argv('jira')
        self.assertIn('--include-comments', jira)
        self.assertIn('--include-changelog', jira)
        self.assertIn('--repo-artifacts', argv('git_url'))
        self.assertEqual(flag_value(argv('github'), '--repo-type'), 'all')
        self.assertNotIn('--include-changelog', src.scan_argv('kingfisher', 'jira', {**SOURCES['jira'], 'include_changelog': False}, 'r.json'))

    def test_list_only_names_the_source_and_nothing_else(self):
        for kind in src.HAS_LIST_ONLY:
            with self.subTest(kind=kind):
                words = src.scan_argv('kingfisher', kind, SOURCES[kind], None, cache_dir='c', list_only=True)
                self.assertEqual(words[-2:], ['--list-only', '--no-update-check'])
                for flag in ('--output', '--blast-radius', '--format'):
                    self.assertNotIn(flag, words)
        for kind in set(src.KINDS) - set(src.HAS_LIST_ONLY):
            with self.assertRaises(src.SourceError):
                src.scan_argv('kingfisher', kind, SOURCES[kind], None, cache_dir='c', upload_path='u', list_only=True)

    def test_incremental_history_is_one_repository_from_a_full_commit(self):
        words = argv('git_url', since_commit=SHA, clone_dir=f'{WORK}/clones')
        self.assertEqual(flag_value(words, '--since-commit'), SHA)
        self.assertEqual(flag_value(words, '--git-clone-dir'), f'{WORK}/clones')
        self.assertIn('--keep-clones', words)
        self.assertNotIn('--since-commit', argv('git_url'))
        for kind, since in (('git_url', 'HEAD~1'), ('git_url', SHA[:12]), ('github', SHA)):
            with self.assertRaises(src.SourceError):
                src.scan_argv('kingfisher', kind, SOURCES[kind], 'r.json', since_commit=since)

    def test_a_detection_pass_when_this_kingfisher_is_not_the_reviewed_one(self):
        words = argv('github', validate=False)
        self.assertIn('--no-validate', words)
        self.assertNotIn('--blast-radius', words)

    def test_custom_rules_and_skips(self):
        words = argv('s3', rules_path=f'{WORK}/custom.yml', skip_words=['EXAMPLE', '-x'], skip_regex=['^test$'])
        self.assertEqual([words[i + 1] for i, w in enumerate(words) if w == '--rules-path'], [str(kf.DETECT_ONLY_FILE), f'{WORK}/custom.yml'])
        self.assertNotIn('--rules-path', argv('s3', validate=False))
        self.assertEqual(flag_value(words, '--skip-word'), 'EXAMPLE')
        self.assertNotIn('-x', words)
        self.assertEqual(flag_value(words, '--skip-regex'), '^test$')

    def test_the_hosts_a_source_names_go_through_the_scope_floor(self):
        self.assertEqual(src.hosts_of('gitea', SOURCES['gitea']), ['gitea.example.com'])
        self.assertEqual(src.hosts_of('azure_blob', SOURCES['azure_blob']), ['exampleacct.blob.core.windows.net'])
        self.assertEqual(src.hosts_of('github', SOURCES['github']), ['api.github.com', 'github.com'])  # the service's own hosts, judged too
        self.assertEqual(src.hosts_of('s3', SOURCES['s3']), ['s3.amazonaws.com'])
        self.assertEqual(src.hosts_of('docker', {'images': ['alpine:3.20', 'ghcr.io/o/app:1', 'registry.example.com:5000/app']}),
                         ['ghcr.io', 'registry-1.docker.io', 'registry.example.com'])
        self.assertEqual(src.hosts_of('archive', {}), [])


class ListAndCapTests(unittest.TestCase):
    def test_a_recorded_list_reads_back(self):
        for name, first in (('bitbucket', 'https://bitbucket.org/atlassian/'), ('gitea', 'https://gitea.com/gitea/'),
                            ('huggingface', 'hf://buckets/hf-internal-testing/'), ('azure_repos', 'https://github.com/')):
            with self.subTest(name=name):
                listed, dropped = src.read_listed((FIXTURES / f'{name}.list.txt').read_text())
                self.assertTrue(listed and listed[0].startswith(first), listed[:1])
                self.assertEqual(dropped, 0)
        listed, dropped = src.read_listed('INFO noise\n' + '\n'.join(f'https://h/o/r{i}.git' for i in range(2005)), most=2000)
        self.assertEqual((len(listed), dropped), (2000, 5))

    def test_the_clone_limit_of_a_kind_without_one_is_held_by_exclusion(self):
        listed, _ = src.read_listed((FIXTURES / 'bitbucket.list.txt').read_text(), most=5000)
        self.assertEqual(len(listed), 407)
        names, dropped = src.overflow_exclusions('bitbucket', listed, 200)
        self.assertEqual((len(names), dropped), (207, 207))
        self.assertEqual(names[0], src.exclusion_for('bitbucket', listed[200]))
        self.assertTrue(all(n.startswith('atlassian/') for n in names))
        words = src.scan_argv('kingfisher', 'bitbucket', {'workspace': 'atlassian'}, 'r.json', exclusions=names)
        self.assertEqual(words.count('--bitbucket-exclude'), 207)
        self.assertEqual(src.overflow_exclusions('bitbucket', listed, 500), ([], 0))
        hf, _ = src.read_listed((FIXTURES / 'huggingface.list.txt').read_text(), most=5000)
        names, dropped = src.overflow_exclusions('huggingface', hf, 5)
        self.assertEqual(dropped, len(hf) - 5)
        self.assertTrue(all(n.split(':')[0] in ('bucket', 'dataset', 'space', 'model') for n in names))

    def test_each_kind_names_a_repository_plainly_or_not_at_all(self):
        cases = [('azure_repos', 'https://dev.azure.com/org/proj/_git/repo', 'org/proj/repo'), ('azure_repos', 'https://org.visualstudio.com/proj/_git/repo', 'org/proj/repo'),
                 ('bitbucket', 'https://bitbucket.org/team/repo.git', 'team/repo'), ('bitbucket', 'https://bb.example.com/scm/PRJ/repo.git', 'PRJ/repo'),
                 ('gitea', 'https://gitea.com/gitea/act.git', 'gitea/act'), ('huggingface', 'https://huggingface.co/datasets/o/n.git', 'dataset:o/n'),
                 ('huggingface', 'https://huggingface.co/spaces/o/n.git', 'space:o/n'), ('huggingface', 'https://huggingface.co/o/n.git', 'model:o/n'),
                 ('huggingface', 'hf://buckets/o/n', 'bucket:o/n'), ('gitea', 'https://gitea.com/o/[x].git', None), ('gitea', 'https://gitea.com/x', None),
                 ('azure_repos', 'https://dev.azure.com/org/proj', None), ('docker', 'https://x/y', None)]
        for kind, url, want in cases:
            with self.subTest(url=url):
                self.assertEqual(src.exclusion_for(kind, url), want)
        with self.assertRaises(src.SourceError):
            src.overflow_exclusions('gitea', ['https://gitea.com/a/b.git', 'https://gitea.com/o/[x].git'], 1)
        with self.assertRaises(src.SourceError):
            src.overflow_exclusions('gitea', [f'https://gitea.com/o/r{i}.git' for i in range(src.MAX_EXCLUSIONS + 2)], 1)


class ReportTests(unittest.TestCase):
    """Each kind's recorded report, read back: the finding shape of ``secrets_scan``, a locator per kind, never a path inside the task's directory."""

    def read(self, name, kind=None):
        cuts = Cuts()
        findings, repositories, truncated = src.read_report(report(name), kind or name, work=WORK, cuts=cuts)
        self.assertFalse(truncated)
        for f in findings:
            self.assertTrue(f['secret'].startswith('FIXTURE-VALUE-'), f['secret'])
            self.assertNotIn(WORK, json.dumps(f))
            self.assertNotIn('validate_command', f)
            self.assertIn(f['validation']['outcome'], kf.OUTCOMES)
        return findings, repositories

    def test_git_hosts_and_a_git_url_name_repository_commit_path_and_line(self):
        for name, repository in (('git_url', 'https://github.com/micksmix/SecretsTest'), ('azure_repos', 'https://github.com/micksmix/SecretsTest'),
                                 ('github', 'https://github.com/micksmix/SecretsTest'),
                                 ('bitbucket', 'https://bitbucket.org/atlassian/')):
            with self.subTest(name=name):
                findings, repositories = self.read(name)
                self.assertTrue(findings)
                place = findings[0]['locator']
                self.assertEqual(place['type'], 'git')
                self.assertTrue(place['repository'].startswith(repository))
                self.assertRegex(place['commit'], src.COMMIT)
                self.assertTrue(place['path'] and isinstance(place['line'], int))
                self.assertTrue(findings[0]['url'].startswith(repository) and place['commit'] in findings[0]['url'])  # GitHub /blob/<commit>/, Bitbucket /commits/<commit>
                self.assertTrue(repositories and repositories[0]['url'].startswith(repository))

    def test_the_git_url_recording_keeps_every_place_and_the_pair_halves(self):
        findings, repositories = self.read('git_url')
        rules = {f['rule_id'] for f in findings}
        self.assertIn('betterleaks.aws-secret-access-key', rules)  # the pair's secret half, a finding of its own
        self.assertEqual(len({(f['locator']['commit'], f['locator']['path'], f['locator']['line'], f['rule_id']) for f in findings}) > 10, True)
        self.assertEqual(repositories[0], {'url': 'https://github.com/micksmix/SecretsTest', 'status': 'completed', 'head': SHA})
        self.assertTrue({f['validation']['outcome'] for f in findings} - {'not_attempted'})  # the validators ran in the recording

    def test_incremental_history_and_a_commit_that_is_gone(self):
        since = json.loads(report('git_url_since'))
        self.assertFalse(src.since_commit_failed(since))
        findings, repositories = self.read('git_url_since', 'git_url')
        self.assertTrue(findings)
        self.assertTrue(all(f['locator']['commit'] != 'baba6ccb453963d3f6136d1ace843e48d7007c3f' for f in findings))
        self.assertNotIn('head', repositories[0])  # a commit range names no tip: the client reads it from the clone
        gone = json.loads(report('git_url_since_gone'))
        self.assertEqual(gone['findings'], [])
        self.assertTrue(src.since_commit_failed(gone))
        self.assertTrue(src.since_commit_failed({}, 'ERROR ... Failed to resolve --since-commit \'abc\''))
        self.assertEqual(len(self.read('git_url_since_gone.1', 'git_url')[0]), len(self.read('git_url')[0]))

    def test_an_image_names_the_image_and_the_path_inside_it(self):
        findings, repositories = self.read('docker_archive', 'docker')
        self.assertEqual(repositories, [])  # the unpacked image is a local working copy, not a repository
        self.assertEqual(findings[0]['locator'], {'line': 1, 'type': 'image', 'image': 'kf-fixture.tar', 'path': 'srv/app.env',
                                                  'url': 'kf-fixture.tar | srv/app.env'})
        self.assertEqual(self.read('docker'), ([], []))  # a pulled public image with nothing in it

    def test_an_archive_names_the_file_inside_it(self):
        findings, _ = self.read('archive')
        self.assertEqual(findings[0]['locator'], {'line': 1, 'type': 'file', 'archive': 'fixture-src.tar.gz', 'path': 'app.env',
                                                  'url': 'fixture-src.tar.gz!app.env'})

    def test_jira_and_confluence_name_the_issue_and_the_page(self):
        findings, _ = self.read('jira')
        self.assertTrue(findings)
        for f in findings:
            self.assertEqual(f['locator']['type'], 'issue')
            self.assertEqual(f['url'], f'https://jira.atlassian.com/browse/{f["locator"]["issue"]}')
        findings, _ = self.read('confluence')
        self.assertEqual(findings[0]['locator']['type'], 'page')
        self.assertEqual(findings[0]['locator']['page'], '98765')

    def test_a_blob_names_its_container_and_key_and_a_bucket_read_with_nothing_in_it_is_empty(self):
        findings, _ = self.read('azure_blob')
        self.assertEqual(findings[0]['locator'], {'line': 1, 'type': 'object', 'bucket': 'fixtures', 'key': 'config/app.env',
                                                  'url': 'https://devstoreaccount1.blob.core.windows.net/fixtures/config/app.env'})
        for name in ('s3', 'gcs', 'huggingface', 'gitea'):
            with self.subTest(name=name):
                self.assertEqual(self.read(name)[0], [])
        self.assertEqual(src.stats_of(json.loads(report('s3'))), {'blobs': 3, 'bytes': 31903})

    def test_object_paths_from_kingfisher_name_bucket_and_key(self):
        for path, bucket, key in (('s3://b/configs/app.env', 'b', 'configs/app.env'), ('gs://b/k', 'b', 'k'),
                                  ('hf://buckets/org/name/dir/app.env', 'org/name', 'dir/app.env')):
            with self.subTest(path=path):
                place = src.locator('s3', {'path': path, 'line': 2})
                self.assertEqual((place['type'], place['bucket'], place['key'], place['url']), ('object', bucket, key, path))
        place = src.locator('archive', {'path': f'{WORK}/upload/x.zip', 'line': 1})
        self.assertEqual(place['path'], 'x.zip')

    def test_the_access_summary_of_a_credential_validated_active_is_kept(self):
        doc = json.loads(report('archive'))
        doc['findings'][0]['finding']['validation'] = {'outcome': 'verified_active', 'status': 'Active Credential', 'response': '{"secret": "never kept"}'}
        doc['access_map'] = [{'provider': 'aws', 'account': '123456789012', 'fingerprint': doc['findings'][0]['finding']['fingerprint'],
                              'permissions_by_severity': {'admin': ['iam:*']}, 'groups': [{'resources': ['arn:aws:s3:::a']}]}]
        findings, _, _ = src.read_report(json.dumps(doc), 'archive', work=WORK)
        self.assertEqual(findings[0]['validation'], {'outcome': 'verified_active'})
        self.assertEqual(findings[0]['access']['counts']['admin'], 1)
        self.assertNotIn('never kept', json.dumps(findings))
        self.assertNotIn('arn:aws:s3:::a', json.dumps(findings))
        detection, _, _ = src.read_report(json.dumps(doc), 'archive', keep_validation=False, work=WORK)
        self.assertEqual(detection[0]['validation'], {'outcome': 'not_attempted'})
        self.assertNotIn('access', detection[0])

    def test_findings_are_capped_and_counted(self):
        doc = json.loads(report('jira'))
        doc['findings'] = doc['findings'] * 30
        cuts = Cuts()
        findings, _, truncated = src.read_report(json.dumps(doc), 'jira', cuts=cuts)
        self.assertEqual(len(findings), kf.MAX_FINDINGS)
        self.assertTrue(truncated and cuts)
        with self.assertRaises(ValueError):
            src.read_report('not json', 'jira')


class CredentialTests(unittest.TestCase):
    def test_each_kind_maps_its_fields_to_kingfishers_variables(self):
        self.assertEqual(src.credential_env('github', {'token': 'tok-123456', 'other': 'x'}), {'KF_GITHUB_TOKEN': 'tok-123456'})
        self.assertEqual(src.credential_env('s3', {'access_key': 'a' * 20, 'secret_key': 's' * 40}), {'KF_AWS_KEY': 'a' * 20, 'KF_AWS_SECRET': 's' * 40})
        self.assertEqual(src.credential_env('git_url', {'token': 't' * 10, 'username': 'u'}, 'gitea'), {'KF_GITEA_TOKEN': 't' * 10, 'KF_GITEA_USERNAME': 'u'})
        self.assertEqual(src.credential_env('azure_blob', {'sas': 'sv=1&sp=rl&sig=x'}), {'KF_AZURE_STORAGE_SAS': 'sv=1&sp=rl&sig=x'})
        for kind, bad in (('s3', {'access_key': 'a'}), ('azure_blob', {'sas': 'x', 'token': 'y'}), ('github', {'token': 'a\nb'}), ('github', ['x']),
                          ('github', {'token': 1})):
            with self.subTest(kind=kind, bad=bad):
                with self.assertRaises(src.SourceError):
                    src.credential_env(kind, bad)
        with self.assertRaises(src.SourceError):
            src.credential_env('git_url', {'token': 'x'}, None)

    def test_the_run_never_inherits_an_ambient_identity(self):
        base = {'PATH': '/usr/bin', 'LANG': 'C.UTF-8', 'KF_GITHUB_TOKEN': 'machine', 'AWS_ACCESS_KEY_ID': 'machine', 'AWS_PROFILE': 'x',
                'GOOGLE_APPLICATION_CREDENTIALS': '/k.json', 'AZURE_CLIENT_SECRET': 'x', 'GITHUB_TOKEN': 'x', 'GH_TOKEN': 'x', 'HF_TOKEN': 'x',
                'DOCKER_CONFIG': '/root/.docker', 'GITHUB_BASE_URL': 'https://evil.example', 'HOME': '/root', 'SSH_AUTH_SOCK': '/s', 'GIT_ASKPASS': '/a'}
        env = src.run_env(base, WORK, 'github', {'KF_GITHUB_TOKEN': 'task-token'})
        self.assertEqual(env['KF_GITHUB_TOKEN'], 'task-token')
        self.assertEqual((env['PATH'], env['LANG']), ('/usr/bin', 'C.UTF-8'))
        for name in ('AWS_ACCESS_KEY_ID', 'AWS_PROFILE', 'GOOGLE_APPLICATION_CREDENTIALS', 'AZURE_CLIENT_SECRET', 'GITHUB_TOKEN', 'GH_TOKEN', 'HF_TOKEN',
                     'GITHUB_BASE_URL', 'SSH_AUTH_SOCK', 'GIT_ASKPASS'):
            self.assertNotIn(name, env)
        self.assertEqual((env['HOME'], env['TMPDIR'], env['DOCKER_CONFIG']), (f'{WORK}/home', f'{WORK}/tmp', f'{WORK}/home/.docker'))
        self.assertEqual((env['AWS_EC2_METADATA_DISABLED'], env['GCE_METADATA_HOST']), ('true', src.DEAD_METADATA))
        self.assertEqual(env['KF_GITHUB_MAX_RETRY_WAIT_SECS'], '300')
        anonymous = src.run_env(base, WORK, 's3')
        self.assertFalse([k for k in anonymous if k.startswith('KF_')])


if __name__ == '__main__':
    unittest.main()
