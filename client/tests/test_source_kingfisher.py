"""The real, pinned Kingfisher for the source_scan kind: the flag table ``cvengine_scanner.sources`` keeps for each subcommand is exactly what the
binary's ``--help`` documents, every flag a built argv uses is in it, and an uploaded archive with a planted secret is read end to end through
``client.source_scan.run``. The CI job ``kingfisher`` runs this module with the attested binary; without ``CVENGINE_KINGFISHER_REAL`` it is skipped."""
import hashlib
import io
import os
import re
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

from cvengine_scanner import sources as src

REAL = os.environ.get('CVENGINE_KINGFISHER_REAL') == '1'
BIN = os.environ.get('CVENGINE_KINGFISHER_BIN', 'kingfisher')
AWS_ID = 'AK' + 'IAQYLPMN5HHHFPZAM2'  # made-up values put together at run time (see test_secrets_kingfisher)
AWS_SECRET = '1tUm636uS1yOEcfP5pvf' + 'qJ/ml36mF7AkyHsEU0IU'
SOURCES = {
    'github': {'organization': 'example-org', 'exclude': ['example-org/legacy-*']}, 'gitlab': {'group': 'example-group'},
    'azure_repos': {'organization': 'example-org'}, 'bitbucket': {'workspace': 'example-team'}, 'gitea': {'organization': 'example-org'},
    'huggingface': {'organization': 'example-org', 'models': ['example-org/model']}, 'docker': {'images': ['alpine:3.20']},
    'jira': {'url': 'https://example.atlassian.net', 'jql': 'project = OPS', 'skip_projects': ['TEST']},
    'confluence': {'url': 'https://example.atlassian.net/wiki', 'cql': 'space = OPS'}, 's3': {'bucket': 'example-bucket', 'prefix': 'configs/'},
    'gcs': {'bucket': 'example-bucket', 'prefix': 'configs/'}, 'azure_blob': {'container_url': 'https://exampleacct.blob.core.windows.net/configs'},
    'git_url': {'url': 'https://github.com/example-org/app.git', 'provider': 'github'}, 'archive': {},
}


def help_flags(kind):
    sub = src.SUBCOMMAND[kind]
    text = subprocess.run([BIN, 'scan', *([sub] if sub else []), '--help'], capture_output=True, text=True, timeout=30).stdout
    return set(re.findall(r'^\s+(?:-\w, )?(--[a-z0-9-]+)', text, re.M))


@unittest.skipUnless(REAL, 'runs in the kingfisher CI job, with the pinned binary (CVENGINE_KINGFISHER_REAL=1)')
class FlagTests(unittest.TestCase):
    def test_the_flag_table_is_what_each_subcommand_documents(self):
        for kind in src.KINDS:
            with self.subTest(kind=kind):
                self.assertEqual(sorted(src.documented_flags(kind) ^ help_flags(kind)), [])

    def test_every_built_argv_uses_documented_flags_only(self):
        for kind in src.KINDS:
            with self.subTest(kind=kind):
                known = help_flags(kind)
                runs = [src.scan_argv(BIN, kind, SOURCES[kind], 'r.json', cache_dir='c', upload_path='u.tar' if kind == 'archive' else None,
                                      rules_path='r.yml', skip_words=['EXAMPLE'], skip_regex=['^x$'])]
                if kind == 'git_url':
                    runs.append(src.scan_argv(BIN, kind, SOURCES[kind], 'r.json', since_commit='a' * 40, clone_dir='clones'))
                if kind in src.HAS_LIST_ONLY:
                    runs.append(src.scan_argv(BIN, kind, SOURCES[kind], None, cache_dir='c', list_only=True))
                if kind in src.EXCLUDE_FLAG:
                    runs.append(src.scan_argv(BIN, kind, SOURCES[kind], 'r.json', cache_dir='c', exclusions=['example-org/x']))
                used = {a for argv in runs for a in argv if a.startswith('--')}
                self.assertEqual(sorted(used - known), [])

    def test_the_binary_accepts_each_command_line(self):
        # --preview parses the whole command line and exits before any remote input is fetched or validated (Kingfisher docs/USAGE.md "Preview a scan")
        with tempfile.TemporaryDirectory() as work:
            upload = os.path.join(work, 'u.tar')
            with tarfile.open(upload, 'w'):
                pass
            for kind in src.KINDS:
                with self.subTest(kind=kind):
                    argv = src.scan_argv(BIN, kind, SOURCES[kind], os.path.join(work, 'r.json'), cache_dir=work, upload_path=upload if kind == 'archive' else None)
                    done = subprocess.run([*argv, '--preview'], capture_output=True, text=True, timeout=60)
                    self.assertEqual(done.returncode, 0, done.stderr[-300:])


@unittest.skipUnless(REAL, 'runs in the kingfisher CI job, with the pinned binary (CVENGINE_KINGFISHER_REAL=1)')
class ArchiveTests(unittest.TestCase):
    def test_an_uploaded_archive_is_read_end_to_end(self):
        from client import source_scan, tools
        buffer = io.BytesIO()
        body = f'aws_access_key_id = "{AWS_ID}"\naws_secret_access_key = "{AWS_SECRET}"\n'.encode()
        with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
            info = tarfile.TarInfo('config/app.env')
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
        data = buffer.getvalue()
        upload = {'sha256': hashlib.sha256(data).hexdigest(), 'name': 'release.tar.gz'}

        def download(handle, most):
            handle.write(data)
            return upload['sha256'], len(data)
        with mock.patch.object(tools, 'KINGFISHER_BIN', BIN):
            result = source_scan.run({'source': {'kind': 'archive'}, 'upload': upload, 'limits': {'timeout_seconds': 300}}, download=download)
        found = {(f['rule_id'], f['locator']['type'], f['locator'].get('archive'), f['locator'].get('path')) for f in result['findings']}
        self.assertIn(('betterleaks.aws-access-token', 'file', 'release.tar.gz', 'config/app.env'), found)
        self.assertIn(('betterleaks.aws-secret-access-key', 'file', 'release.tar.gz', 'config/app.env'), found)
        self.assertTrue(result['stats']['validated'])


if __name__ == '__main__':
    unittest.main()
