"""scripts/greenbone-record.sh in a temporary checkout with a stand-in `docker`: it proves the record names every Greenbone image of the stack with
its registry digest and the version and license labels, escapes what a label holds, marks an image this machine lacks, ignores other images,
appends one log line per run, keeps the log bounded, and never fails."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REG = 'registry.community.greenbone.net/community'

DOCKER = r"""#!/bin/sh
# compose config --images: the IMAGES file; image inspect --format F REF: answers from the per-image files under STATE
STATE="@STATE@"
if [ "$1" = compose ] && [ "$2" = config ]; then cat "$STATE/images"; exit 0; fi
if [ "$1" = image ] && [ "$2" = inspect ]; then
  if [ "$3" = --format ]; then fmt=$4; ref=$5; else fmt=; ref=$3; fi
  key=$(printf '%s' "$ref" | tr '/:' '__')
  [ -d "$STATE/$key" ] || exit 1
  case "$fmt" in
    '') exit 0 ;;
    *RepoDigests*) cat "$STATE/$key/digests" ;;
    *) label=$(printf '%s' "$fmt" | sed 's/.*Labels "\([^"]*\)".*/\1/'); if [ -f "$STATE/$key/$label" ]; then cat "$STATE/$key/$label"; else echo '<no value>'; fi ;;
  esac
  exit 0
fi
exit 1
"""


@unittest.skipUnless(shutil.which('sh') and os.uname().sysname == 'Linux', 'needs Linux and sh')
class GreenboneRecordTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='sentinel-gbrecord-')
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.state, self.bin = os.path.join(self.tmp, 'state'), os.path.join(self.tmp, 'bin')
        os.makedirs(self.state)
        os.makedirs(self.bin)
        with open(os.path.join(self.bin, 'docker'), 'w') as fh:
            fh.write(DOCKER.replace('@STATE@', self.state))
        os.chmod(os.path.join(self.bin, 'docker'), 0o755)
        self.checkout = os.path.join(self.tmp, 'sentinel')
        os.makedirs(os.path.join(self.checkout, 'scripts'))
        shutil.copy(os.path.join(ROOT, 'scripts', 'greenbone-record.sh'), os.path.join(self.checkout, 'scripts'))
        self.env = {**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}'}

    def image(self, ref, digest, **labels):
        key = ref.replace('/', '_').replace(':', '_')
        os.makedirs(os.path.join(self.state, key))
        with open(os.path.join(self.state, key, 'digests'), 'w') as fh:
            fh.write(f"{ref.split(':')[0]}@{digest}\nsomeone/else@sha256:other\n")
        for name, value in labels.items():
            with open(os.path.join(self.state, key, name), 'w') as fh:
                fh.write(value + '\n')

    def images(self, *refs):
        with open(os.path.join(self.state, 'images'), 'w') as fh:
            fh.write('\n'.join(refs) + '\n')

    def run_script(self, **env):
        return subprocess.run(['sh', 'scripts/greenbone-record.sh'], cwd=self.checkout, env={**self.env, **env}, capture_output=True, text=True, timeout=60)

    def record(self):
        with open(os.path.join(self.checkout, 'greenbone-images.json')) as fh:
            return json.load(fh)

    def test_records_version_license_and_digest_of_each_greenbone_image(self):
        gvmd, feed, missing = f'{REG}/gvmd:stable', f'{REG}/vulnerability-tests:community', f'{REG}/ospd-openvas:stable'
        self.image(gvmd, 'sha256:aaa', **{'org.opencontainers.image.version': 'v26.43.0', 'org.opencontainers.image.licenses': 'AGPL-3.0',
                                          'org.opencontainers.image.revision': '10e702c', 'org.opencontainers.image.source': 'https://github.com/greenbone/gvmd'})
        self.image(feed, 'sha256:bbb', **{'org.opencontainers.image.licenses': "'(GPL-2.0-only or GPL-2.0-or-later) AND ODbL-1.0' \"x\"",
                                          'net.greenbone.feed.version': '202611280547-community'})
        self.images('cvengine-sentinel-local', gvmd, gvmd, feed, missing, 'redis:7')
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        rec = self.record()
        by_image = {i['image']: i for i in rec['images']}
        self.assertEqual(set(by_image), {gvmd, feed, missing})  # each Greenbone image once, nothing else
        self.assertEqual(by_image[gvmd]['digest'], 'sha256:aaa')
        self.assertEqual(by_image[gvmd]['version'], 'v26.43.0')
        self.assertEqual(by_image[gvmd]['license'], 'AGPL-3.0')
        self.assertFalse(by_image[gvmd]['built_here'])
        self.assertEqual(by_image[feed]['license'], "'(GPL-2.0-only or GPL-2.0-or-later) AND ODbL-1.0' \"x\"")
        self.assertEqual(by_image[feed]['feed_version'], '202611280547-community')
        self.assertEqual(by_image[feed]['version'], '')  # no label: empty, never the template's "<no value>"
        self.assertTrue(by_image[missing]['missing'])
        self.assertEqual(rec['registry'], 'registry.community.greenbone.net')

    def test_log_gets_a_line_per_run_and_stays_bounded(self):
        self.images(f'{REG}/gvmd:stable')
        self.image(f'{REG}/gvmd:stable', 'sha256:aaa')
        for _ in range(4):
            self.assertEqual(self.run_script(RECORD_LOG_LINES='3').returncode, 0)
        with open(os.path.join(self.checkout, 'greenbone-images.log')) as fh:
            lines = fh.read().splitlines()
        self.assertEqual(len(lines), 3)
        for line in lines:
            json.loads(line)

    def test_no_openvas_profile_records_no_image_and_never_fails(self):
        self.images('cvengine-sentinel-local', 'redis:7')
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.record()['images'], [])

    def test_compose_failure_is_not_a_failure(self):
        os.remove(os.path.join(self.bin, 'docker'))
        with open(os.path.join(self.bin, 'docker'), 'w') as fh:
            fh.write('#!/bin/sh\nexit 1\n')
        os.chmod(os.path.join(self.bin, 'docker'), 0o755)
        self.assertEqual(self.run_script().returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.checkout, 'greenbone-images.json')))

    def test_callers_run_it_guarded_and_never_fatal(self):
        for name in ('scripts/update.sh', 'scripts/refresh-feeds.sh', 'install.sh'):
            with open(os.path.join(ROOT, name)) as fh:
                text = fh.read()
            self.assertRegex(text, r'\[ ! -f "?[$\w/{}]*scripts/greenbone-record\.sh"? \] \|\|', name)
            self.assertIn('greenbone-record.sh || true', text, name)


if __name__ == '__main__':
    unittest.main()
