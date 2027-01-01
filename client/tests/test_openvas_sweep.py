"""The sweep at the start: a scan an earlier process left running in gvmd is stopped, however young. Nobody waits for it, and one of an earlier release may hold tests
that attack."""
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from unittest import mock

from client import openvas
from client.tests.test_openvas import FakeGMP, OpenvasTestCase, sessions, xml

LATER = '2999-01-01T00:00:00Z'  # after this process started


class SweepAtTheStartTests(OpenvasTestCase):
    def setUp(self):
        super().setUp()
        patcher = mock.patch('client.openvas._LOGIN_LOCK', None)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(lambda: openvas._LOGIN_LOCK and openvas._LOGIN_LOCK.close())  # runs before the patch is undone
        openvas.save_credentials('someone', 'not-a-real-one')

    def sweep(self, **tasks):
        """``tasks``: name to creation time; each is running and has a target. Returns the tasks that were stopped, and the targets that were deleted."""
        now = datetime.now(timezone.utc).isoformat()
        listed = xml('<r>' + ''.join(f'<task id="t-{n}"><name>cvengine-sentinel-{n}</name><status>Running</status><creation_time>{made or now}</creation_time>'
                                     f'<target id="g-{n}"/></task>' for n, made in tasks.items()) + '</r>')
        targets = xml('<r>' + ''.join(f'<target id="g-{n}"><name>cvengine-sentinel-{n}</name></target>' for n in tasks)
                      + f'<target id="g-new"><name>cvengine-sentinel-new</name><creation_time>{LATER}</creation_time></target></r>')
        gmp = FakeGMP(get_tasks=lambda **kw: listed, get_targets=lambda **kw: targets, stop_task=lambda *a: None, delete_task=lambda *a, **kw: None,
                      get_task=lambda *a: xml('<r><task><status>Stopped</status></task></r>'), delete_target=lambda *a, **kw: None)
        with sessions(gmp):
            openvas.cleanup_orphans()
        return [c[1][0] for c in gmp.calls if c[0] == 'stop_task'], [c[1][0] for c in gmp.calls if c[0] == 'delete_target']

    def an_hour_ago(self):
        return (openvas.STARTED - timedelta(hours=1)).isoformat()

    def test_a_young_running_scan_of_an_earlier_process_is_stopped(self):
        self.assertEqual(self.sweep(young=self.an_hour_ago()), (['t-young'], ['g-young']))

    def test_a_scan_this_process_is_just_setting_up_is_left_alone(self):
        """gvmd has made its target or task, and this process has not noted it yet."""
        self.assertEqual(self.sweep(young=self.an_hour_ago(), setting_up=LATER), (['t-young'], ['g-young']))

    def test_a_scan_without_a_readable_time_is_left_alone(self):
        self.assertEqual(self.sweep(odd='soon'), ([], []))

    def test_a_young_scan_stays_while_another_sentinel_runs_on_the_same_login(self):
        code = ('import fcntl, sys; f = open(sys.argv[1], "rb"); fcntl.flock(f, fcntl.LOCK_EX); print("held", flush=True); sys.stdin.read()')
        other = subprocess.Popen([sys.executable, '-c', code, os.environ['CVENGINE_OPENVAS_CREDENTIALS_FILE']], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            self.assertEqual(other.stdout.readline().strip(), b'held')
            old = (openvas.STARTED - timedelta(hours=30)).isoformat()
            self.assertEqual(self.sweep(young=self.an_hour_ago(), old=old), (['t-old'], ['g-old']))
        finally:
            other.communicate()
        self.assertEqual(self.sweep(young=self.an_hour_ago()), (['t-young'], ['g-young']))  # it ended, and its lock with it

    def test_the_lock_is_kept_and_a_missing_login_file_is_no_proof(self):
        self.assertTrue(openvas._only_user_of_login())
        self.assertTrue(openvas._only_user_of_login())
        openvas._LOGIN_LOCK.close()
        openvas._LOGIN_LOCK = None
        os.unlink(os.environ['CVENGINE_OPENVAS_CREDENTIALS_FILE'])
        self.assertFalse(openvas._only_user_of_login())
