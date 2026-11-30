"""CVENGINE_SENTINEL_STATE_DIR: the token file may be a read-only secret mounted apart from the writable state directory."""
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

from client import config, control, daemon, spool


class StateDirTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def env(self, **values):
        clean = {k: v for k, v in os.environ.items() if k not in ('CVENGINE_SENTINEL_STATE_DIR', 'CVENGINE_SENTINEL_TOKEN_FILE',
                                                                   'CVENGINE_SENTINEL_SPOOL_DIR')}
        clean.update(values)
        return mock.patch.dict('os.environ', clean, clear=True)

    def test_default_is_the_directory_of_the_token_file(self):
        with self.env():
            self.assertEqual(config.state_dir(), '/var/lib/cvengine-sentinel')
        with self.env(CVENGINE_SENTINEL_TOKEN_FILE='/srv/s1/token.json'):
            self.assertEqual(config.state_dir(), '/srv/s1')
            self.assertEqual(control.state_dir(), '/srv/s1')
            self.assertEqual(spool.default_dir(), '/srv/s1/spool')

    def test_an_explicit_state_dir_wins(self):
        with self.env(CVENGINE_SENTINEL_TOKEN_FILE='/run/secrets/token.json', CVENGINE_SENTINEL_STATE_DIR='/var/lib/s'):
            self.assertEqual(config.state_dir(), '/var/lib/s')
            self.assertEqual(control.state_dir(), '/var/lib/s')
            self.assertEqual(spool.default_dir(), '/var/lib/s/spool')

    def test_an_empty_state_dir_falls_back(self):
        with self.env(CVENGINE_SENTINEL_TOKEN_FILE='/srv/s1/token.json', CVENGINE_SENTINEL_STATE_DIR=''):
            self.assertEqual(config.state_dir(), '/srv/s1')

    def test_the_spool_dir_setting_still_wins_over_the_state_dir(self):
        with self.env(CVENGINE_SENTINEL_STATE_DIR='/var/lib/s', CVENGINE_SENTINEL_SPOOL_DIR='/data/spool'):
            self.assertEqual(spool.default_dir(), '/data/spool')

    def test_a_read_only_token_secret_is_read_and_status_files_go_to_the_state_dir(self):
        secrets = os.path.join(self.tmp.name, 'secrets')
        state = os.path.join(self.tmp.name, 'state')
        os.makedirs(secrets)
        token_file = os.path.join(secrets, 'token.json')
        with open(token_file, 'w', encoding='utf-8') as handle:
            json.dump({'token': 'fixture-token-not-a-secret', 'server_url': 'https://cvengine.invalid'}, handle)
        os.chmod(token_file, stat.S_IRUSR)
        os.chmod(secrets, stat.S_IRUSR | stat.S_IXUSR)
        self.addCleanup(os.chmod, secrets, stat.S_IRWXU)
        with self.env(CVENGINE_SENTINEL_TOKEN_FILE=token_file, CVENGINE_SENTINEL_STATE_DIR=state):
            self.assertEqual(daemon.load_token(config.token_path()), ('fixture-token-not-a-secret', 'https://cvengine.invalid'))
            control.set_draining(True)
            self.assertTrue(os.path.exists(os.path.join(state, 'drain')))
            control.set_draining(False)
            self.assertEqual(sorted(os.listdir(secrets)), ['token.json'])


if __name__ == '__main__':
    unittest.main()
