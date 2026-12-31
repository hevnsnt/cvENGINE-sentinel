"""What the tools leave out by default: the command line each task builds, as shipped and with the owner's switch in the task (contract 16).

As shipped nothing a Sentinel runs may change something on a target host, lock an account there, or be able to crash a service. The OpenVAS configuration has
its tests in ``test_openvas_gmp`` (the XML gvmd is sent)."""
import json
import re
import unittest
from pathlib import Path
from unittest import mock

from client import bbot, daemon, tools
from client.tests.test_daemon import FakeClient
from cvengine_scanner import contract, flags
from cvengine_scanner.probes import ssh_probe

ROOT = Path(__file__).resolve().parents[2]
ADDRESS = '93.184.215.14'  # routable: the floor refuses documentation space
SCOPE = {'hosts': [ADDRESS], 'domains': [], 'excluded': [], 'excluded_trees': [], 'private': False, 'addresses': [], 'blocked': []}
TASKS = {
    'wpscan': ({'url': 'https://www.example.test', 'token': 'tok'}, 'active_checks'),
    'wpscan_thorough': ({'url': 'https://www.example.test', 'token': '', 'timeout_seconds': 7200}, 'active_checks'),
    'nmap': ({'addresses': [ADDRESS], 'ports': [22, 502]}, 'industrial_scripts'),
    'ssh_probe': ({'targets': [{'address': ADDRESS, 'port': 22}], 'scope': SCOPE}, 'login_checks'),
}


class _Ran(Exception):
    """The tool would start now: the test has its command line."""


def command(kind, **more):
    """The first command line a task of ``kind`` starts, through the daemon as a server's task arrives."""
    seen = []

    def start(argv, *args, **kwargs):
        seen.append([str(a) for a in argv])
        raise _Ran
    with mock.patch('client.tools._run', side_effect=start), mock.patch('client.tools._start', side_effect=start), \
            mock.patch('cvengine_scanner.scope.own_addresses', return_value=frozenset()), mock.patch('client.scope.own_addresses', return_value=frozenset()):
        try:
            daemon.Daemon('https://cve.example.test', 'tok', client=FakeClient())._execute({'id': 1, 'kind': kind, 'target': {**TASKS[kind][0], **more}}, None)
        except _Ran:
            pass
    return seen[0]


def option(argv, name):
    return argv[argv.index(name) + 1]


class DefaultTests(unittest.TestCase):
    def test_wpscan_starts_no_scheduled_job_and_tries_no_password(self):
        """WPScan 4.2.1: the user finders post a password to wp-login.php and the interesting findings request wp-cron.php in every mode but passive."""
        for kind in ('wpscan', 'wpscan_thorough'):
            argv = command(kind)
            self.assertEqual(option(argv, '--users-detection'), 'passive', kind)
            self.assertEqual(option(argv, '--interesting-findings-detection'), 'passive', kind)
            self.assertFalse({'--passwords', '-P', '--usernames', '-U', '--password-attack'} & set(argv), kind)

    def test_wpscan_still_reads_the_versions(self):
        quick = command('wpscan')
        self.assertEqual((option(quick, '--detection-mode'), option(quick, '--plugins-detection'), option(quick, '--themes-detection')), ('mixed',) * 3)
        self.assertEqual(option(quick, '--enumerate'), 'vp,vt,cb,dbe,u1-5')
        self.assertEqual(option(command('wpscan_thorough'), '--enumerate'), 'ap,at,tt')

    def test_ssh_sends_no_password_and_runs_no_command(self):
        checks = option(command('ssh_probe'), '--checks').split(',')
        self.assertEqual(checks, ['badkeys-blocklist', *ssh_probe.BYPASS_CHECKS])
        self.assertFalse([c for c in checks if c.startswith('vuln-')])

    def test_nmap_leaves_the_intrusive_industrial_scripts_out_and_still_reads_their_ports(self):
        argv = command('nmap')
        scripts = option(argv, '--script').split(',')
        self.assertFalse({'modbus-discover', 'iec-identify', 'iec61850-mms', 'hartip-info'} & set(scripts))
        self.assertTrue({'s7-info', 'enip-info', 'fox-info', 'omron-info', 'pcworx-info'} <= set(scripts))
        self.assertIn('-sV', argv)
        named = {int(p) for part in option(argv, '-p').split(',') for p in (part.split('-') if '-' not in part else range(int(part.split('-')[0]), int(part.split('-')[1]) + 1))}
        self.assertLessEqual({102, 502, 2404, 5094}, named)

    def test_the_image_takes_the_script_out_of_the_category_nmap_runs_by_itself(self):
        """-sV runs nmap's whole "version" category whatever --script says, and iec61850-mms is in it. The Dockerfile's own edit, on nmap 7.993's line."""
        edit = re.search(r"sed -i '(/\"iec61850-mms\.nse\"/s/(.+?)/(.*?)/)'", (ROOT / 'Dockerfile').read_text(encoding='utf-8'))
        self.assertIsNotNone(edit)
        line = 'Entry { filename = "iec61850-mms.nse", categories = { "discovery", "intrusive", "version", } }'
        self.assertEqual(line.replace(edit.group(2), edit.group(3)), 'Entry { filename = "iec61850-mms.nse", categories = { "discovery", "intrusive", } }')

    def test_every_discovery_is_held_to_fifty_requests_a_second(self):
        for presets in (['subdomain-enum'], ['subdomain-enum', 'web'], ['kitchen-sink']):
            self.assertIn('web.http_rate_limit=50', bbot.build_command({'domain': 'example.com', 'presets': presets}, '/o', '/b'))

    def test_the_full_port_scans_have_a_rate_that_fits_their_time(self):
        """A lower rate would end a scan at its limit, and a scan that ends there has read no port. nmap -T4 sends a port at most seven times, naabu always
        ``-retries`` times; a naabu task has 8 addresses (the server's NAABU_CHUNK)."""
        rate, limit = int(option(flags.NMAP_FULL_FLAGS, '--max-rate')), option(flags.NMAP_FULL_FLAGS, '--host-timeout')
        self.assertEqual((rate, limit), (1000, '10m'))
        self.assertLess(65535 * 7 / rate, 600)
        naabu, passes = int(option(flags.NAABU_FLAGS, '-rate')), int(option(flags.NAABU_FLAGS, '-retries'))
        self.assertLess(8 * 65535 * passes / naabu, flags.task_seconds('naabu', 8))
        self.assertGreater(8 * 65535 * passes / (naabu * 0.85), flags.task_seconds('naabu', 8))  # why it is not lower


class SwitchTests(unittest.TestCase):
    def test_the_switch_in_the_task_brings_each_part_back(self):
        wp = {kind: command(kind, active_checks=True) for kind in ('wpscan', 'wpscan_thorough')}
        for argv in wp.values():
            self.assertEqual((option(argv, '--users-detection'), option(argv, '--interesting-findings-detection')), ('mixed', 'mixed'))
        self.assertEqual(option(command('ssh_probe', login_checks=True), '--checks'), ssh_probe.ALL_CHECKS)
        self.assertLessEqual({'modbus-discover', 'iec-identify', 'iec61850-mms', 'hartip-info'}, set(option(command('nmap', industrial_scripts=True), '--script').split(',')))

    def test_nothing_but_true_is_the_switch(self):
        for kind, (_target, field) in TASKS.items():
            for word in (False, None, 1, 'true', 'yes', [], {'a': 1}):
                with self.subTest(kind=kind, word=word):
                    plain, given = command(kind), command(kind, **{field: word})
                    skip = {i for i, a in enumerate(plain) if i and plain[i - 1] in ('-o', '-iL')}  # a temporary file
                    self.assertEqual([a for i, a in enumerate(plain) if i not in skip], [a for i, a in enumerate(given) if i not in skip])

    def test_the_contract_names_each_switch_and_only_true(self):
        from jsonschema import Draft202012Validator
        defs = contract.load()['$defs']
        self.assertEqual(contract.load()['contract_version'], 16)
        for kind, field in ((*((k, f) for k, (_t, f) in TASKS.items()), ('openvas', 'login_and_write_checks'))):
            good = json.loads((contract.FIXTURES / 'targets' / f'{kind}.json').read_text(encoding='utf-8'))
            check = Draft202012Validator({**defs['targets'][kind], '$defs': defs})
            self.assertTrue(check.is_valid(good), kind)
            self.assertTrue(check.is_valid({**good, field: True}), kind)
            self.assertFalse(check.is_valid({**good, field: False}), kind)

    def test_the_output_of_a_script_the_owner_allowed_is_kept(self):
        self.assertEqual(flags.reviewed_scripts({'modbus-discover': 'x', 'other': 'x'}), {'modbus-discover': 'x'})

    def test_the_clear_word_of_an_ssh_inspection_names_only_the_checks_that_ran(self):
        sample = (ROOT / 'cvengine_scanner' / 'tests' / 'fixtures' / 'ssh_probe_openssh.jsonl').read_text(encoding='utf-8')
        for allowed in (False, True):
            row = ssh_probe.parse_host('192.0.2.10', 22, sample, False, login_checks=allowed)
            said = next(o['evidence'] for o in row['observations'] if o['id'] == ssh_probe.BYPASS_CLEAR_ID)
            self.assertEqual('vuln-sshhole' in said, allowed)
            self.assertIn('skip-auth', said)
