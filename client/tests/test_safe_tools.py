"""What the tools leave out by default: the command line each task builds, as shipped and with the owner's switch in the task (contract 16).

As shipped nothing a Sentinel runs may change something on a target host, lock an account there, or be able to crash a service. The OpenVAS configuration has
its tests in ``test_openvas_gmp`` (the XML gvmd is sent)."""
import json
import re
import unittest
from pathlib import Path
from unittest import mock

from client import bbot, config, daemon, tools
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
    'nmap_udp': ({'address': ADDRESS}, 'snmp_public'),
    'ssh_probe': ({'targets': [{'address': ADDRESS, 'port': 22}], 'scope': SCOPE}, 'login_checks'),
}


SWITCHES = (*((kind, field) for kind, (_target, field) in TASKS.items()), ('nmap_udp', 'industrial_scripts'))  # the UDP sweep has two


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


def numbers(ports):
    """The ports of an nmap list ("22,8000-8010")."""
    return {n for part in ports.split(',') for low, _dash, high in [part.partition('-')] for n in range(int(low), int(high or low) + 1)}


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
        named = numbers(option(argv, '-p'))
        self.assertLessEqual({104, 11112}, named)  # DICOM is not an industrial controller

    def test_the_industrial_ports_are_read_with_a_syn_and_no_byte_of_data(self):
        """A controller can hang on the requests -sV tries on a port that did not name itself."""
        industrial = {102, 502, 1911, 1962, 2404, 4911, 5094, 9600, 20000, 44818}
        self.assertEqual(set(flags.INDUSTRIAL_PORTS), industrial)
        argv = command('nmap', ports=[22, *industrial])  # also when the task names them
        self.assertFalse(industrial & numbers(option(argv, '-p')))
        self.assertLessEqual(industrial, numbers(option(argv, '--exclude-ports')))
        syn = flags.nmap_syn_only_flags()
        self.assertLessEqual(industrial, numbers(option(syn, '-p')))
        self.assertIn('-sS', syn)
        self.assertFalse({'-sV', '--script', '-O', '-sC', '-A', '-sT'} & set(syn))
        allowed = command('nmap', industrial_scripts=True)
        self.assertLessEqual(industrial, numbers(option(allowed, '-p')))
        self.assertEqual(option(allowed, '--exclude-ports'), '515,9100-9107')
        self.assertEqual(option(flags.nmap_syn_only_flags(industrial=True), '-p'), '515,9100-9107')

    def test_an_open_industrial_port_is_still_reported(self):
        head = f'<nmaprun><host><status state="up"/><address addr="{ADDRESS}" addrtype="ipv4"/><ports>'
        tail = '</ports></host><runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>'
        syn = head + ''.join(f'<port protocol="tcp" portid="{number}"><state state="open"/><service name="{name}" method="table" conf="3"/></port>'
                             for number, name in ((502, 'mbap'), (9600, 'micromuse-ncpw'))) + tail
        with mock.patch('client.tools._run', side_effect=lambda argv, *a, **k: head + tail if '-sV' in argv else syn), \
                mock.patch('client.tools._nmap_follow_up', return_value=[]), mock.patch('client.scope.own_addresses', return_value=frozenset()):
            hosts = tools.run_nmap([ADDRESS], ports=[502, 9600])['hosts']
        self.assertEqual([(p['number'], p['service_name'] if 'service_name' in p else p.get('service')) for p in hosts[0]['ports']],
                         [(502, 'mbap'), (9600, 'micromuse-ncpw')])

    def test_the_udp_sweep_does_not_ask_with_the_community_public(self):
        """nmap's payload for UDP 161, its service probe and snmp-sysdescr all send it, so the port is out as a whole."""
        ports = option(command('nmap_udp'), '-p')
        self.assertNotIn('161', ports.removeprefix('U:').split(','))
        self.assertIn('123', ports.split(','))
        self.assertIn('161', option(command('nmap_udp', snmp_public=True), '-p').split(','))

    def test_the_udp_sweep_asks_no_industrial_or_building_controller(self):
        """UDP has no SYN: to see that such a port is open is to send the controller a request."""
        industrial = {3671, 9600, 44818, 47808}
        self.assertEqual(set(flags.INDUSTRIAL_UDP_PORTS), industrial)
        plain = {53, 67, 68, 69, 111, 123, 137, 500, 514, 623, 1194, 1812, 1813, 1900, 4500, 5060, 5353, 11211}

        def asked(**switches):
            ports = option(command('nmap_udp', **switches), '-p')
            self.assertTrue(ports.startswith('U:'))
            return numbers(ports.removeprefix('U:'))
        self.assertEqual(asked(), plain)
        self.assertEqual(asked(industrial_scripts=True), plain | industrial)  # one switch, one thing
        self.assertEqual(asked(snmp_public=True), plain | {161})
        self.assertEqual(asked(snmp_public=True, industrial_scripts=True), plain | industrial | {161})
        scripts = option(command('nmap_udp', industrial_scripts=True), '--script').split(',')
        self.assertLessEqual({'bacnet-info', 'knx-gateway-info', 'enip-info', 'omron-info'}, set(scripts))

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


class OldServerTests(unittest.TestCase):
    """A server before contract 16 (v1.5.6, v1.5.6.1) reads silence about a check as "gone" and closes the proven finding. It does not know that this client
    leaves checks out, so it is told nothing it could read that way."""

    def setUp(self):
        self.addCleanup(config.set_server_contract, {})

    def answers(self, version):
        config.set_server_contract({'contract': {'version': version, 'min_supported': 1}} if version else {})
        sample = (ROOT / 'cvengine_scanner' / 'tests' / 'fixtures' / 'ssh_probe_openssh.jsonl').read_text(encoding='utf-8').replace('192.0.2.10', ADDRESS)

        def run(argv, *args, **kwargs):
            Path(argv[argv.index('-o') + 1]).write_text(sample, encoding='utf-8')
            return b''
        with mock.patch('client.tools._run', side_effect=run), mock.patch('client.scope.own_addresses', return_value=frozenset()), \
                mock.patch('cvengine_scanner.scope.own_addresses', return_value=frozenset()):
            ssh = tools.run_ssh_probe(TASKS['ssh_probe'][0], badkeys_dir='')['hosts'][0]
        return ssh, [o['id'] for o in ssh['observations']]

    def test_an_ssh_inspection_says_nothing_about_the_bypass_checks(self):
        for version in (None, 14, 15):
            ssh, said = self.answers(version)
            self.assertNotIn(ssh_probe.BYPASS_CLEAR_ID, said, version)
            self.assertTrue(ssh['reached'])
            self.assertIn('ssh_banner', said)  # the inventory facts still arrive
        self.assertIn(ssh_probe.BYPASS_CLEAR_ID, self.answers(16)[1])

    def test_an_openvas_scan_is_partial_unless_the_left_out_tests_ran(self):
        from client import openvas
        from client.tests import test_openvas
        for version, writes, partial in ((None, False, True), (15, False, True), (16, False, False), (15, True, False)):
            config.set_server_contract({'contract': {'version': version, 'min_supported': 1}} if version else {})
            with self.subTest(version=version, writes=writes), test_openvas.sessions(test_openvas.happy_gmp()), \
                    mock.patch('client.openvas.credentials', return_value=('u', 'p'), create=True), \
                    mock.patch('client.scope.own_addresses', return_value=frozenset()), mock.patch('client.openvas.OPEN_CONFIG_NAME', openvas.CONFIG_NAME):
                result = openvas.run_openvas({test_openvas.HOST: 'www.example.test'}, login_and_write_checks=writes, industrial_scripts=writes, snmp_public=writes,
                                             known_tests=[])
                self.assertIs(result['partial'], partial)
                self.assertEqual(len(result['results']), 1)  # what it found arrives either way


class SwitchTests(unittest.TestCase):
    def test_every_sentinel_says_by_name_that_it_has_the_switches(self):
        """The contract number alone does not prove it: PR 166 alone says 16 too."""
        for builtin in (False, True):
            with mock.patch('client.config.builtin', return_value=builtin):
                self.assertIn('safe_tools', daemon.info()['features'])
                self.assertIn('openvas_reads_only', daemon.info()['features'])  # a test build that only says safe_tools does less for OpenVAS

    def test_the_switch_in_the_task_brings_each_part_back(self):
        wp = {kind: command(kind, active_checks=True) for kind in ('wpscan', 'wpscan_thorough')}
        for argv in wp.values():
            self.assertEqual((option(argv, '--users-detection'), option(argv, '--interesting-findings-detection')), ('mixed', 'mixed'))
        self.assertEqual(option(command('ssh_probe', login_checks=True), '--checks'), ssh_probe.ALL_CHECKS)
        self.assertLessEqual({'modbus-discover', 'iec-identify', 'iec61850-mms', 'hartip-info'}, set(option(command('nmap', industrial_scripts=True), '--script').split(',')))

    def test_nothing_but_true_is_the_switch(self):
        for kind, field in SWITCHES:
            for word in (False, None, 1, 'true', 'yes', [], {'a': 1}):
                with self.subTest(kind=kind, field=field, word=word):
                    plain, given = command(kind), command(kind, **{field: word})
                    skip = {i for i, a in enumerate(plain) if i and plain[i - 1] in ('-o', '-iL')}  # a temporary file
                    self.assertEqual([a for i, a in enumerate(plain) if i not in skip], [a for i, a in enumerate(given) if i not in skip])

    def test_the_contract_names_each_switch_and_only_true(self):
        from jsonschema import Draft202012Validator
        defs = contract.load()['$defs']
        self.assertEqual(contract.load()['contract_version'], 16)
        for kind, field in (*SWITCHES, ('openvas', 'login_and_write_checks'), ('openvas', 'industrial_scripts')):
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
