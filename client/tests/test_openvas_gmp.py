"""OpenVAS runs against a scripted gvmd socket, through the real python-gvm request builders: these tests assert on the XML python-gvm actually
sends, which a fake GMP object that accepts any arguments cannot (the rejected family tuples were such a bug)."""
import base64
import os
import tempfile
import time
import unittest
from unittest import mock
from xml.etree import ElementTree as ET

from client import config, openvas, openvas_left_out, openvas_reach

HOST = '52.151.200.60'
REPORT = (f'<get_reports_response status="200" status_text="OK"><report id="rep1"><report id="rep1">'
          f'<scan_run_status>Done</scan_run_status><hosts><count>1</count></hosts><host><ip>{HOST}</ip></host>'
          f'<result_count><full>0</full><high><full>0</full></high><log><full>0</full></log></result_count>'
          f'<scan_start>2026-10-28T10:00:00Z</scan_start><scan_end>2026-10-28T11:30:00Z</scan_end>'
          f'<errors><count>0</count></errors></report></report></get_reports_response>')
RESULT = (f'<result id="res-1"><name>Test NVT</name><owner><name>cvengine-sentinel</name></owner><host>{HOST}<asset asset_id=""/>'
          f'<hostname>www.example.test</hostname></host><port>443/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.100001"><type>nvt</type>'
          f'<name>Test NVT</name><family>Web application abuses</family><cvss_base>7.5</cvss_base><tags>summary=Summary text</tags>'
          f'<solution type="VendorFix">Update it</solution><refs><ref type="cve" id="CVE-2024-12345"/></refs></nvt><scan_nvt_version/>'
          f'<threat>High</threat><severity>7.5</severity><qod><value>80</value><type>remote_banner</type></qod>'
          f'<description>Installed version: 1.0</description></result>')


def results_answer(*results, count=None):
    """get_results as gvmd prints it (src/gmp.c handle_get_results, src/gmp_get.c send_get_end, 22.7 to 26.x): the results are direct children
    of the response; <results start max/> after them is an empty paging marker."""
    total = len(results) if count is None else count
    return (f'<get_results_response status="200" status_text="OK">{"".join(results)}<filters id=""><term>task_id=task-1</term></filters>'
            f'<sort><field>severity<order>descending</order></field></sort><results start="1" max="100"/>'
            f'<result_count>{total}<filtered>{total}</filtered><page>{len(results)}</page></result_count></get_results_response>')


FAMILIES = ('Denial of Service', 'Brute force attacks', 'Web application abuses', 'General')
NTP_CHANGE = '1.3.6.1.4.1.25623.1.0.140054'  # "Eir D1000 Modem CWMP Remote Command Execution": sets the time servers of the modem
WRITING_OID = '1.3.6.1.4.1.25623.1.0.10498'  # writes a file to a web server with PUT
GENERAL = ('1.3.6.1.4.1.25623.1.0.1', WRITING_OID, NTP_CHANGE, '1.3.6.1.4.1.25623.1.0.2')  # the tests of the family General here


ATTACK = '1.3.6.1.4.1.25623.1.0.9999991'  # an attack test no list names
# the feed of the scripted gvmd: family -> test -> the category gvmd reports for it (3 gather information, 4 attack, 2 settings)
FEED = {'Denial of Service': {'1.3.6.1.4.1.25623.1.0.3': '3'},
        'Brute force attacks': {'1.3.6.1.4.1.25623.1.0.4': '3'},
        'Web application abuses': {'1.3.6.1.4.1.25623.1.0.5': '3'},
        'General': {**dict.fromkeys(GENERAL, '3'), ATTACK: '4', openvas.ACCOUNT_OPTIONS_OID: '2'}}
SAFE_GENERAL = {'1.3.6.1.4.1.25623.1.0.1', '1.3.6.1.4.1.25623.1.0.2', openvas.ACCOUNT_OPTIONS_OID}


def config_answer(selected, dependencies='no', growing=()):
    families = ''.join(f'<family><name>{name}</name><nvt_count>5</nvt_count><max_nvt_count>5</max_nvt_count>'
                       f'<growing>{1 if name in growing else 0}</growing></family>' for name in selected)
    return (f'<get_configs_response status="200" status_text="OK"><config id="cfg-1"><name>{openvas.CONFIG_NAME}</name>'
            f'<nvt_count>{5 * len(selected)}<growing>0</growing></nvt_count><families>{families}</families>'
            f'<preferences><preference><nvt oid=""><name/></nvt><name>safe_checks</name><value>yes</value></preference>'
            f'<preference><nvt oid=""><name/></nvt><name>{openvas.DEPENDENCIES_PREFERENCE}</name><value>{dependencies}</value></preference></preferences>'
            f'</config></get_configs_response>')


class ScriptedGvmd:
    """A gvmd on the far side of a GMP connection: records every command python-gvm sends and answers it from a script keyed by the command's
    tag (a string, or a callable taking the parsed command). Unscripted commands get a plain status 200 answer."""

    def __init__(self, **script):
        self.sent = []
        self.script = {
            'get_version': '<get_version_response status="200" status_text="OK"><version>22.7</version></get_version_response>',
            'authenticate': '<authenticate_response status="200" status_text="OK"><role>Admin</role></authenticate_response>',
            'get_feeds': '<get_feeds_response status="200" status_text="OK"><feed><type>NVT</type></feed></get_feeds_response>',
            'get_nvt_families': ('<get_nvt_families_response status="200" status_text="OK"><families>'
                                 + ''.join(f'<family><name>{n}</name></family>' for n in FAMILIES) + '</families></get_nvt_families_response>'),
            'get_nvts': self._nvts,
            'get_preferences': self._preferences,
            'get_configs': self._configs,
            'get_scanners': (f'<get_scanners_response status="200" status_text="OK"><scanner id="{openvas.OPENVAS_SCANNER[0]}">'
                             f'<name>{openvas.OPENVAS_SCANNER[1]}</name></scanner></get_scanners_response>'),
            'get_port_lists': self._port_lists,
            'create_port_list': '<create_port_list_response status="201" status_text="OK, resource created" id="safe-ports"/>',
            'create_target': '<create_target_response status="201" status_text="OK, resource created" id="target-1"/>',
            'create_task': '<create_task_response status="201" status_text="OK, resource created" id="task-1"/>',
            'start_task': '<start_task_response status="202" status_text="OK, request submitted"><report_id>rep1</report_id></start_task_response>',
            'get_tasks': ('<get_tasks_response status="200" status_text="OK"><task id="task-1"><status>Done</status><progress>-1</progress>'
                          '<last_report><report id="rep1"/></last_report></task></get_tasks_response>'),
            'get_results': results_answer(),
            'get_reports': REPORT,
        }
        self.script.update(script)
        self.feed = {family: dict(tests) for family, tests in FEED.items()}
        # a fresh copy of "Full and fast" selects every test, and every family takes new ones by itself
        self.selection = {family: set(tests) for family, tests in self.feed.items()}
        self.growing = set(self.feed)
        self.dependencies = '1'  # the scanner's own default
        self.changed = {}  # test -> the time gvmd says it was changed
        self.options = dict.fromkeys(openvas.ACCOUNT_OPTIONS, 'no')  # Greenbone's own default

    def _preferences(self, command):
        return ('<get_preferences_response status="200" status_text="OK">' + ''.join(
            f'<preference><nvt oid="{command.get("nvt_oid")}"><name>Options</name></nvt><name>{name}</name><type>checkbox</type><value>{value}</value><default>no</default></preference>'
            for name, value in self.options.items()) + '</get_preferences_response>')

    def _nvts(self, command):
        """The tests a configuration selects of a family, or every test of a family with its category."""
        family = command.get('family')
        if command.get('nvt_oid'):  # one test, with its family and the time it was changed
            for name, tests in self.feed.items():
                if command.get('nvt_oid') in tests:
                    return (f'<get_nvts_response status="200" status_text="OK"><nvt oid="{command.get("nvt_oid")}"><name>a test</name><family>{name}</family>'
                            f'<modification_time>{self.changed.get(command.get("nvt_oid"), "2026-01-01T00:00:00Z")}</modification_time></nvt></get_nvts_response>')
            return '<get_nvts_response status="404" status_text="Failed to find NVT"/>'
        tests = self.feed.get(family, {})
        oids = sorted(self.selection.get(family, ())) if command.get('config_id') else tests

        def details(oid):
            if command.get('details') != '1':
                return ''
            category = '' if tests.get(oid) is None else f'<category>{tests[oid]}</category>'
            return f'<name>a test</name>{category}<family>{family}</family>'
        return ('<get_nvts_response status="200" status_text="OK">'
                + ''.join(f'<nvt oid="{oid}">{details(oid)}</nvt>' for oid in oids) + '</get_nvts_response>')

    def _port_lists(self, command):
        """The built-in IANA list (with 9100 in it), and once asked for one list by id, that list's ranges: the Sentinel's own list has no
        print port."""
        list_id = command.get('port_list_id')
        if list_id:
            ranges = '1-1024,9100,9200' if list_id == openvas.PORT_LIST[0] else '1-101,103-501,503-514,516-1024,9200'
            body = ''.join(f'<port_range><start>{r.split("-")[0]}</start><end>{r.split("-")[-1]}</end><type>tcp</type></port_range>'
                           for r in ranges.split(','))
            return (f'<get_port_lists_response status="200" status_text="OK"><port_list id="{list_id}"><port_ranges>{body}</port_ranges>'
                    '</port_list></get_port_lists_response>')
        return (f'<get_port_lists_response status="200" status_text="OK"><port_list id="{openvas.PORT_LIST[0]}">'
                f'<name>{openvas.PORT_LIST[1]}</name></port_list></get_port_lists_response>')

    def _configs(self, command):
        if command.get('config_id'):  # one config, read back
            return config_answer([f for f, tests in self.selection.items() if tests], self.dependencies, self.growing)
        return (f'<get_configs_response status="200" status_text="OK"><config id="cfg-1"><name>{openvas.CONFIG_NAME}</name></config>'
                f'<config id="cfg-2"><name>{openvas.OPEN_CONFIG_NAME}</name></config>'
                f'<config id="{openvas.FULL_AND_FAST[0]}"><name>{openvas.FULL_AND_FAST[1]}</name></config></get_configs_response>')

    def connection(self):
        return _Connection(self)

    def answer(self, data):
        command = ET.fromstring(data)
        self.sent.append(command)
        reply = self.script.get(command.tag, f'<{command.tag}_response status="200" status_text="OK"/>')
        if command.tag == 'modify_config' and 'modify_config' not in self.script:
            chosen, families = command.find('nvt_selection'), command.find('family_selection')
            if families is not None:  # a family named with all=1 is selected whole, every other one is emptied
                self.selection = {f.findtext('name'): set(self.feed.get(f.findtext('name'), ())) if f.findtext('all') == '1' else set()
                                  for f in families.findall('family')}
                self.growing = {f.findtext('name') for f in families.findall('family') if f.findtext('growing') == '1'}
            if chosen is not None:
                self.selection[chosen.findtext('family')] = {n.get('oid') for n in chosen.findall('nvt')}
            option = command.find('preference')
            if option is not None:  # gvmd keeps an option of a test under its full name only (``modify_config_preference``)
                name, value = option.findtext('name'), base64.b64decode(option.findtext('value')).decode()
                full = {v: k for k, v in openvas.ACCOUNT_OPTIONS.items()}
                if name in full:
                    self.options[full[name]] = value
                elif name.split(':')[-1] == openvas.DEPENDENCIES_PREFERENCE:
                    self.dependencies = value
        return (reply(command) if callable(reply) else reply).encode()

    def commands(self, tag):
        return [c for c in self.sent if c.tag == tag]


class _Connection:
    def __init__(self, gvmd):
        self.gvmd, self.pending = gvmd, []

    def connect(self):
        pass

    def disconnect(self):
        pass

    def finish_send(self):
        pass

    def send(self, data):
        self.pending.append(self.gvmd.answer(data))

    def read(self):
        return self.pending.pop(0)


class GmpTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        env = mock.patch.dict('os.environ', {'CVENGINE_OPENVAS_CREDENTIALS_FILE': os.path.join(self.dir.name, 'creds.json'),
                                             'CVENGINE_OPENVAS_SOCKET': os.path.join(self.dir.name, 'gvmd.sock')})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('CVENGINE_OPENVAS_KEEP_TASKS', None)
        config.set_server_contract({'contract': {'version': 16, 'min_supported': 1}})
        self.addCleanup(config.set_server_contract, {})
        own = mock.patch('client.scope.own_addresses', return_value=frozenset())
        own.start()
        self.addCleanup(own.stop)
        openvas.save_credentials('cvengine-sentinel', 'saved-password')
        open(openvas._ready_marker(), 'w').close()


class RunXmlTests(GmpTestCase):
    def run_scan(self, gvmd, **kwargs):
        return openvas.run_openvas({HOST: 'www.example.test'}, connection_factory=gvmd.connection, **kwargs)

    def test_the_target_considers_the_host_alive_and_names_exactly_one_plain_address(self):
        gvmd = ScriptedGvmd()
        self.run_scan(gvmd, excluded_families=[])
        target = gvmd.commands('create_target')[0]
        self.assertEqual(target.findtext('alive_tests'), 'Consider Alive')
        self.assertEqual(target.findtext('hosts'), HOST)
        self.assertTrue(target.findtext('name').startswith(openvas.NAME_PREFIX))

    def test_family_selection_xml_selects_no_family_whole_and_names_no_excluded_one(self):
        gvmd = ScriptedGvmd()
        self.run_scan(gvmd, excluded_families=['web APPLICATION abuses'])  # matched without regard to case
        selection = gvmd.commands('modify_config')
        selection = next(c.find('family_selection') for c in selection if c.find('family_selection') is not None)
        self.assertEqual(selection.findtext('growing'), '0')  # new families are not added on their own
        families = {f.findtext('name'): (f.findtext('all'), f.findtext('growing')) for f in selection.findall('family')}
        self.assertEqual(families, {'General': ('0', '0')})  # minus the local minimum and the server's own exclusion

    def selected(self, gvmd):
        """The families the configuration selects tests of."""
        return {family for family, tests in gvmd.selection.items() if tests}

    def test_the_owner_s_switch_selects_every_other_family_whole(self):
        families = '<get_nvt_families_response status="200" status_text="OK"><families>' + ''.join(
            f'<family><name>{n}</name></family>' for n in (*FAMILIES, 'Default Accounts')) + '</families></get_nvt_families_response>'
        gvmd = ScriptedGvmd(get_nvt_families=families)
        gvmd.feed['Default Accounts'] = {'1.3.6.1.4.1.25623.1.0.6': '4'}
        gvmd.selection['General'] = {'1.3.6.1.4.1.25623.1.0.1'}  # an earlier build took tests out of the family
        self.run_scan(gvmd, excluded_families=['Denial of Service'], login_and_write_checks=True)
        self.assertEqual(self.selected(gvmd), {'Web application abuses', 'General', 'Default Accounts'})
        self.assertEqual(gvmd.selection['General'], set(gvmd.feed['General']))
        self.assertEqual(gvmd.options, dict.fromkeys(openvas.ACCOUNT_OPTIONS, 'no'))
        self.assertEqual(gvmd.dependencies, 'no')
        self.assertEqual(gvmd.commands('create_task')[0].find('config').get('id'), 'cfg-2')  # never the configuration of a safe scan

    def test_a_family_gvmd_kept_stops_a_scan_that_allows_everything_too(self):
        gvmd = ScriptedGvmd()
        gvmd.script['get_configs'] = lambda c: config_answer(FAMILIES, 'no', FAMILIES) if c.get('config_id') else gvmd._configs(c)
        with self.assertRaises(openvas.OpenvasError) as raised:
            self.run_scan(gvmd, login_and_write_checks=True)
        self.assertIn('Brute force attacks', str(raised.exception))
        self.assertEqual(gvmd.commands('start_task'), [])

    def test_snmp_has_a_switch_of_its_own(self):
        families = '<get_nvt_families_response status="200" status_text="OK"><families>' + ''.join(
            f'<family><name>{n}</name></family>' for n in (*FAMILIES, 'SNMP', 'Default Accounts')) + '</families></get_nvt_families_response>'
        for word, chosen in ((True, True), (1, False), (None, False)):
            gvmd = ScriptedGvmd(get_nvt_families=families)
            gvmd.feed.update({'SNMP': {'1.3.6.1.4.1.25623.1.0.7': '3'}, 'Default Accounts': {'1.3.6.1.4.1.25623.1.0.6': '3'}})
            self.run_scan(gvmd, snmp_public=word)
            self.assertEqual('SNMP' in self.selected(gvmd), chosen)
            self.assertNotIn('Default Accounts', self.selected(gvmd))
            self.assertEqual(gvmd.commands('create_port_list')[0].findtext('name'), openvas.port_list_name(False, chosen))
        self.assertEqual(len({openvas.port_list_name(a, b) for a in (True, False) for b in (True, False)}), 4)

    def test_only_a_plain_true_allows_them(self):
        for word in (None, 1, 'true', {}):
            gvmd = ScriptedGvmd()
            self.run_scan(gvmd, login_and_write_checks=word)
            self.assertEqual(gvmd.selection['General'], SAFE_GENERAL, word)

    def test_a_configuration_selects_exactly_the_tests_that_may_run(self):
        """Every category that attacks, a missing and an unknown one, and a test of the list: none is selected. The older name of the family left out whole
        and the families of the minimum end up empty."""
        gvmd = ScriptedGvmd()
        extra = {f'1.3.6.1.4.1.25623.1.0.99999{n}': category for n, category in enumerate(('4', '5', '6', '7', '8', '9', '0', None, '42'))}
        gvmd.feed['General'].update(extra)
        gvmd.selection['General'] |= set(extra)
        self.run_scan(gvmd, excluded_families=[])
        self.assertEqual({f: tests for f, tests in gvmd.selection.items() if tests},
                         {'General': SAFE_GENERAL, 'Web application abuses': {'1.3.6.1.4.1.25623.1.0.5'}})
        order = [c.tag for c in gvmd.sent]
        self.assertLess(max(i for i, tag in enumerate(order) if tag == 'modify_config'), order.index('create_task'))

    def test_a_second_scan_asks_for_the_categories_again_and_writes_nothing(self):
        gvmd = ScriptedGvmd()
        self.run_scan(gvmd)
        gvmd.feed['General']['1.3.6.1.4.1.25623.1.0.2'] = '4'  # a later feed files it as an attack
        gvmd.sent.clear()
        self.run_scan(gvmd)
        self.assertNotIn('1.3.6.1.4.1.25623.1.0.2', gvmd.selection['General'])
        gvmd.sent.clear()
        self.run_scan(gvmd)
        self.assertEqual([c for c in gvmd.commands('modify_config') if c.find('nvt_selection') is not None or c.find('family_selection') is not None], [])

    def test_a_large_feed_with_3700_tests_to_leave_out_is_selected_in_one_command_per_family(self):
        gvmd = ScriptedGvmd()
        gather = {f'1.3.6.1.4.1.25623.1.1.{n}': '3' for n in range(29300)}
        attack = {f'1.3.6.1.4.1.25623.1.2.{n}': '4' for n in range(3700)}
        gvmd.feed['General'].update({**gather, **attack})
        gvmd.selection['General'] = set(gvmd.feed['General'])
        started = time.monotonic()
        self.run_scan(gvmd)
        self.assertLess(time.monotonic() - started, 60)  # this side only: parsing and writing, no gvmd behind it
        self.assertEqual(gvmd.selection['General'], SAFE_GENERAL | set(gather))
        self.assertEqual(len([c for c in gvmd.commands('modify_config') if c.find('nvt_selection') is not None]), 2)

    def test_greenbones_options_are_set_under_their_full_name_and_read_back(self):
        gvmd = ScriptedGvmd()
        self.run_scan(gvmd)
        self.assertEqual(gvmd.options, {'Disable brute force checks': 'yes', 'Disable default account checks': 'yes'})
        reads = [i for i, c in enumerate(gvmd.sent) if c.tag == 'get_preferences']
        writes = [i for i, c in enumerate(gvmd.sent) if (c.findtext('preference/name') or '').startswith(openvas.ACCOUNT_OPTIONS_OID)]
        self.assertEqual(len(writes), 2)
        self.assertTrue(reads[0] < writes[0] and writes[-1] < reads[-1])

    def test_no_scan_starts_when_the_options_cannot_be_shown_to_be_set(self):
        none = '<get_preferences_response status="200" status_text="OK"/>'
        for text, script, excluded in (('does not show the option', {'get_preferences': none}, []), ('take its family', {}, ['General'])):
            gvmd = ScriptedGvmd(**script)
            with self.subTest(text), self.assertRaises(openvas.OpenvasError) as raised:
                self.run_scan(gvmd, excluded_families=excluded)
            self.assertIn(text, str(raised.exception))
            self.assertIn(openvas.ACCOUNT_OPTIONS_OID, str(raised.exception))
            self.assertEqual(gvmd.commands('start_task'), [])

    def test_the_scanner_does_not_bring_a_left_out_test_back_as_a_dependency(self):
        gvmd = ScriptedGvmd()
        self.run_scan(gvmd)
        self.assertEqual(gvmd.dependencies, 'no')
        stuck = ScriptedGvmd(get_configs=lambda c: config_answer(('Web application abuses', 'General'), '1') if c.get('config_id') else gvmd._configs(c))
        with self.assertRaises(openvas.OpenvasError) as raised:
            self.run_scan(stuck)
        self.assertIn(openvas.DEPENDENCIES_PREFERENCE, str(raised.exception))
        self.assertEqual(stuck.commands('start_task'), [])

    def test_no_scan_starts_when_a_setting_cannot_be_read_back(self):
        nothing = '<get_configs_response status="200" status_text="OK"><config id="cfg-1"><nvt_count>10</nvt_count></config></get_configs_response>'
        stuck = ScriptedGvmd()
        stuck.script['get_configs'] = lambda c: nothing if c.get('config_id') else stuck._configs(c)
        checks = config_answer(('General',), 'no').replace('<name>safe_checks</name><value>yes</value>', '<name>safe_checks</name><value>no</value>')
        unsafe = ScriptedGvmd()
        unsafe.script['get_configs'] = lambda c: checks if c.get('config_id') else unsafe._configs(c)
        families = ('<get_nvt_families_response status="200" status_text="OK"><families><family><name>General</name></family>'
                    '<family><name>Web application abuses</name></family></families></get_nvt_families_response>')
        kept = ScriptedGvmd(get_nvt_families=families)  # gvmd says the selection was taken and still shows "Denial of Service"
        kept.script['get_configs'] = lambda c: config_answer(FAMILIES, 'no') if c.get('config_id') else kept._configs(c)
        for text, gvmd in (('safe_checks', stuck), ('safe_checks', unsafe), ('which is left out', kept)):
            with self.subTest(text), self.assertRaises(openvas.OpenvasError) as raised:
                self.run_scan(gvmd)
            self.assertIn(text, str(raised.exception))
            self.assertEqual(gvmd.commands('start_task'), [])

    def test_snmp_and_default_accounts_are_left_out_and_the_names_are_new(self):
        families = '<get_nvt_families_response status="200" status_text="OK"><families>' + ''.join(
            f'<family><name>{n}</name></family>' for n in (*FAMILIES, 'SNMP', 'Default Accounts', 'Debian Local Security Checks')) + '</families></get_nvt_families_response>'
        gvmd = ScriptedGvmd(get_nvt_families=families)
        self.run_scan(gvmd, excluded_families=[])
        self.assertEqual({f for f, tests in gvmd.selection.items() if tests}, {'Web application abuses', 'General'})
        asked = {c.get('family') for c in gvmd.commands('get_nvts')}
        self.assertEqual(asked, {'Web application abuses', 'General'})  # what is left out whole is not even listed
        self.assertEqual(gvmd.commands('create_port_list')[0].findtext('name'),
                         'cvengine-sentinel IANA TCP and UDP without print, industrial and SNMP ports')
        self.assertEqual(openvas.CONFIG_NAME, 'cvengine-sentinel scan of tests that do not attack')

    def test_host_details_go_only_to_a_server_that_asks_which_tests_answered(self):
        """A server that does not ask takes them as the whole inventory of a host."""
        report = REPORT.replace('</host>', '<detail><name>App</name><value>cpe:/a:apache:http_server:2.4.52</value></detail></host>')
        self.assertTrue(openvas.host_inventory(ET.fromstring(report), {HOST}))  # gvmd did record some
        self.assertNotIn('host_details', self.run_scan(ScriptedGvmd(get_reports=report)))
        self.assertIn('host_details', self.run_scan(ScriptedGvmd(get_reports=report), known_tests=[]))

    def test_a_scan_is_partial_for_a_server_that_does_not_ask_which_tests_answered(self):
        result = self.run_scan(ScriptedGvmd())
        self.assertIs(result['partial'], True)
        self.assertEqual(result['scanned_addresses'], [HOST])
        self.assertEqual(set(result), {'results', 'scanned_addresses', 'without_cve', 'unusable', 'partial', 'nvt_cache_stale'})
        asked = self.run_scan(ScriptedGvmd(), known_tests=[])
        self.assertEqual((asked['partial'], asked['tests_ran'], asked['tests_ran_without_snmp']), (False, [], []))
        config.set_server_contract({'contract': {'version': 15, 'min_supported': 1}})
        self.assertIs(self.run_scan(ScriptedGvmd(), known_tests=[])['partial'], True)

    def answered(self, gvmd, known, **kwargs):
        result = self.run_scan(gvmd, known_tests=known, **kwargs)
        self.silent = {entry['oid']: entry['why'] for entry in result['tests_silent']}
        return result['tests_ran'], result['tests_ran_without_snmp']

    def test_the_result_names_the_tests_that_answered(self):
        plain, over_snmp, cut_off = '1.3.6.1.4.1.25623.1.0.1', min(openvas_reach.THROUGH_SNMP), min(openvas_reach.CUT_OFF)
        later, unknown, listed, denial = '1.3.6.1.4.1.25623.1.0.2', '1.3.6.1.4.1.25623.1.0.77', openvas_left_out.OIDS[0], '1.3.6.1.4.1.25623.1.0.3'

        def gvmd():
            out = ScriptedGvmd()
            out.feed['General'].update({over_snmp: '3', cut_off: '3', listed: '3'})
            out.changed[later] = '2027-02-01T00:00:00Z'  # a later feed changed it: nobody looked at what it needs now
            return out
        known = [plain, over_snmp, cut_off, later, unknown, listed, ATTACK, denial, 'not an OID', 7]
        self.assertEqual(self.answered(gvmd(), known), ([plain], [over_snmp]))
        self.assertEqual(self.silent, {cut_off: ['attacks'], later: ['changed'], unknown: ['gone'], listed: ['attacks'], ATTACK: ['attacks'], denial: ['never']})
        self.assertEqual(self.answered(gvmd(), known, snmp_public=True), ([plain], [over_snmp]))  # only the name "public" is tried
        self.assertEqual(self.answered(gvmd(), known, login_and_write_checks=True, snmp_public=True), ([plain, over_snmp, cut_off, listed, ATTACK], []))
        self.assertEqual(self.silent, {later: ['changed'], unknown: ['gone'], denial: ['never']})
        every = self.answered(gvmd(), known, login_and_write_checks=True, snmp_public=True, industrial_scripts=True)
        self.assertEqual(every, ([plain, over_snmp, cut_off, later, listed, ATTACK], []))  # every test but the one of Denial of Service

    def test_a_test_for_windows_answers_only_when_the_system_of_the_host_was_recognized(self):
        windows = min(openvas_reach.NEEDS_WINDOWS - openvas_reach.CUT_OFF - openvas_reach.THROUGH_SNMP)
        for system, named in (('', []), ('<detail><name>best_os_cpe</name><value>cpe:/o:microsoft:windows</value></detail>', [windows])):
            gvmd = ScriptedGvmd(get_reports=REPORT.replace('</ip></host>', f'</ip>{system}</host>'))
            gvmd.feed['General'][windows] = '3'
            self.assertEqual(self.answered(gvmd, [windows]), (named, []))
            self.assertEqual(self.silent, {} if named else {windows: ['no_system']})

    def test_no_test_is_named_when_a_detection_others_need_is_left_out(self):
        plain = '1.3.6.1.4.1.25623.1.0.1'
        self.assertEqual(self.answered(ScriptedGvmd(), [plain], excluded_families=['Web application abuses']), ([], []))  # the server left out a family more
        self.assertEqual(self.answered(ScriptedGvmd(), [plain], excluded_families=['Default Accounts', 'SNMP']), ([plain], []))  # control
        families = '<get_nvt_families_response status="200" status_text="OK"><families>' + ''.join(
            f'<family><name>{n}</name></family>' for n in (*FAMILIES, 'Product detection')) + '</families></get_nvt_families_response>'
        for category, named in (('3', [plain]), ('4', [])):  # a later feed files a detection as an attack
            gvmd = ScriptedGvmd(get_nvt_families=families)
            gvmd.feed['Product detection'] = {'1.3.6.1.4.1.25623.1.0.8': category, '1.3.6.1.4.1.25623.1.0.9': '3'}
            self.assertEqual(self.answered(gvmd, [plain]), (named, []))

    def test_no_scan_starts_when_gvmd_keeps_a_test_that_may_not_run(self):
        def ignores(status):
            def reply(command):
                if command.find('nvt_selection') is None:
                    return '<modify_config_response status="200" status_text="OK"/>'
                return f'<modify_config_response status="{status}" status_text="{"OK" if status == 200 else "Scan config is in use"}"/>'
            return reply
        for text, status in (('in use', 400), ('may not run', 200)):
            gvmd = ScriptedGvmd(modify_config=ignores(status))
            gvmd.growing, gvmd.dependencies = set(), 'no'
            del gvmd.selection['Denial of Service'], gvmd.selection['Brute force attacks']
            with self.subTest(text), self.assertRaises(openvas.OpenvasError) as raised:
                self.run_scan(gvmd)
            self.assertIn(text, str(raised.exception))
            self.assertEqual(gvmd.commands('start_task'), [])

    def test_no_scan_starts_when_the_categories_cannot_be_read(self):
        cases = {'did not list the tests': '<get_nvts_response status="400" status_text="Bad request"/>',
                 'names no category': '<get_nvts_response status="200" status_text="OK"><nvt oid="1.1"><name>a</name></nvt></get_nvts_response>',
                 'no test that may run': '<get_nvts_response status="200" status_text="OK"/>'}
        for text, reply in cases.items():
            gvmd = ScriptedGvmd(get_nvts=reply)
            with self.subTest(text), self.assertRaises(openvas.OpenvasError) as raised:
                self.run_scan(gvmd)
            self.assertIn(text, str(raised.exception))
            self.assertEqual(gvmd.commands('start_task'), [])

    def test_the_report_is_read_with_details_and_every_host_listed(self):
        gvmd = ScriptedGvmd()
        self.run_scan(gvmd)
        report = gvmd.commands('get_reports')[0]
        self.assertEqual(report.get('report_id'), 'rep1')
        self.assertEqual(report.get('details'), '1')
        self.assertIn('result_hosts_only=0', report.get('filter'))
        self.assertIn('levels=chmlg', report.get('filter'))

    def test_list_calls_ask_for_every_row(self):
        gvmd = ScriptedGvmd()
        self.run_scan(gvmd)
        for tag in ('get_scanners', 'get_port_lists'):
            self.assertEqual(gvmd.commands(tag)[0].get('filter'), 'rows=-1', tag)
        lists = [c for c in gvmd.commands('get_configs') if not c.get('config_id')]
        self.assertEqual([c.get('filter') for c in lists], ['rows=-1'])  # and only once

    def test_an_empty_report_is_an_error_with_the_report_id_and_gvmds_own_errors(self):
        empty = ('<get_reports_response status="200" status_text="OK"><report id="rep1"><report id="rep1"><hosts><count>0</count></hosts>'
                 '<result_count><full>0</full></result_count><errors><count>1</count><error><host>' + HOST + '</host>'
                 '<description>Host unreachable</description></error></errors></report></report></get_reports_response>')
        gvmd = ScriptedGvmd(get_reports=empty)
        with self.assertRaises(openvas.OpenvasError) as raised:
            self.run_scan(gvmd)
        message = str(raised.exception)
        self.assertIn('scanned no host', message)
        self.assertIn('rep1', message)
        self.assertIn('Host unreachable', message)
        self.assertIn('0 host(s)', message)
        self.assertEqual(len(gvmd.commands('delete_task')), 1)
        self.assertEqual(gvmd.commands('delete_task')[0].get('ultimate'), '1')
        self.assertEqual(len(gvmd.commands('delete_target')), 1)

    def test_a_host_the_report_lists_counts_as_scanned_even_with_no_results(self):
        result = self.run_scan(ScriptedGvmd())
        self.assertEqual(result['scanned_addresses'], [HOST])
        self.assertEqual(result['results'], [])
        self.assertIs(result['partial'], True)

    def test_a_result_gvmd_sends_is_read_and_reported(self):
        result = self.run_scan(ScriptedGvmd(get_results=results_answer(RESULT)))
        self.assertEqual(len(result['results']), 1)
        self.assertEqual(result['results'][0]['cves'], ['CVE-2024-12345'])
        self.assertEqual(result['results'][0]['address'], HOST)
        self.assertEqual(result['scanned_addresses'], [HOST])

    def test_results_asked_for_with_every_level_and_no_qod_floor(self):
        gvmd = ScriptedGvmd(get_results=results_answer(RESULT))
        self.run_scan(gvmd)
        command = gvmd.commands('get_results')[0]
        self.assertEqual(command.get('details'), '1')
        for part in ('task_id=task-1', 'levels=chmlg', 'min_qod=0', 'apply_overrides=0', 'first=1'):
            self.assertIn(part, command.get('filter'))

    def test_a_22_7_task_that_counts_results_none_of_which_are_read_is_an_error_and_is_kept(self):
        tasks = ('<get_tasks_response status="200" status_text="OK"><task id="task-1"><status>Done</status><progress>-1</progress>'
                 '<last_report><report id="rep1"><timestamp>2026-10-28T11:30:00Z</timestamp><scan_start>2026-10-28T10:00:00Z</scan_start>'
                 '<scan_end>2026-10-28T11:30:00Z</scan_end><result_count><hole>1</hole><info>0</info><log>2</log><warning>0</warning>'
                 '<false_positive>0</false_positive></result_count><severity>7.5</severity></report></last_report></task></get_tasks_response>')
        gvmd = ScriptedGvmd(get_tasks=tasks, get_results=results_answer(count=0))  # a read that comes back empty
        with self.assertRaises(openvas.OpenvasError) as raised:
            self.run_scan(gvmd)
        self.assertIn(openvas.READ_MISMATCH, str(raised.exception))
        self.assertIn('rep1', str(raised.exception))
        self.assertEqual(gvmd.commands('delete_task'), [])
        self.assertEqual(gvmd.commands('delete_target'), [])


if __name__ == '__main__':
    unittest.main()
