"""The rule behind ``client/openvas_reach_lists.py`` on a small made-up feed: a test whose product or host can only be known through a part of the scan that is off
is found by the cause, whatever way the files are written. And the lists in use against what the result says."""
import os
import tempfile
import unittest

from client import openvas_reach as reach
from client import openvas_reach_lists
from scripts import openvas_reach_lists as maker

P = reach.OID_PREFIX
DAY = '2026-01-01T00:00:00Z'


def nasl(number, family='General', category='ACT_GATHER_INFO', needs='', ports='', body='', cve=True, **_):
    return (f'if(description) {{\n  script_oid("{P}{number}");\n  script_category({category});\n  script_family("{family}");\n'
            + ('  script_cve_id("CVE-2020-0001");\n' if cve else '') + (f'  script_mandatory_keys({needs});\n' if needs else '') + f'  {ports}\n  exit(0);\n}}\n{body}\n')


class RuleTests(unittest.TestCase):
    def lists(self, *files, include=''):
        with tempfile.TemporaryDirectory() as folder:
            for n, text in enumerate(files):
                with open(os.path.join(folder, f'{n}.nasl'), 'w', encoding='latin-1') as handle:
                    handle.write(text)
            with open(os.path.join(folder, 'some.inc'), 'w', encoding='latin-1') as handle:
                handle.write(include)
            return {name: {oid.removeprefix(P) for oid in oids} for name, oids in maker.lists(maker.Feed(folder).tests).items()}

    def test_a_product_only_snmp_names_and_one_that_is_also_read_elsewhere(self):
        """Single quotes, a name put together from a loop, a function of an include file, and a detection in between."""
        over_snmp = {'needs': '"SNMP/sysdescr/available"', 'cve': False, 'family': 'Product detection'}
        got = self.lists(
            nasl(1, **over_snmp, body="set_kb_item( name:'printer/detected', value:TRUE );"),
            nasl(2, needs='"printer/detected"'),
            nasl(3, **over_snmp, body='foreach what( make_list( "phone", "switch" ) ) set_kb_item( name:what + "/detected", value:TRUE );'),
            nasl(4, needs="'phone/detected'"),
            nasl(5, **over_snmp, body='found( where:"snmp" );'),
            nasl(6, cve=False, body='found( where:"http" );'),
            nasl(7, needs='"router/snmp/detected"'), nasl(8, needs='"router/http/detected"'), nasl(9, needs='"router/detected"'),
            nasl(10, needs='"printer/detected"', cve=False, body='set_kb_item( name:"printer/model", value:"x" );'), nasl(11, needs='"printer/model"'),
            include='function found( where ) {\n  set_kb_item( name:"router/" + where + "/detected", value:TRUE );\n  set_kb_item( name:"router/detected", value:TRUE );\n}\n')
        self.assertEqual(got['ONLY_THROUGH_SNMP'], {'2', '4', '7', '11'})
        self.assertEqual(got['THROUGH_SNMP'], {'9'})
        self.assertFalse(any('8' in oids for oids in got.values()))  # only the web page names that one, and it was asked

    def test_a_product_read_on_a_port_a_safe_scan_does_not_visit(self):
        got = self.lists(
            nasl(1, cve=False, ports='script_require_ports("Services/modbus", 502);', body='set_kb_item( name:"plc/detected", value:TRUE );'), nasl(2, needs='"plc/detected"'),
            nasl(3, cve=False, ports='script_require_udp_ports("Services/udp/bacnet", 47808);', body='set_kb_item( name:"heating/detected", value:TRUE );'),
            nasl(4, needs='"heating/detected"'),
            nasl(5, cve=False, ports='script_require_ports("Services/www", 80, 9600);', body='set_kb_item( name:"web/detected", value:TRUE );'), nasl(6, needs='"web/detected"'),
            nasl(7, ports='script_require_ports(44818);'))
        self.assertEqual(got['NEEDS_CONTROLLERS'], {'2', '4', '7'})

    def test_a_product_a_left_out_test_names_and_a_need_nobody_writes(self):
        got = self.lists(nasl(1, category='ACT_ATTACK', body='set_kb_item( name:"shop/detected", value:TRUE );'), nasl(2, needs='"shop/detected"'),
                         nasl(3, needs='"nobody/writes/this"'), nasl(4, needs='"Host/runs_windows"'),
                         nasl(5, cve=False, needs='"Host/runs_windows"', body='set_kb_item( name:"iis/detected", value:TRUE );'), nasl(6, needs='"iis/detected"'),
                         nasl(7), nasl(8, ports='script_exclude_keys("default_credentials/disable_brute_force_checks");'))
        self.assertEqual(got['NEEDS_ATTACKS'], {'2', '8'})  # the option against known passwords stops the second
        self.assertEqual((got['UNSEEN'] & {'2', '3'}, got['NEEDS_WINDOWS']), ({'3'}, {'4', '6'}))


class ListsInUseTests(unittest.TestCase):
    def test_every_entry_is_a_number_once(self):
        for name in ('NEEDS_ATTACKS', 'NEEDS_CONTROLLERS', 'ONLY_THROUGH_SNMP', 'THROUGH_SNMP', 'NEEDS_WINDOWS', 'UNSEEN'):
            numbers = getattr(openvas_reach_lists, name).split()
            self.assertTrue(numbers and all(n.isdigit() for n in numbers), name)
            self.assertEqual(len(numbers), len(set(numbers)), name)
        self.assertEqual(reach.MADE, '2026-12-31T05:47:00Z')

    def test_a_switch_counts_only_for_what_it_really_brings_back(self):
        either, only, plc = min(reach.THROUGH_SNMP - reach.NEEDS_CONTROLLERS), min(reach.ONLY_THROUGH_SNMP), min(reach.NEEDS_CONTROLLERS - reach.THROUGH_SNMP)
        self.assertEqual((reach.answer_of(either, DAY), reach.answer_of(either, DAY, snmp=True)), (reach.WITHOUT_SNMP,) * 2)  # one name of the list was tried
        self.assertEqual(reach.answer_of(either, DAY, snmp=True, writes=True), reach.RAN)
        for allowed in ({}, {'snmp': True}, {'writes': True}):
            self.assertEqual(reach.why_silent(only, DAY, **allowed), (reach.SNMP,), allowed)
        self.assertEqual(reach.answer_of(only, DAY, snmp=True, writes=True), reach.RAN)
        self.assertEqual(reach.why_silent(plc, DAY, snmp=True, writes=True), (reach.CONTROLLERS,))
        self.assertEqual(reach.answer_of(plc, DAY, industrial=True), reach.RAN)

    def test_no_switch_is_named_for_a_test_greenbone_changed_later(self):
        later = '2027-02-01T00:00:00Z'
        for oid in (P + '1', min(reach.CUT_OFF), min(reach.ONLY_THROUGH_SNMP)):
            self.assertEqual(reach.why_silent(oid, later), (reach.CHANGED,))
        self.assertEqual(reach.why_silent(min(reach.UNSEEN), DAY), (reach.UNKNOWN,))

    def test_a_test_for_windows_answers_only_when_every_system_was_recognized(self):
        windows, plain = min(reach.NEEDS_WINDOWS), P + '1'
        answers = {reach.RAN: [windows, plain], reach.WITHOUT_SNMP: [], reach.SILENT: []}
        self.assertEqual(reach.for_systems(answers, True), answers)
        self.assertEqual(reach.for_systems(answers, False), {reach.RAN: [plain], reach.WITHOUT_SNMP: [], reach.SILENT: [{'oid': windows, 'why': [reach.NO_SYSTEM]}]})
        self.assertEqual(reach.for_systems({}, False), {})


if __name__ == '__main__':
    unittest.main()
