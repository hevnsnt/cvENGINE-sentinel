"""Recheck 4, part 1 (3c16484): does the Sentinel call a test "ran and could speak" that could not? Scripted gvmd, nothing is scanned. The lists were worked out
from the feed of 2026-12-31 by an own parser (final-a4/fa_reach). Every test states the rule; a failing one is a defect."""
import unittest

from client import openvas, openvas_reach
from client.tests import test_openvas_gmp as g

P = openvas_reach.OID_PREFIX
DAY = '2026-01-01T00:00:00Z'
# 'lexmark_printer/detected': gb_lexmark_printer_snmp_detect.nasl is one of the writers. Every one reports on port 0 (general/tcp)
LEXMARK = ('141644 141645 142001 142863 142865 142861 142862 142860 143529 147502 148683 147501 149199 149198 170368 170369 170366 170367 152046 151607 151622 151659 '
           '151660 154143 153884 154123 154101 154645 154132 154194 154093 153885 154111 154159').split()
# 'cisco/meeting_server/installed' and '/version': gb_cisco_meeting_server_snmp_detect.nasl is the only writer
MEETING_SERVER = '106371 106372 106595 106596 140044 140045 140046 140274 809734'.split()
# their only detection reads Modbus (TCP 502) or BACnet (UDP 47808), which are out of the port list as shipped
CONTROLLER_ONLY = {'106585': 'Schneider Modicon M340', '106561': 'Honeywell XL Web', '106129': 'KMC BAC-5051E'}
SIEMENS_S7 = '103571 103584 105349 106476 140312'.split()  # detected over TCP 102, SNMP or HTTP


class ReachTests(unittest.TestCase):
    def said(self, numbers, **kw):
        return {n: openvas_reach.answer_of(P + n, DAY, **kw) for n in numbers}

    def test_products_read_over_snmp_are_not_called_answered(self):
        for name, numbers in (('Lexmark', LEXMARK), ('Cisco Meeting Server', MEETING_SERVER)):
            with self.subTest(name):
                wrong = [n for n, said in self.said(numbers).items() if said == openvas_reach.RAN]
                print('FR4', name, len(wrong), 'of', len(numbers), 'called answered')
                self.assertEqual(wrong, [])

    def test_products_read_on_a_controller_port_are_not_called_answered(self):
        wrong = [n for n, said in self.said([*CONTROLLER_ONLY, *SIEMENS_S7]).items() if said]
        print('FR4 controller', wrong)
        self.assertEqual(wrong, [])


class GmpTests(g.GmpTestCase):
    def run_scan(self, gvmd, **kw):
        return openvas.run_openvas({g.HOST: 'www.example.test'}, connection_factory=gvmd.connection, **kw)

    def test_the_snmp_switch_alone_brings_the_list_of_community_names_back(self):
        """docs/CONFIGURATION.md and docs/UPGRADE.md: CVENGINE_SNMP_PUBLIC lets OpenVAS try a list of default community names. The test that tries them (103914)
        does not start while Greenbone's option "Disable brute force checks" is set."""
        gvmd = g.ScriptedGvmd()
        over_snmp = min(openvas_reach.THROUGH_SNMP)
        gvmd.feed['General'][over_snmp] = '3'
        result = self.run_scan(gvmd, snmp_public=True, known_tests=[over_snmp])
        print('FR4 snmp alone: options', gvmd.options, 'answered', result['tests_ran'] == [over_snmp])
        self.assertEqual(result['tests_ran'], [], 'the product may have been known through a community name that was not tried')

    def test_every_field_of_the_answer_is_empty_when_the_time_ran_out_or_the_run_is_partial(self):
        """Control: an older server's task (no known_tests) is partial and has no answer."""
        result = self.run_scan(g.ScriptedGvmd())
        self.assertTrue(result['partial'])
        self.assertNotIn('tests_ran', result)
