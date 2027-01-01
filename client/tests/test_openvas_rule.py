"""The one rule on which OpenVAS test may run (``client.openvas_rule.may_run``)."""
import unittest

from client import openvas_left_out, openvas_rule
from client.openvas_rule import may_run

PREFIX = '1.3.6.1.4.1.25623.1.0.'
OID = PREFIX + '1'
REVIEW = ('100489 103601 103401 103762 145288 103582 901215 103858 106017 103976 143506 802302 803006 902772 803792 108305').split()


class MayRunTests(unittest.TestCase):
    def test_scanner_settings_gather_info_and_end_run(self):
        for category in ('1', '2', '3', '10', ' 3 '):
            self.assertTrue(may_run(OID, category), category)

    def test_every_kind_of_attack_is_left_out(self):
        for category in ('4', '5', '6', '7', '8', '9'):  # attack, mixed, destructive, denial, kill host, flood
            self.assertFalse(may_run(OID, category), category)

    def test_a_missing_or_unknown_category_is_left_out(self):
        for category in (None, '', '0', '11', '-1', '3.0', 'ACT_GATHER_INFO'):
            self.assertFalse(may_run(OID, category), category)
        self.assertFalse(may_run('', '3'))
        self.assertFalse(may_run(None, '3'))

    def test_the_tool_check_runs_in_category_0_and_in_no_attack_category(self):
        tool = PREFIX + '810000'
        self.assertEqual(openvas_rule.READ_IN_FULL, {tool})
        self.assertTrue(may_run(tool, '0'))
        self.assertFalse(may_run(tool, '4'))
        self.assertFalse(may_run(tool, None))

    def test_a_test_of_the_list_is_left_out_whatever_its_category(self):
        for oid in openvas_left_out.OIDS:
            self.assertFalse(may_run(oid, '3'), oid)

    def test_the_misses_the_review_named_are_on_the_list(self):
        self.assertEqual([n for n in REVIEW if PREFIX + n not in openvas_left_out.OIDS], [])
        self.assertEqual((len(openvas_left_out.OIDS), len(set(openvas_left_out.OIDS))), (439, 439))

    def test_tests_filed_as_information_gathering_that_act_are_left_out(self):
        """Found by reading every test that runs and sends something itself (2026-12-31)."""
        for number, why in (('146116', 'writes a file'), ('140129', 'signs in'), ('108708', 'PUT for the home page'), ('11033', 'posts a message'),
                            ('10267', 'tries a password on every SSH server'), ('103844', 'tries the default password of Redis'), ('100128', 'runs a command'),
                            ('805039', 'sends the overflow')):
            self.assertFalse(may_run(PREFIX + number, '3'), why)
        for number in ('100259', '105586', '105788', '106845', '108350'):  # each signs in over SSH by itself when 10267 left no answer behind
            self.assertFalse(may_run(PREFIX + number, '3'), number)


if __name__ == '__main__':
    unittest.main()
