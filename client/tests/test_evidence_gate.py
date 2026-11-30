"""What an older server is sent of the contract 13 evidence (``client.tools.older_server_evidence``): its result check refuses the extra bucket names
and ``object_key``, so they are left out for it; a server of 13 or later gets them whole."""
import unittest

from client import tools
from cvengine_scanner import flags


def bucket_result():
    return {'buckets': [{'id': 'b1', 'verdict': {'state': 'public', 'objects': [f'k{i}' for i in range(60)], 'truncated': False, 'object_key': 'k3'}}],
            'touched': [], 'refused': []}


def route_result():
    return {'routes': [{'id': 'https://a.example.test/', 'sensitive': {'email': {'count': 1, 'sample': 'jo**@****.io',
                                                                                  'items': [{'value': 'jo@example.test', 'line': 1}]}}}]}


class OlderServerTests(unittest.TestCase):
    def test_an_older_server_gets_twenty_names_and_no_tested_object_or_items(self):
        verdict = tools.older_server_evidence(bucket_result(), 'bucket_check', server=12)['buckets'][0]['verdict']
        self.assertEqual((len(verdict['objects']), verdict['truncated'], 'object_key' in verdict), (flags.OLD_BUCKET_NAMES, True, False))
        row = tools.older_server_evidence(route_result(), 'route_probe', server=12)['routes'][0]['sensitive']['email']
        self.assertEqual(row, {'count': 1, 'sample': 'jo**@****.io'})

    def test_a_current_server_gets_everything(self):
        verdict = tools.older_server_evidence(bucket_result(), 'bucket_check', server=flags.EVIDENCE_SINCE)['buckets'][0]['verdict']
        self.assertEqual((len(verdict['objects']), verdict['object_key']), (60, 'k3'))
        row = tools.older_server_evidence(route_result(), 'route_probe', server=flags.EVIDENCE_SINCE)['routes'][0]['sensitive']['email']
        self.assertIn('items', row)
