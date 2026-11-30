import json
import os
import unittest

from cvengine_scanner import flags, parsers

FIXTURES = os.path.join(os.path.dirname(__file__), 'fixtures')


def _read(name):
    with open(os.path.join(FIXTURES, name), encoding='utf-8') as handle:
        return handle.read()


class NmapParsingTests(unittest.TestCase):
    def test_parses_the_sample_xml_into_the_typed_shape(self):
        result = parsers.parse_nmap_xml(_read('sample_nmap.xml'))
        self.assertEqual(len(result['hosts']), 2)
        first = result['hosts'][0]
        self.assertEqual(first['ip'], '192.0.2.10')
        self.assertEqual(first['os_guess'], 'Linux 5.X')
        # Only the open port is kept (closed 9999 is dropped), in document order.
        self.assertEqual(len(first['ports']), 2)
        # The six fields of every contract; what else nmap learned (extra info, how the service was found) is kept beside them (NmapFingerprintDetailTests).
        self.assertEqual({k: first['ports'][0][k] for k in ('number', 'protocol', 'state', 'service_name', 'product', 'version')},
                         {'number': 22, 'protocol': 'tcp', 'state': 'open', 'service_name': 'ssh', 'product': 'OpenSSH', 'version': '8.9'})
        self.assertEqual(first['ports'][1]['number'], 80)
        self.assertEqual(first['ports'][1]['product'], 'nginx')
        second = result['hosts'][1]
        self.assertEqual(second['ip'], '198.51.100.20')
        self.assertEqual(second['os_guess'], '')  # no <os> block for this host

    def test_empty_or_malformed_xml_yields_no_hosts_not_a_crash(self):
        self.assertEqual(parsers.parse_nmap_xml(''), {'hosts': []})
        self.assertEqual(parsers.parse_nmap_xml('not xml at all'), {'hosts': []})


class NaabuParsingTests(unittest.TestCase):
    def test_parses_the_sample_output_into_the_typed_shape(self):
        result = parsers.parse_naabu_output(_read('sample_naabu.jsonl'))
        self.assertEqual(result, {'192.0.2.10': [22, 80], '198.51.100.20': [443], '203.0.113.5': [8080]})

    def test_non_json_lines_are_skipped_not_fatal(self):
        text = 'garbage\n{"ip": "192.0.2.1", "port": 80}\nmore garbage {{{\n'
        self.assertEqual(parsers.parse_naabu_output(text), {'192.0.2.1': [80]})

    def test_a_tarpit_address_over_the_cap_is_sent_as_null_not_clipped_or_dropped(self):
        lines = '\n'.join(f'{{"ip": "192.0.2.99", "port": {p}}}' for p in range(1, flags.MAX_OPEN_PER_IP + 10))
        lines += '\n{"ip": "192.0.2.5", "port": 22}'
        self.assertEqual(parsers.parse_naabu_output(lines), {'192.0.2.99': None, '192.0.2.5': [22]})


class NucleiParsingTests(unittest.TestCase):
    def test_parses_the_sample_jsonl_carrying_matcher_name_through(self):
        findings = parsers.parse_nuclei_jsonl(_read('sample_nuclei.jsonl'))
        self.assertEqual(len(findings), 2)
        tech = findings[0]
        self.assertEqual(tech['template_id'], 'tech-detect')
        self.assertEqual(tech['matcher_name'], 'jquery')  # the field this phase adds end to end
        self.assertEqual(tech['host'], 'www.example.test')
        panel = findings[1]
        self.assertEqual(panel['template_id'], 'exposed-panel')
        self.assertEqual(panel['matcher_name'], 'admin-panel')
        self.assertEqual(panel['severity'], 'high')
        self.assertEqual(panel['extracted_results'], ['panel'])
        self.assertEqual(panel['tags'], ['panel', 'exposure'])

    def test_host_of_matches_cveFeed_nuclei_scan_host_of_shape(self):
        self.assertEqual(flags.host_of({'host': 'https://www.example.test/admin'}), 'www.example.test')
        self.assertEqual(flags.host_of({'host': 'www.example.test:8443'}), 'www.example.test')
        self.assertEqual(flags.host_of({'host': 'www.example.test'}), 'www.example.test')

    def test_malformed_lines_are_skipped_or_coerced_never_fatal(self):
        lines = ['[1, 2]', '"a string"', '42', 'null', 'x' * 1_000_000, '{"broken": ',
                 json.dumps({'template-id': 'a', 'info': 'not an object'}),
                 json.dumps({'template-id': 7, 'host': 7, 'ip': '8.8.8.8', 'matched-at': ['x'], 'matcher-name': None,
                             'extracted-results': 'one value', 'info': {'name': 5, 'severity': ['high'], 'tags': 'cve,rce, ,x'}}),
                 json.dumps({'template-id': 'b', 'host': 'http://[::1', 'extracted-results': {'a': 1}, 'info': {'tags': 9}}),
                 json.dumps({'template-id': 'c', 'host': {'nested': True}, 'extracted-results': ['ok', 3, None, ''],
                             'info': {'tags': ['t', 1, None]}})]
        findings = parsers.parse_nuclei_jsonl('\n'.join(lines))
        self.assertEqual([f['template_id'] for f in findings], ['a', '', 'b', 'c'])
        self.assertEqual(findings[0]['name'], '')
        self.assertEqual(findings[0]['severity'], 'unknown')
        second = findings[1]
        self.assertEqual((second['host'], second['matched_at'], second['matcher_name'], second['name'], second['severity']),
                         ('8.8.8.8', '', '', '', 'unknown'))
        self.assertEqual(second['extracted_results'], ['one value'])
        self.assertEqual(second['tags'], ['cve', 'rce', 'x'])
        self.assertEqual((findings[2]['host'], findings[2]['extracted_results'], findings[2]['tags']), ('', [], []))
        self.assertEqual((findings[3]['host'], findings[3]['extracted_results'], findings[3]['tags']), ('', ['ok'], ['t']))

    def test_the_number_of_findings_is_capped(self):
        small = {'template-id': 't', 'host': 'www.example.test', 'info': {'name': 'n', 'severity': 'low'}}
        findings = parsers.parse_nuclei_jsonl('\n'.join([json.dumps(small)] * (parsers.MAX_FINDINGS + 5)))
        self.assertEqual(len(findings), parsers.MAX_FINDINGS)

    def test_findings_and_their_fields_are_capped(self):
        row = {'template-id': 't' * 1000, 'host': 'www.example.test', 'matched-at': 'm' * 5000, 'matcher-name': 'n' * 1000,
               'extracted-results': ['e' * 1000] * 50,
               'info': {'name': 'x' * 5000, 'severity': 's' * 100, 'description': 'd' * 10000, 'tags': [f'tag{i}' for i in range(50)]}}
        findings = parsers.parse_nuclei_jsonl('\n'.join([json.dumps(row)] * 3))
        first = findings[0]
        self.assertEqual(len(first['description']), 4000)
        self.assertEqual(len(first['matched_at']), 500)
        self.assertEqual(len(first['name']), 500)
        self.assertEqual(len(first['template_id']), 200)
        self.assertEqual(len(first['severity']), 20)
        self.assertEqual(len(first['tags']), 20)
        self.assertEqual(len(first['extracted_results']), 20)
        self.assertEqual({len(e) for e in first['extracted_results']}, {500})



class NucleiEvidenceTests(unittest.TestCase):
    """Review M2: a finding keeps what identifies and explains it (its CVE ids, CVSS score, references, remediation, and the request and the
    response that matched), bounded and with credentials redacted. A signed-in run keeps no request or response at all."""

    CVE_LINE = {'template-id': 'CVE-2021-41773', 'host': 'https://www.example.test', 'type': 'HTTP', 'matched-at': 'https://www.example.test/cgi-bin/x',
                'matcher-status': True, 'matcher-name': 'path-traversal',
                'request': 'GET /cgi-bin/x HTTP/1.1\nHost: www.example.test\nAuthorization: Basic dXNlcjpwYXNz\nCookie: session=abc\nX-Api-Key: k1\n',
                'response': 'HTTP/1.1 200 OK\nSet-Cookie: sid=zzz\n\nroot:x:0:0:root\nAuthorization: Bearer tok123\n',
                'info': {'name': 'Apache path traversal', 'severity': 'critical', 'description': 'd', 'remediation': 'Upgrade Apache.',
                         'reference': ['https://nvd.example.test/CVE-2021-41773', 'https://advisory.example.test/1'],
                         'classification': {'cve-id': ['cve-2021-41773'], 'cvss-score': 7.5}, 'tags': ['cve', 'apache']}}

    def test_a_cve_hit_keeps_its_cve_ids_score_references_and_remediation(self):
        (finding,) = parsers.parse_nuclei_jsonl(json.dumps(self.CVE_LINE))
        self.assertEqual(finding['cve_ids'], ['CVE-2021-41773'])
        self.assertEqual(finding['cvss_score'], 7.5)
        self.assertEqual(finding['references'], ['https://nvd.example.test/CVE-2021-41773', 'https://advisory.example.test/1'])
        self.assertEqual(finding['remediation'], 'Upgrade Apache.')
        self.assertEqual(finding['type'], 'http')

    def test_the_request_and_the_response_are_kept_with_credentials_redacted(self):
        (finding,) = parsers.parse_nuclei_jsonl(json.dumps(self.CVE_LINE))
        self.assertIn('GET /cgi-bin/x HTTP/1.1', finding['request'])
        self.assertIn('Authorization: [REDACTED]', finding['request'])
        self.assertIn('Cookie: [REDACTED]', finding['request'])
        self.assertIn('X-Api-Key: [REDACTED]', finding['request'])
        self.assertIn('Set-Cookie: [REDACTED]', finding['response'])
        self.assertIn('Authorization: [REDACTED]', finding['response'])
        self.assertIn('root:x:0:0:root', finding['response'])  # the evidence itself stays
        for secret in ('dXNlcjpwYXNz', 'session=abc', 'k1', 'sid=zzz', 'tok123'):
            self.assertNotIn(secret, finding['request'] + finding['response'])

    def test_bare_bearer_and_basic_tokens_are_redacted_wherever_they_sit(self):
        row = dict(self.CVE_LINE, request='GET / HTTP/1.1\nX-Custom: Bearer abc.def.ghi\n', response='Note: Basic cGFzczp3b3Jk here')
        (finding,) = parsers.parse_nuclei_jsonl(json.dumps(row))
        self.assertNotIn('abc.def.ghi', finding['request'])
        self.assertNotIn('cGFzczp3b3Jk', finding['response'])

    def test_the_evidence_is_clipped_to_the_servers_limit(self):
        row = dict(self.CVE_LINE, request='A' * 9000, response='B' * 9000)
        (finding,) = parsers.parse_nuclei_jsonl(json.dumps(row))
        self.assertEqual((len(finding['request']), len(finding['response'])), (4096, 4096))

    def test_a_signed_in_run_keeps_no_request_or_response(self):
        (finding,) = parsers.parse_nuclei_jsonl(json.dumps(self.CVE_LINE), evidence=False)
        self.assertNotIn('request', finding)
        self.assertNotIn('response', finding)
        self.assertEqual(finding['cve_ids'], ['CVE-2021-41773'])

    def test_malformed_classification_is_read_as_absent(self):
        row = {'template-id': 't', 'host': 'www.example.test', 'info': {'classification': {'cve-id': ['not-a-cve', 7], 'cvss-score': 'high'},
                                                                       'reference': 'https://example.test/one'}}
        (finding,) = parsers.parse_nuclei_jsonl(json.dumps(row))
        self.assertNotIn('cve_ids', finding)
        self.assertNotIn('cvss_score', finding)
        self.assertEqual(finding['references'], ['https://example.test/one'])
        self.assertNotIn('remediation', finding)
        self.assertNotIn('request', finding)


class NucleiKeptFieldsTests(unittest.TestCase):
    """Audit N1 and N3: a finding keeps the out-of-band proof (the callback the target made to the interactsh server), the one-line reproduction
    (credentials redacted), the address and port nuclei reached, the CWE ids, the CVSS vector and the template's verified flag."""

    TOKEN = 'zq' + 'x7c9v2b4n6'
    LINE = {'template-id': 'CVE-2021-44228', 'host': 'https://app.example.test', 'ip': '203.0.113.7', 'port': '8443', 'type': 'http',
            'matched-at': 'https://app.example.test:8443/api',
            'curl-command': "curl -X 'GET' -H 'Authorization: Bearer " + 'zq' + "x7c9v2b4n6' -H 'Accept: */*' -b 'sid=" + 'zq' + "x7c9v2b4n6' "
                            "-H 'User-Agent: x' 'https://app.example.test:8443/api'",
            'interaction': {'protocol': 'dns', 'unique-id': 'cn1abc', 'full-id': 'x.cn1abc', 'q-type': 'A', 'raw-request': ';; QUESTION\ncn1abc.oast.pro. IN A',
                            'raw-response': ';; ANSWER', 'remote-address': '198.51.100.9', 'timestamp': '2026-11-30T10:00:00Z', 'extra': 'dropped'},
            'info': {'name': 'Log4Shell', 'severity': 'critical', 'metadata': {'verified': True, 'max-request': 1},
                     'classification': {'cve-id': ['CVE-2021-44228'], 'cwe-id': ['cwe-917', 'cwe-502', 'nope'], 'cvss-score': 10,
                                        'cvss-metrics': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'}}}

    def test_the_fields_are_kept(self):
        (finding,) = parsers.parse_nuclei_jsonl(json.dumps(self.LINE))
        self.assertEqual(finding['cwe_ids'], ['CWE-502', 'CWE-917'])
        self.assertEqual(finding['cvss_metrics'], 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')
        self.assertIs(finding['verified'], True)
        self.assertEqual((finding['ip'], finding['port']), ('203.0.113.7', 8443))
        self.assertEqual(finding['interaction'], {'protocol': 'dns', 'unique_id': 'cn1abc', 'full_id': 'x.cn1abc', 'q_type': 'A',
                                                  'remote_address': '198.51.100.9', 'timestamp': '2026-11-30T10:00:00Z',
                                                  'raw_request': ';; QUESTION\ncn1abc.oast.pro. IN A', 'raw_response': ';; ANSWER'})

    def test_the_curl_command_keeps_the_request_and_loses_the_credentials(self):
        (finding,) = parsers.parse_nuclei_jsonl(json.dumps(self.LINE))
        curl = finding['curl_command']
        self.assertNotIn(self.TOKEN, curl)
        self.assertIn("-H 'Accept: */*'", curl)
        self.assertIn("-H 'User-Agent: x'", curl)
        self.assertIn("'https://app.example.test:8443/api'", curl)
        self.assertIn('Authorization: [REDACTED]', curl)

    def test_a_signed_in_run_keeps_no_curl_command(self):
        (finding,) = parsers.parse_nuclei_jsonl(json.dumps(self.LINE), evidence=False)
        self.assertNotIn('curl_command', finding)
        self.assertIn('interaction', finding)  # the callback came from the target, not from the run's sign-in

    def test_odd_values_are_read_as_absent(self):
        line = dict(self.LINE, ip='not-an-ip', port='70000', interaction={'unique-id': 'x'},
                    info={'name': 'n', 'metadata': {'verified': 'yes'}, 'classification': {'cwe-id': 'CWE-x', 'cvss-metrics': 'AV:N; rm -rf'}})
        (finding,) = parsers.parse_nuclei_jsonl(json.dumps(line))
        for key in ('ip', 'port', 'interaction', 'verified', 'cwe_ids', 'cvss_metrics'):
            self.assertNotIn(key, finding)
        self.assertIs(parsers.parse_nuclei_jsonl(json.dumps(dict(self.LINE, info={'metadata': {'verified': False}})))[0]['verified'], False)

    def test_the_callback_text_is_clipped_and_redacted(self):
        line = dict(self.LINE, interaction={'protocol': 'http', 'raw-request': 'GET / HTTP/1.1\nCookie: s=' + self.TOKEN + '\n' + 'A' * 5000})
        (finding,) = parsers.parse_nuclei_jsonl(json.dumps(line))
        self.assertEqual(len(finding['interaction']['raw_request']) <= parsers.INTERACTION_LIMIT + 20, True)
        self.assertNotIn(self.TOKEN, finding['interaction']['raw_request'])


class StrictNmapTests(unittest.TestCase):
    """The scan runner's strict reading: an nmap that died part way is an error, never "no hosts, nothing open"."""

    def test_a_missing_unreadable_or_unfinished_report_is_refused(self):
        for report in ('', 'not xml', '<other/>', '<nmaprun><host/></nmaprun>', '<nmaprun><runstats><finished exit="error"/></runstats></nmaprun>'):
            with self.subTest(report=report), self.assertRaises(parsers.ToolOutputError):
                parsers.parse_nmap_xml(report, strict=True)

    def test_a_finished_report_is_read(self):
        self.assertEqual(parsers.parse_nmap_xml('<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>', strict=True), {'hosts': []})


class DiscoverParsingTests(unittest.TestCase):
    def test_only_up_hosts_with_an_ipv4_address_are_reported(self):
        self.assertEqual(parsers.parse_discover_xml(_read('sample_discover.xml'))['hosts'],
                         [{'ip': '10.20.0.5', 'hostnames': ['files.corp']}, {'ip': '10.20.0.9', 'hostnames': []}])
        self.assertEqual(parsers.parse_discover_xml('not xml'), {'hosts': []})
        self.assertEqual(parsers.parse_discover_xml(''), {'hosts': []})

    def test_the_number_of_hosts_is_capped(self):
        rows = ''.join(f'<host><status state="up"/><address addr="10.0.{i // 250}.{i % 250 + 1}" addrtype="ipv4"/></host>'
                       for i in range(flags.MAX_DISCOVER_HOSTS + 20))
        self.assertEqual(len(parsers.parse_discover_xml(f'<nmaprun>{rows}</nmaprun>')['hosts']), flags.MAX_DISCOVER_HOSTS)


class TestsslParsingTests(unittest.TestCase):
    ITEMS = [{'id': 'SSLv3', 'severity': 'OK', 'finding': 'not offered'}, {'id': 'cert_notAfter', 'severity': 'LOW', 'finding': '2030-01-01'}]

    def test_a_flat_report_keeps_the_items_that_have_an_id(self):
        self.assertEqual(parsers.parse_testssl_report(self.ITEMS + [{'severity': 'OK'}, 'junk', 7]), self.ITEMS)

    def test_a_grouped_report_is_flattened(self):
        grouped = {'scanResult': [{'protocols': [self.ITEMS[0]], 'serverDefaults': [self.ITEMS[1]], 'ignored': 'text'}, 'junk']}
        self.assertEqual(parsers.parse_testssl_report(grouped), self.ITEMS)

    def test_anything_else_is_empty(self):
        for raw in (None, 'text', 3, {}, {'scanResult': None}):
            with self.subTest(raw=raw):
                self.assertEqual(parsers.parse_testssl_report(raw), [])


class WafParsingTests(unittest.TestCase):
    @staticmethod
    def report(*rows):
        return json.dumps(list(rows))

    def test_products_are_named_without_version_or_confidence(self):
        text = self.report({'detected': True, 'firewall': 'FortiWeb', 'manufacturer': 'Fortinet', 'url': 'https://www.example.test/', 'trigger_url': None},
                           {'detected': True, 'firewall': ' fortiweb ', 'manufacturer': 'Fortinet'},
                           {'detected': True, 'firewall': 'Generic', 'manufacturer': 'Unknown'},
                           {'detected': True, 'firewall': 'ExampleShield', 'manufacturer': ''},
                           {'detected': False, 'firewall': 'None', 'manufacturer': 'None'})
        self.assertEqual(parsers.parse_waf_output(text),
                         {'products': [{'name': 'FortiWeb', 'manufacturer': 'Fortinet'}, {'name': 'ExampleShield'}], 'generic': False})

    def test_something_blocking_with_no_known_product_is_generic(self):
        self.assertEqual(parsers.parse_waf_output(self.report({'detected': True, 'firewall': 'Generic', 'manufacturer': 'Unknown'})),
                         {'products': [], 'generic': True})
        self.assertEqual(parsers.parse_waf_output(self.report({'detected': False, 'firewall': 'None'})), {'products': [], 'generic': False})

    def test_names_and_the_list_are_capped(self):
        rows = [{'detected': True, 'firewall': f'{i:02}' + 'n' * 150, 'manufacturer': 'm' * 150} for i in range(30)]
        products = parsers.parse_waf_output(self.report(*rows))['products']
        self.assertEqual(len(products), flags.MAX_WAF_PRODUCTS)
        self.assertEqual({len(p['name']) for p in products}, {flags.WAF_NAME_LEN})
        self.assertEqual({len(p['manufacturer']) for p in products}, {flags.WAF_NAME_LEN})

    def test_odd_rows_and_junk_name_nothing(self):
        for text in ('', 'not json', '{}', '"x"', '[1, "a", null, []]', '[{"detected": true}]'):
            with self.subTest(text=text):
                self.assertEqual(parsers.parse_waf_output(text)['products'], [])

    def test_a_report_with_nothing_in_it_is_an_error_when_strict(self):
        """wafw00f writes ``[]`` for a site that never answered: not "no WAF"."""
        for text in ('', '[]', 'not json', '{}', '[1, "a"]'):
            with self.subTest(text=text), self.assertRaises(parsers.ToolOutputError):
                parsers.parse_waf_output(text, strict=True)
        self.assertEqual(parsers.parse_waf_output(self.report({'detected': False, 'firewall': 'None'}), strict=True), {'products': [], 'generic': False})

    def test_the_flags_follow_the_runs_timeout(self):
        self.assertEqual(flags.wafw00f_flags(60), ['-a', '-r', '-T', '15', '--no-colors', '-f', 'json'])
        self.assertEqual(flags.wafw00f_flags(10)[flags.wafw00f_flags(10).index('-T') + 1], '10')


class FlagsTests(unittest.TestCase):
    def test_nuclei_never_runs_denial_of_service_templates(self):
        self.assertIn('dos', flags.NUCLEI_FLAGS[flags.NUCLEI_FLAGS.index('-etags') + 1].split(','))  # with the credential tags: ``flags.NUCLEI_CREDENTIAL_TAGS``

    def test_every_flag_list_is_plain_strings(self):
        for name in ('NMAP_FAST_FLAGS', 'NAABU_FLAGS', 'NUCLEI_FLAGS', 'TESTSSL_FLAGS', 'WPSCAN_ARGS', 'WPSCAN_THOROUGH_ARGS', 'DISCOVER_FLAGS'):
            with self.subTest(name=name):
                self.assertTrue(all(isinstance(item, str) for item in getattr(flags, name)))

    def test_the_thorough_wordpress_pass_asks_for_everything_and_its_limit_is_held_to_the_contract(self):
        args = flags.WPSCAN_THOROUGH_ARGS
        self.assertEqual((args[args.index('--plugins-detection') + 1], args[args.index('--themes-detection') + 1]), ('mixed', 'mixed'))
        self.assertEqual(args[args.index('--enumerate') + 1], 'ap,at,tt')
        quick = flags.WPSCAN_ARGS  # the quick pass: vulnerable slugs only (vp, vt), in mixed mode, never every plugin
        self.assertEqual((quick[quick.index('--plugins-detection') + 1], quick[quick.index('--themes-detection') + 1]), ('mixed', 'mixed'))
        self.assertNotIn('ap', quick[quick.index('--enumerate') + 1].split(','))
        for given, want in ((7200, 7200), (1, 600), (10 ** 9, 86400), (None, 43200), (True, 43200), ('7200', 43200), (7200.5, 43200)):
            self.assertEqual(flags.thorough_timeout(given), want, given)

    def test_the_udp_sweep_is_the_curated_list(self):
        self.assertTrue(all(0 < port < 65536 for port in flags.UDP_PORTS))
        self.assertEqual(len(set(flags.UDP_PORTS)), len(flags.UDP_PORTS))
        self.assertIn('snmp-info', flags.UDP_NSE_SCRIPTS)

    def test_host_of_reads_urls_ports_and_bare_hosts(self):
        self.assertEqual(flags.host_of({'host': 'http://[::1'}), '')
        self.assertEqual(flags.host_of({'ip': '192.0.2.1'}), '192.0.2.1')
        self.assertEqual(flags.host_of({}), '')



class NmapTimedOutHostTests(unittest.TestCase):
    """Review H3: nmap marks a host it gave up on with timedout="true". That flag is kept, so the host is never read as clean."""

    def test_a_timed_out_host_is_flagged_and_a_finished_one_is_not(self):
        xml = ('<nmaprun><host timedout="true"><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/></host>'
               '<host><status state="up"/><address addr="198.51.100.20" addrtype="ipv4"/></host>'
               '<runstats><finished exit="success"/></runstats></nmaprun>')
        hosts = {h['ip']: h for h in parsers.parse_nmap_xml(xml, strict=True)['hosts']}
        self.assertIs(hosts['192.0.2.10'].get('timed_out'), True)
        self.assertNotIn('timed_out', hosts['198.51.100.20'])
        self.assertEqual(hosts['192.0.2.10']['ports'], [])


if __name__ == '__main__':
    unittest.main()


ToolOutputError, parse_discover_xml = parsers.ToolOutputError, parsers.parse_discover_xml


class DiscoverStrictTests(unittest.TestCase):
    """A discovery sweep that died is an error, never "no host is up" (review L3)."""

    def test_an_empty_unparseable_or_unfinished_report_is_an_error_in_strict_mode(self):
        for text in ('', '   ', '<nmaprun><host><status state="up"/><address addr="10.20.0.9" addrtype="ipv4"/></host>', '<nmaprun></nmaprun>',
                     '<other><runstats><finished exit="success"/></runstats></other>'):
            with self.subTest(text=text[:30]):
                with self.assertRaises(ToolOutputError):
                    parse_discover_xml(text, strict=True)

    def test_a_finished_report_with_no_host_up_is_a_real_empty_answer(self):
        out = parse_discover_xml('<nmaprun><runstats><finished exit="success"/><hosts up="0" down="256" total="256"/></runstats></nmaprun>', strict=True)
        self.assertEqual(out, {'hosts': []})

    def test_the_lenient_mode_is_as_before(self):
        self.assertEqual(parse_discover_xml('<nmaprun'), {'hosts': []})
        self.assertEqual(parse_discover_xml(''), {'hosts': []})



class NmapFingerprintDetailTests(unittest.TestCase):
    """TL-1: the fingerprint pass keeps what nmap learned (banner, extra info, CPEs, TLS, the certificate, the NSE output, the OS detail, the ports
    it scanned) instead of the six thin fields, so the server can store them. Every text comes from a scanned host and is clipped and cleaned."""

    @classmethod
    def setUpClass(cls):
        cls.result = parsers.parse_nmap_xml(_read('nmap_fingerprint.xml'), strict=True)
        cls.hosts = {h['ip']: h for h in cls.result['hosts']}
        cls.ports = {p['number']: p for p in cls.hosts['192.0.2.11']['ports']}

    def test_port_443_is_not_plain_http_it_is_wrapped_in_tls(self):
        https = self.ports[443]
        self.assertEqual((https['service_name'], https['tunnel']), ('http', 'ssl'))
        self.assertNotIn('tunnel', self.ports[80])  # the plain http port on the same host stays plain

    def test_an_ftp_server_that_offers_tls_differs_from_a_plain_one(self):
        self.assertEqual(self.ports[21]['tls']['subject'], 'commonName=ftp.example.test/organizationName=Example')  # AUTH TLS answered: the certificate
        self.assertNotIn('tls', self.ports[2121])
        self.assertNotIn('ssl-cert', self.ports[2121].get('scripts', {}))

    def test_banner_extra_info_cpes_method_and_os_type_are_kept(self):
        ssh = self.ports[22]
        self.assertEqual(ssh['banner'], 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5')
        self.assertEqual((ssh['service_extra'], ssh['method'], ssh['ostype'], ssh['confidence']), ('Ubuntu Linux; protocol 2.0', 'probed', 'Linux', '10'))
        self.assertEqual(ssh['cpes'], ['cpe:/a:openbsd:openssh:9.6p1', 'cpe:/o:linux:linux_kernel'])
        self.assertEqual(ssh['cpe'], 'cpe:/a:openbsd:openssh:9.6p1')
        self.assertIn('ssh-hostkey', ssh['scripts'])

    def test_the_certificate_summary_has_names_validity_and_fingerprint(self):
        tls = self.ports[443]['tls']
        self.assertEqual(tls['sans'], ['DNS:web.example.test', 'DNS:www.example.test'])
        self.assertEqual((tls['issuer'], tls['not_before'], tls['not_after']), ('commonName=Example Test CA', '2026-01-01T00:00:00', '2027-01-01T00:00:00'))
        self.assertEqual(tls['fingerprint_sha1'], 'fedcba9876543210fedcba9876543210fedcba98')
        self.assertEqual(tls['fingerprint_md5'], 'fedcba9876543210fedcba9876543210')

    def test_a_script_a_version_scan_ran_on_its_own_is_kept_apart_as_text(self):
        # never among the reviewed scripts; its text (no request of ours) is what the server reads for a version (vmware-version and the like)
        self.assertEqual(self.ports[443]['version_scripts'], {'smuggled-version-script': 'rpcinfo output nobody reviewed'})
        self.assertNotIn('version_scripts', self.ports[80])
        xml = ('<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="902"><state state="open"/>'
               '<service name="vmware-auth" method="probed"/>'
               + ''.join(f'<script id="v{i}-version" output="{"y" * 900}"/>' for i in range(9)) + '<script id="big-version" output="' + 'z' * 3000 + '"/>'  +
               '</port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>')
        out = parsers.parse_nmap_xml(xml, strict=True)
        kept = out['hosts'][0]['ports'][0]['version_scripts']
        self.assertEqual(len(kept), parsers.MAX_VERSION_SCRIPTS)
        self.assertTrue(all(len(v) <= parsers.VERSION_SCRIPT_CAP for v in kept.values()))
        self.assertLessEqual(sum(map(len, kept.values())), parsers.VERSION_SCRIPT_TOTAL)
        self.assertEqual({c['what'] for c in out['cuts']} >= {'version_scripts'}, True)  # the ninth and tenth are counted, never silent
        one = parsers.parse_nmap_xml(xml.replace('v0-version', 'zz').replace('v1-version" output="' + 'y' * 900, 'big2" output="' + 'q' * 2500), strict=True)
        self.assertEqual(len(one['hosts'][0]['ports'][0]['version_scripts']['big2']), parsers.VERSION_SCRIPT_CAP)
        self.assertIn('version_script_output', {c['what'] for c in one['cuts']})

    def test_a_service_fingerprint_is_kept_to_4096_characters_and_a_banner_script_to_1024(self):
        fp = 'SF-Port8088-TCP:V=7.94SVN%I=7%r(GetRequest,1000,&quot;HTTP/1\\.0\\x20200\\x20OK\\r\\n' + 'Server:\\x20nginx' * 400 + '&quot;)'
        xml = ('<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports>'
               f'<port protocol="tcp" portid="8088"><state state="open"/><service name="unknown" servicefp="{fp}"/></port>'
               '<port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/><script id="banner" output="' + '2' * 3000 + '"/></port>'
               '</ports></host><runstats><finished exit="success"/></runstats></nmaprun>')
        ports = {p['number']: p for p in parsers.parse_nmap_xml(xml, strict=True)['hosts'][0]['ports']}
        self.assertEqual(len(ports[8088]['banner']), parsers.SERVICEFP_CAP)
        self.assertTrue(ports[8088]['banner'].startswith('SF-Port8088-TCP'))
        self.assertEqual(len(ports[21]['banner']), parsers.BANNER_CAP)

    def test_only_reviewed_scripts_are_kept_and_the_port_text_is_bounded(self):
        scripts = self.ports[443]['scripts']
        self.assertEqual(sorted(scripts), ['http-title', 'ssl-cert'])  # the script a version scan smuggled in is not one the server stores
        big = ('<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/>'
               + ''.join(f'<script id="{sid}" output="{"x" * 5000}"/>' for sid in ('banner', 'http-headers', 'http-title', 'http-server-header', 'http-generator')) +
               '</port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>')
        out = parsers.parse_nmap_xml(big, strict=True)
        port = out['hosts'][0]['ports'][0]
        self.assertTrue(all(len(v) <= 4000 for v in port['scripts'].values()))
        self.assertLessEqual(sum(len(v) for v in port['scripts'].values()), 16000)
        self.assertLessEqual(len(port['banner']), 1024)
        chars = [c for c in out['cuts'] if c['what'] == 'script_output']
        self.assertEqual(len(chars), 1)
        self.assertEqual(chars[0]['kind'], 'chars')
        self.assertEqual(chars[0]['dropped'], 5 * 5000 - sum(len(v) for v in port['scripts'].values()))

    def test_hostile_text_loses_its_control_characters_and_is_never_interpreted(self):
        xml = ('<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="25"><state state="open"/>'
               '<service name="smtp" product="Evil&#x7f;MTA" version="1&#x85;.0" extrainfo="a&#x9b;b"/>'
               '<script id="banner" output="220 hi&#x7f;there&#xa;line two&#x9;tab"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>')
        port = parsers.parse_nmap_xml(xml, strict=True)['hosts'][0]['ports'][0]
        self.assertEqual((port['product'], port['version'], port['service_extra']), ('EvilMTA', '1.0', 'ab'))
        self.assertEqual(port['banner'], '220 hithere\nline two\ttab')

    def test_the_os_detail_the_closed_port_and_the_scanned_set_are_kept_per_host(self):
        host = self.hosts['192.0.2.11']
        self.assertEqual(host['os_guess'], 'Linux 5.15 - 6.1')
        self.assertEqual(host['os_accuracy'], 97)
        self.assertEqual([m['name'] for m in host['os_matches']], ['Linux 5.15 - 6.1', 'Linux 4.15'])
        self.assertEqual(host['os_matches'][0]['cpe'], 'cpe:/o:linux:linux_kernel:5')
        self.assertEqual(host['closed_tcp'], 1)  # path_probe's candidate: the closed port OS detection used
        self.assertEqual(host['status'], 'up')
        self.assertEqual(host['extraports'], ['closed'])  # the host answered with resets: what it did not list is closed
        self.assertIn('smb-os-discovery', host['hostscripts'])
        ranges = host['scanned_ranges']
        self.assertEqual(ranges[:3], [[21, 23], [25, 25], [53, 53]])
        self.assertTrue(any(lo <= 443 <= hi for lo, hi in ranges))
        self.assertFalse(any(lo <= 24 <= hi for lo, hi in ranges))

    def test_a_host_nmap_gave_up_on_is_named_as_a_time_cut(self):
        self.assertTrue(self.hosts['192.0.2.12']['timed_out'])
        cut = [c for c in self.result['cuts'] if c['what'] == 'host_timeout']
        self.assertEqual(cut, [{'what': 'host_timeout', 'kind': 'time', 'limit': 480, 'target': '192.0.2.12'}])

    def test_ports_over_the_cap_are_counted_not_dropped_silently(self):
        rows = ''.join(f'<port protocol="tcp" portid="{n}"><state state="open"/><service name="x"/></port>' for n in range(1, 506))
        xml = f'<nmaprun><host><address addr="192.0.2.5" addrtype="ipv4"/><ports>{rows}</ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
        out = parsers.parse_nmap_xml(xml, strict=True)
        self.assertEqual(len(out['hosts'][0]['ports']), 500)
        self.assertEqual(out['cuts'], [{'what': 'ports', 'kind': 'items', 'limit': 500, 'dropped': 5, 'target': '192.0.2.5'}])

    def test_a_report_with_nothing_cut_has_no_cuts_and_the_result_validates(self):
        self.assertNotIn('cuts', parsers.parse_nmap_xml(_read('sample_nmap.xml')))
        from jsonschema import Draft202012Validator
        from cvengine_scanner import contract
        errors = list(Draft202012Validator(contract.result_schema('nmap')).iter_errors({'outcome': 'done', **self.result}))
        self.assertEqual(errors, [])


class NetworkDetectionLineTests(unittest.TestCase):
    """The lines the network detection templates print (``fixtures/nuclei/network_detection.jsonl``: openssh, dropbear, redis, rdp, mssql, vnc, mongodb,
    rabbitmq, activemq, proftpd, exim, rsyncd, jdwp) come back with what the server reads a product and a version from."""

    def test_each_line_keeps_its_template_port_matcher_and_extracted_values(self):
        import json
        from pathlib import Path
        text = (Path(__file__).resolve().parent.parent / 'fixtures' / 'nuclei' / 'network_detection.jsonl').read_text(encoding='utf-8')
        found = {f['template_id']: f for f in parsers.parse_nuclei_jsonl(text)}
        self.assertEqual(len(found), len([line for line in text.splitlines() if line.strip()]))
        for row in map(json.loads, text.splitlines()):
            got = found[row['template-id']]
            with self.subTest(template=row['template-id']):
                self.assertEqual(got['host'], 'svc.example.com')
                self.assertEqual(got['matched_at'], row['matched-at'])
                self.assertEqual(got['extracted_results'], row.get('extracted-results') or [])
                self.assertEqual(got['matcher_name'], row.get('matcher-name') or '')
                self.assertEqual(got['type'], row['type'])
                self.assertEqual(got['severity'], 'info')
        self.assertEqual(found['openssh-detect']['extracted_results'], ['SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6'])
        self.assertEqual(found['rdp-detection']['matcher_name'], 'win2016')
        self.assertEqual(found['mssql-detect']['type'], 'javascript')
        self.assertEqual(found['redis-detect']['name'], 'Redis Service - Detect')
