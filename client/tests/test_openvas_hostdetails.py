"""OpenVAS Host Details: the OS and application CPEs gvmd's detection recorded, read per scanned host (``openvas.host_inventory``)."""
import unittest
import xml.etree.ElementTree as ET

from client import openvas

REPORT = """<get_reports_response><report id="r"><report id="r">
<host><ip>192.0.2.5</ip><start>s</start><end>e</end>
  <detail><name>best_os_cpe</name><value>cpe:/o:canonical:ubuntu_linux:22.04</value></detail>
  <detail><name>best_os_txt</name><value>Ubuntu 22.04</value></detail>
  <detail><name>App</name><value>cpe:/a:apache:http_server:2.4.52</value></detail>
  <detail><name>cpe:/a:apache:http_server:2.4.52</name><value>80/tcp</value></detail>
  <detail><name>cpe:/a:openbsd:openssh:8.9p1</name><value>22/tcp</value></detail>
  <detail><name>App</name><value>not a cpe</value></detail>
  <detail><name>traceroute</name><value>192.0.2.1,192.0.2.5</value></detail>
</host>
<host><ip>192.0.2.6</ip><start>s</start><end>e</end><detail><name>hostname</name><value>x</value></detail></host>
<host><ip>192.0.2.7</ip><start>s</start><end></end><detail><name>App</name><value>cpe:/a:x:y:1</value></detail></host>
<host><ip>192.0.2.8</ip><start>s</start><end>e</end><detail><name>App</name><value>cpe:/a:x:y:1</value></detail></host>
</report></report></get_reports_response>"""


class HostInventoryTests(unittest.TestCase):
    def test_os_and_apps_of_each_finished_scanned_host(self):
        rows = openvas.host_inventory(ET.fromstring(REPORT), {'192.0.2.5', '192.0.2.6', '192.0.2.7'})
        self.assertEqual(rows, [{'address': '192.0.2.5', 'os_cpe': 'cpe:/o:canonical:ubuntu_linux:22.04', 'os': 'Ubuntu 22.04',
                                 'apps': [{'cpe': 'cpe:/a:apache:http_server:2.4.52', 'location': '80/tcp'},
                                          {'cpe': 'cpe:/a:openbsd:openssh:8.9p1', 'location': '22/tcp'}]}])

    def test_nothing_without_a_report(self):
        self.assertEqual(openvas.host_inventory(None), [])

    def test_the_rows_validate_against_the_contract(self):
        from jsonschema import Draft202012Validator
        from cvengine_scanner import contract
        rows = openvas.host_inventory(ET.fromstring(REPORT), None)
        doc = {'outcome': 'done', 'results': [], 'scanned_addresses': ['192.0.2.5'], 'host_details': rows}
        self.assertEqual(list(Draft202012Validator(contract.result_schema('openvas')).iter_errors(doc)), [])
        self.assertEqual([r['address'] for r in rows], ['192.0.2.5', '192.0.2.8'])


if __name__ == '__main__':
    unittest.main()
