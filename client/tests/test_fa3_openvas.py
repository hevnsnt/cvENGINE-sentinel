"""Recheck 3, part 1 (18a9b5c): is every setting read back before a scan starts? Scripted gvmd, nothing is scanned."""
from client import openvas
from client.tests import test_openvas_gmp as g

FAMILIES = ('Denial of Service', 'Brute force attacks', 'Default Accounts', 'SNMP', 'Web application abuses', 'General')
LIST = '<get_nvt_families_response status="200" status_text="OK"><families>' + ''.join(f'<family><name>{n}</name></family>' for n in FAMILIES) + '</families></get_nvt_families_response>'


class ReadBack(g.GmpTestCase):
    def start(self, gvmd, **kw):
        try:
            openvas.run_openvas({g.HOST: 'www.example.test'}, connection_factory=gvmd.connection, **kw)
            why = ''
        except openvas.OpenvasError as exc:
            why = str(exc)
        return bool(gvmd.commands('start_task')), why

    def test_control_it_starts_when_gvmd_does_what_it_is_told(self):
        self.assertEqual(self.start(g.ScriptedGvmd()), (True, ''))

    def test_families_gvmd_kept_stop_the_scan(self):
        """gvmd answers OK to the family selection and still shows Default Accounts, SNMP and Denial of Service as selected."""
        gvmd = g.ScriptedGvmd(get_nvt_families=LIST)
        gvmd.script['get_configs'] = lambda c: g.config_answer(FAMILIES, 'no') if c.get('config_id') else gvmd._configs(c)
        started, why = self.start(gvmd)
        print('FR3 kept families: started', started, '|', why)
        self.assertFalse(started)

    def test_a_kept_test_stops_the_scan(self):
        gvmd = g.ScriptedGvmd()
        gvmd.script['get_nvts'] = lambda c: g.ScriptedGvmd()._nvts(c)  # always the whole family
        started, why = self.start(gvmd)
        print('FR3 kept test: started', started, '|', why)
        self.assertFalse(started)

    def test_a_port_list_of_the_same_name_with_161_stops_the_scan(self):
        gvmd = g.ScriptedGvmd()
        own = openvas.port_list_name()
        gvmd.script['get_port_lists'] = lambda c: (
            '<get_port_lists_response status="200" status_text="OK"><port_list id="p9"><name>' + own + '</name><port_ranges><port_range><start>1</start><end>99</end><type>tcp</type>'
            '</port_range><port_range><start>160</start><end>170</end><type>udp</type></port_range></port_ranges></port_list></get_port_lists_response>')
        started, why = self.start(gvmd)
        print('FR3 old list: started', started, '|', why)
        self.assertFalse(started)

    def test_the_task_uses_the_configuration_and_the_list_that_were_checked(self):
        gvmd = g.ScriptedGvmd()
        self.start(gvmd)
        order = [c.tag for c in gvmd.sent]
        self.assertEqual(gvmd.commands('create_task')[0].find('config').get('id'), 'cfg-1')
        self.assertEqual(gvmd.commands('create_target')[0].find('port_list').get('id'), 'safe-ports')
        self.assertEqual([c for c in order[order.index('create_target'):] if c in ('modify_config', 'create_port_list')], [])
