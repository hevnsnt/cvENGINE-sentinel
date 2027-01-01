"""Recheck, part 1 (772f6a7): what a default OpenVAS task asks gvmd for. Scripted gvmd, nothing is scanned."""
from client import openvas
from client.tests import test_openvas_gmp as g

FAMILIES = ('Denial of Service', 'Brute force attacks', 'Default Accounts', 'SNMP', 'Web application abuses', 'General')
OPTIONS = '1.3.6.1.4.1.25623.1.0.103697'  # Greenbone's "Options for Brute Force NVTs"


class Recheck(g.GmpTests if hasattr(g, 'GmpTests') else next(v for v in vars(g).values() if isinstance(v, type) and hasattr(v, 'run_scan'))):
    def sent(self, **kw):
        families = ('<get_nvt_families_response status="200" status_text="OK"><families>' + ''.join(f'<family><name>{n}</name></family>' for n in FAMILIES)
                    + '</families></get_nvt_families_response>')
        gvmd = g.ScriptedGvmd(get_nvt_families=families)
        self.run_scan(gvmd, **kw)
        return gvmd

    def test_fa_the_family_with_the_default_snmp_communities_is_left_out(self):
        chosen = {f.findtext('name') for c in self.sent().commands('modify_config') for f in c.findall('family_selection/family')}
        print('FR families', sorted(chosen))
        self.assertNotIn('Default Accounts', chosen)  # control
        self.assertNotIn('SNMP', chosen)

    def test_fa_greenbones_own_switches_for_default_accounts_are_set(self):
        names = [p.findtext('name') for c in self.sent().commands('modify_config') for p in c.findall('preference')]
        print('FR preferences', names)
        self.assertTrue([n for n in names if OPTIONS in (n or '')])

    def test_fa_udp_161_is_not_in_the_port_list(self):
        text = openvas.safe_ranges([(1, 1024)], [(53, 53), (161, 161), (47808, 47808)])
        print('FR ports', text)
        self.assertNotIn('47808', text)  # control
        self.assertNotIn('161', text)


for _name in dir(Recheck):  # only the tests of this file
    if _name.startswith('test_') and not _name.startswith('test_fa_'):
        setattr(Recheck, _name, None)
for _name, _value in list(globals().items()):
    if isinstance(_value, type) and _value is not Recheck and hasattr(_value, 'run_scan'):
        del globals()[_name]
