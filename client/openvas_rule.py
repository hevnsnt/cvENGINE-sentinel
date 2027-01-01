"""Which OpenVAS test may run: one rule, by the category gvmd reports for the test in the loaded feed, with ``openvas_left_out`` on top.

A test that can attack and was not read in full does not run. The category is asked of gvmd at every scan (``get_nvts`` with ``details``), so a test a later
feed adds is judged like any other. gvmd stores what the scanner's feed declares and sends it as a number (gvmd 26.48.0 ``get_nvt_xml``; the numbers are
openvas-scanner 23.53.1 ``misc/nvt_categories.h``): 0 init, 1 scanner, 2 settings, 3 gather info, 4 attack, 5 mixed attack, 6 destructive attack, 7 denial,
8 kill host, 9 flood, 10 end. gvmd also holds 0 for a test whose category it was never told (``manage_sql_nvts_osp.c`` sets it only when the scanner sends one),
so 0 counts as unknown.
"""
from .openvas_left_out import OIDS

# The only categories that run: scanner, settings, gather info, end. Attack (4), mixed attack (5), destructive attack (6), denial (7), kill host (8), flood (9),
# 0 and everything else, a missing value included, are left out.
RUNNABLE_CATEGORIES = frozenset({'1', '2', '3', '10'})
# Tests of category 0 that were read in full and run all the same. 810000, "Availability of scanner helper tools", only looks for programs on the scanner itself;
# nmap and the tests built on it do not start without what it records.
READ_IN_FULL = frozenset({'1.3.6.1.4.1.25623.1.0.810000'})


def may_run(oid, category, left_out=frozenset(OIDS)):
    """Whether the test ``oid``, for which gvmd reports ``category`` (the text of the ``category`` element, ``None`` when there is none), may run."""
    if not oid or oid in left_out:
        return False
    category = (category or '').strip()
    return category in RUNNABLE_CATEGORIES or (category == '0' and oid in READ_IN_FULL)
