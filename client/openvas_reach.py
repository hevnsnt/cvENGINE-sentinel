"""Which OpenVAS tests answered: what the server may read from a test that reported nothing.

cvENGINE closes an OpenVAS finding when a complete scan does not report it any more. That is right only when the test that found it ran, and could still speak: many
tests start only when a detection named the product first, and a detection that is left out names nothing. The server keeps no list of its own. Its task names
the tests of the findings it holds on these hosts (``known_tests``), and the result says which of them answered (``tests_ran``, and ``tests_ran_without_snmp`` for a
test that ran but may have known the product only from SNMP, which was not asked in full) and why the others did not (``tests_silent``). A test that is not in the
first two proves nothing, and its finding stays open.

gvmd does not say on which test another one depends, so the lists (``openvas_reach_lists``) are worked out from Greenbone's public community feed by cause: what a
test needs, who writes that, and whether one of those belongs to a part that is off (``scripts/openvas_reach_lists.py``, which also says what it cannot see). A
test changed after the day of that feed is not claimed: nobody looked at what it needs now.

SNMP counts as asked only when the owner allowed logins as well. With ``CVENGINE_SNMP_PUBLIC`` alone Greenbone's option "Disable brute force checks" stays set, the
test with the list of default community names does not start, and only the name "public" is tried: a device with another name from that list is silent.
"""
from . import openvas_left_out, openvas_reach_lists

OID_PREFIX = openvas_left_out.OID_PREFIX
_FEED = openvas_reach_lists.FEED
MADE = f'{_FEED[:4]}-{_FEED[4:6]}-{_FEED[6:8]}T{_FEED[8:10]}:{_FEED[10:12]}:00Z'  # the version of the feed the lists were made from, as gvmd writes a time

# The families that hold the detections others rely on. The category rule leaves none of their tests out today, only ``openvas_left_out`` does. When a later feed
# changes that, the lists below no longer tell everything, and nothing is claimed.
DETECTION_FAMILIES = frozenset({'Product detection', 'Service detection'})
# The tests of other families that others rely on, for the same purpose.
RELIED_ON = frozenset(OID_PREFIX + n for n in (
    '10394 10400 10401 10662 10677 10678 10870 12288 14259 14726 90022 100509 103118 103591 103692 105531 105782 108205 108474 108765 117537 810000 900012 '
    '900239').split())


def _oids(numbers):
    return frozenset(OID_PREFIX + n for n in numbers.split())


CUT_OFF = _oids(openvas_reach_lists.NEEDS_ATTACKS)  # need what a left-out test or one of an attack category writes, or stop at the options against known passwords
NEEDS_CONTROLLERS = _oids(openvas_reach_lists.NEEDS_CONTROLLERS)  # need a product that is read on a port of an industrial or building controller
ONLY_THROUGH_SNMP = _oids(openvas_reach_lists.ONLY_THROUGH_SNMP)  # need a product that nothing but SNMP names
THROUGH_SNMP = _oids(openvas_reach_lists.THROUGH_SNMP)  # need a product that SNMP is one of the ways to read
NEEDS_WINDOWS = _oids(openvas_reach_lists.NEEDS_WINDOWS)  # start only on a host something recognized as Windows, which may have been SNMP
UNSEEN = _oids(openvas_reach_lists.UNSEEN)  # need something no test of the feed seems to write: what they depend on is not known

RAN, WITHOUT_SNMP, SILENT = 'tests_ran', 'tests_ran_without_snmp', 'tests_silent'  # the keys of the result
# Why a test is silent, as the result says it. A switch of the server brings back the first three; none brings back the others.
ATTACKS, CONTROLLERS, SNMP = 'attacks', 'controllers', 'snmp'
CHANGED, GONE, NEVER, NO_SYSTEM, UNKNOWN = 'changed', 'gone', 'never', 'no_system', 'unknown'
SKIPPED_CATEGORIES = frozenset('6789')  # destructive, denial, kill host, flood: ``safe_checks`` keeps them from running whatever the owner allows


def table_fits(family, left_out):
    """Whether the lists still tell everything when the tests ``left_out`` of ``family`` do not run: no detection is among them that was not left out when
    the lists were made."""
    left_out = set(left_out)
    return not (left_out & RELIED_ON) and not (family in DETECTION_FAMILIES and left_out - set(openvas_left_out.OIDS))


def why_silent(oid, modified, writes=False, snmp=False, industrial=False):
    """Why the silence of the test ``oid``, which was selected, says nothing: a tuple of causes, empty when it says something. ``modified``: gvmd's modification
    time of it. The others: what the owner of the server allowed."""
    if writes and snmp and industrial:
        return ()  # nothing was left out
    if not modified or modified[:19] > MADE[:19]:
        return (CHANGED,)  # no switch helps: what it needs now is not known
    if oid in UNSEEN:
        return (UNKNOWN,)
    off = ((ATTACKS, not writes and oid in CUT_OFF), (CONTROLLERS, not industrial and oid in NEEDS_CONTROLLERS),
           (SNMP, not (snmp and writes) and oid in ONLY_THROUGH_SNMP))
    return tuple(cause for cause, applies in off if applies)


def answer_of(oid, modified, writes=False, snmp=False, industrial=False):
    """What the silence of the test ``oid`` says: ``RAN``, ``WITHOUT_SNMP`` or '' (nothing, see ``why_silent``)."""
    if why_silent(oid, modified, writes, snmp, industrial):
        return ''
    return WITHOUT_SNMP if not (snmp and writes) and oid in THROUGH_SNMP else RAN


def for_systems(answers, recognized):
    """``answers`` after the scan. ``recognized``: whether something named the system of every scanned host. When it did not, the scanner takes the host for
    Unix-like, the tests for Windows do not start, and it may have been SNMP that knew the system before."""
    if recognized or not answers:
        return answers
    lost = [oid for key in (RAN, WITHOUT_SNMP) for oid in answers[key] if oid in NEEDS_WINDOWS]
    return {**{key: [oid for oid in answers[key] if oid not in NEEDS_WINDOWS] for key in (RAN, WITHOUT_SNMP)},
            SILENT: answers[SILENT] + [{'oid': oid, 'why': [NO_SYSTEM]} for oid in lost]}
