# OpenVAS on a Sentinel

A Sentinel never changes what Greenbone ships. It builds its own scan configuration and port list in gvmd and reads them back.
This is fixed: neither the server nor `.env` can switch it off.

## What a scan leaves out

**A test that can attack and was not read in full does not run.** At every scan the Sentinel asks gvmd for the category of each test in the loaded feed and
selects the tests one by one (`client/openvas_rule.py`), so a test a later feed adds is judged the same way. No family takes new tests by itself.

| What | Why |
| --- | --- |
| Categories attack, mixed attack, destructive attack, denial, kill host, flood | they can sign in, write or crash; reading them one by one is not done |
| A test with no category, an unknown one, or 0 (`ACT_INIT`, which is also what gvmd holds when it was told none) | unknown. One exception, read in full: 810000, the check for helper tools |
| Families "Denial of Service", "Brute force attacks" | crash services, guess passwords |
| Family "Default Accounts" | signs in with the passwords vendors ship, which can lock an account |
| Family "SNMP" and UDP 161 | tries default community names; everything that reads SNMP needs one |
| The "... Local Security Checks" families | judge packages listed over a login, which no target has; gvmd selects them whole only |
| 468 tests by OID (`client/openvas_left_out.py`), whatever their category | 198 sign in or get past a sign-in, 233 write to the target or run a command on it, 37 can crash a service |
| Options of test 1.3.6.1.4.1.25623.1.0.103697 | "Disable brute force checks" and "Disable default account checks" are set to yes |
| `auto_enable_dependencies` = no | as shipped, the scanner runs left-out tests again when another test depends on them |
| TCP 102, 502, 1911, 1962, 2404, 4911, 5094, 9600, 20000, 44818 and UDP 3671, 9600, 44818, 47808 | industrial and building controllers |
| TCP and UDP 515, 9100 to 9107 | printers print what arrives there |

`safe_checks` stays on. The scan configuration is `cvengine-sentinel scan of tests that do not attack`, the port list
`cvengine-sentinel IANA TCP and UDP without print, industrial and SNMP ports`.

## Coverage that is lost

Counted in the Community Feed 202612310547 (95,109 tests). 29,539 are selected. An earlier state of this hotfix selected 91,982, of which 59,414 are local
security checks that find nothing without a login.

| Category | In the feed | Run | Left out |
| --- | --- | --- | --- |
| attack | 3,202 | 0 | 3,202 |
| mixed attack | 79 | 0 | 79 |
| destructive attack | 60 | 0 | 60 |
| denial | 318 | 0 | 318 |
| kill host | 17 | 0 | 17 |
| flood | 4 | 0 | 4 |
| init (0) | 178 | 1 | 177 |
| gather information | 91,184 | 29,475 | 61,709 (59,414 local security checks, 2,198 excluded families, 97 listed) |
| settings | 35 | 32 | 3 |
| scanner | 12 | 11 | 1 |
| end | 20 | 20 | 0 |

So OpenVAS no longer proves by an attack that a web application or service is vulnerable; it reports what versions and configuration show. The Nmap NSE tests are
gone with "init". Three detections are out because they try a password, and much goes with them: SSH (a made-up name and password on every server, so nothing is read
from an SSH banner), Redis and PostgreSQL (default passwords). Of the tests that still run and name a CVE, 717 depend on a left-out test and find nothing or less, 486
of them because of SSH. About 780 depend on SNMP; some are in both groups. Both counts were made before the last 29 tests were left out, 15 of which name a CVE.

A task fails, and no scan starts, when gvmd does not show one of these as set.

## What the server sees

Every result is `partial: true` and has no `host_details`. cvENGINE stores what was found, counts the host as scanned (next
scan after a week) and closes nothing. It words such a run as "stopped at its time budget" although it finished. A finding
that was fixed stays open until a person closes it.

## What this cannot promise

- The rule trusts the category a test declares. A test filed as "gather information" that signs in or writes runs unless it is on the list. An AI model made the
  list. **The list comes from reading by an AI model, not a person, and it can miss tests.** It searched by pattern and read code; reviews and one real scan found
  misses three times. Of the 1,114 running tests that send something themselves, 572 were read only by the lines that build their requests; the other 542 were read
  in full (comments and report text left aside). Then every running test that sends was searched for cookies, authorization headers, shell characters and bypass
  names, and every hit was read in full. A test that none of this reached has not been read. Tests added later to those categories are not judged.
- Some detections can sign in to a web interface when a login is set in their preferences. This Sentinel sets none.
- Tests that stay still send requests that probe. Some sign in to FTP as `anonymous`, some open a Windows share without a name.
- One asks a web server for a long list of folder names, among them `/install/` and `/cron/`, and one follows the links of a site. Both only send GET, but a badly made
  page can start something when it is opened.
- The rule was checked against the source of gvmd 26.48.0, openvas-scanner 23.53.1 and python-gvm 27.12.0 and a scripted gvmd, not a running gvmd. How long gvmd
  takes to list 33,000 tests with their details and to store a selection of 29,600 was not measured; one answer may take at most 120 seconds.
