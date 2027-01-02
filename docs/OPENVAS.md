# OpenVAS on a Sentinel

A Sentinel never changes what Greenbone ships. It builds its own scan configuration and port list in gvmd and reads them back. What they leave out follows three
switches of the cvENGINE server, all off as shipped. A Sentinel's own `.env` cannot turn them on.

| Switch on the server | Field of the task | What it brings back |
| --- | --- | --- |
| `CVENGINE_OPENVAS_LOGINS_AND_WRITES=1` | `login_and_write_checks` | attack and mixed attack tests, tests of unknown category, the family "Default Accounts", the 493 and the local security checks. Greenbone's two options against known passwords are no longer set. Still out: the two families that always are, and every test filed as destructive attack, denial, kill host or flood, because `safe_checks` stays on |
| `CVENGINE_SNMP_PUBLIC=1` | `snmp_public` | the family "SNMP" and UDP 161, asked with the community name `public` only. The list of default names is tried only when `CVENGINE_OPENVAS_LOGINS_AND_WRITES` is on too |
| `CVENGINE_NMAP_INDUSTRIAL_SCRIPTS=1` | `industrial_scripts` | the ports of industrial and building controllers. Tests that attack stay out |

## What a scan leaves out as shipped

**A test that can attack and was not read in full does not run.** At every scan the Sentinel asks gvmd for the category of each test in the loaded feed and
selects the tests one by one (`client/openvas_rule.py`), so a test a later feed adds is judged the same way. No family takes new tests by itself.

| What | Why |
| --- | --- |
| Categories attack, mixed attack, destructive attack, denial, kill host, flood | they can sign in, write or crash; nobody read them one by one |
| A test with no category, an unknown one, or 0 (`ACT_INIT`, which is also what gvmd holds when it was told none) | unknown. One exception, read in full: 810000, the check for helper tools |
| Families "Denial of Service", "Brute force attacks" (always) | crash services, guess passwords |
| Family "Default Accounts" | signs in with the passwords vendors ship, which can lock an account |
| Family "SNMP" and UDP 161 | tries default community names; everything that reads SNMP needs one |
| The "... Local Security Checks" families | judge packages listed over a login, which no target has; gvmd selects them whole only |
| 493 tests by OID (`client/openvas_left_out.py`), whatever their category | 209 sign in or get past a sign-in, 246 write to the target or run a command on it, 38 can crash a service |
| Options of test 1.3.6.1.4.1.25623.1.0.103697 | "Disable brute force checks" and "Disable default account checks" are set to yes |
| `auto_enable_dependencies` = no (always) | by default the scanner runs left-out tests again when another test depends on them |
| TCP 102, 502, 1911, 1962, 2404, 4911, 5094, 9600, 20000, 44818 and UDP 3671, 9600, 44818, 47808 | industrial and building controllers |
| TCP and UDP 515, 9100 to 9107 (always) | printers print what arrives there |

`safe_checks` stays on. The scan configuration is `cvengine-sentinel scan of tests that do not attack`, the port list
`cvengine-sentinel IANA TCP and UDP without print, industrial and SNMP ports`. Each choice of switches has a port list name of its own. A task that allows logins
and writes uses the configuration `cvengine-sentinel safe scan`, the name of earlier releases, and never the one above.

A task fails, and no scan starts, when gvmd does not show one of these as set, or still shows a family or a test that was left out.

## Coverage that is lost

Counted in the Community Feed 202612310547 (95,109 tests). 29,514 are selected.

| Category | In the feed | Run | Left out |
| --- | --- | --- | --- |
| attack | 3,202 | 0 | 3,202 |
| mixed attack | 79 | 0 | 79 |
| destructive attack | 60 | 0 | 60 |
| denial | 318 | 0 | 318 |
| kill host | 17 | 0 | 17 |
| flood | 4 | 0 | 4 |
| init (0) | 178 | 1 | 177 |
| gather information | 91,184 | 29,450 | 61,734 (59,414 local security checks, 2,198 excluded families, 122 listed) |
| settings | 35 | 32 | 3 |
| scanner | 12 | 11 | 1 |
| end | 20 | 20 | 0 |

So OpenVAS no longer proves by an attack that a web application or service is vulnerable; it reports what versions and configuration show. The Nmap NSE tests are
gone with "init". Three detections are out because they try a password, and much goes with them: SSH (a made-up name and password on every server, so nothing is read
from an SSH banner), Redis and PostgreSQL (default passwords). Of the tests that still run and name a CVE, 747 depend on a left-out test and find nothing or less, 485
of them because of SSH. About 750 depend on SNMP; some are in both groups.

## What the server may read from silence

cvENGINE closes an OpenVAS finding when a complete scan does not report it any more. That is right only when its test ran and could speak. The task names the
tests of the findings the server holds on these hosts (`known_tests`). The result answers for each of them (`client/openvas_reach.py`):

- `tests_ran`: it ran, and everything it needs ran too.
- `tests_ran_without_snmp`: it ran, but it may have known the product only from SNMP, and not every default community name was tried.
- `tests_silent`: its silence says nothing, and the finding stays open until a person closes it or a switch brings the test back. Each comes with the reason:

| Reason | Meaning | What brings it back |
| --- | --- | --- |
| `attacks` | it was left out, or needs what a left-out test finds, or stops at the options against known passwords | `CVENGINE_OPENVAS_LOGINS_AND_WRITES` |
| `controllers` | its product is read on a port of an industrial or building controller | `CVENGINE_NMAP_INDUSTRIAL_SCRIPTS` |
| `snmp` | only SNMP names its product | `CVENGINE_SNMP_PUBLIC` and `CVENGINE_OPENVAS_LOGINS_AND_WRITES` together |
| `changed` | Greenbone changed it after the feed the lists were made from | a newer Sentinel |
| `no_system` | it is for Windows, and nothing recognized the system of a scanned host | nothing |
| `gone`, `never`, `unknown` | not in the feed, can crash a service, or what it needs is not known | nothing |

gvmd does not say which test another one depends on. `scripts/openvas_reach_lists.py` works that out from a copy of the feed: what each test needs, who writes it,
and whether one of those belongs to a part that is off. It follows that through any number of tests. Run it for every Sentinel release, because a test changed
after the feed is not vouched for: 720 of the 22,429 running tests that name a CVE were changed in December 2026 alone. When a later feed files one of the
detections under another category, the Sentinel names no test as answered at all.

The script cannot see everything. Not seen: an entry whose name is put together at run time from nothing but variables, one a test reads without declaring that it
needs it, and a host that SNMP called Windows and something else calls another system now.

A server that does not send `known_tests`, or that is older than contract 16, gets every such scan as `partial: true` and without `host_details`, and closes
nothing. It words the run as "stopped at its time budget" although it finished.

## What this cannot promise

- The rule trusts the category a test declares. A test filed as "gather information" that signs in or writes runs unless it is on the list. An AI model made the
  list. **The list comes from reading by an AI model, not a person, and it can miss tests.** It searched by pattern and read code; reviews and one real scan found
  misses several times. The 1,114 running tests that send something themselves by the first count have all been read in full (comments and report text left aside),
  with what their include files send. The other 6,100 that reach the network use shared helpers only (a stored banner or page, or a call that needs a login nobody
  sets); they were followed by a trace, and of 60 drawn at random and read in full none acted. A request that looks ordinary and still does harm in the target can be
  missed. Tests added later to those categories are not judged.
- Some detections can sign in to a web interface when a login is set in their preferences. This Sentinel sets none.
- Tests that stay still send requests that probe. Some sign in to FTP as `anonymous` (the shared FTP banner function does so when a server answers 530), some open a
  Windows share without a name, and one mounts an open NFS share, lists it and unmounts it.
- The shared telnet banner function answers a `shell Password:` greeting with empty lines, which is three tries with an empty password on such a device. Among the
  tests that use it are the ones that keep printers and fragile devices from being scanned, so they stay.
- One asks a web server for a long list of folder names, among them `/install/` and `/cron/`, and one follows the links of a site. Both only send GET, but a badly made
  page can start something when it is opened.
- The lists of what depends on what were made by a search over the text of the tests. A dependency written in an unusual way can be missing from them, and then a
  finding is closed although its test could not speak.
- The rule was checked against the source of gvmd 26.48.0, openvas-scanner 23.53.1 and python-gvm 27.12.0 and a scripted gvmd, and the default selection was run on a real
  gvmd 22.7 against throwaway containers on a CI runner, without the switches. A larger installation can answer more slowly. One answer may take at most
  120 seconds, the one to `stop_task` 300.
