# OpenVAS on a Sentinel

A Sentinel never changes what Greenbone ships. It builds its own scan configuration and port list in gvmd and reads them back.
This is fixed: neither the server nor `.env` can switch it off.

## What a scan leaves out

| What | Why |
| --- | --- |
| Families "Denial of Service", "Brute force attacks" | crash services, guess passwords |
| Family "Default Accounts" | signs in with the passwords vendors ship, which can lock an account |
| Family "SNMP" and UDP 161 | tries default community names; everything that reads SNMP needs one |
| 382 tests by OID (`client/openvas_left_out.py`) | 144 sign in, 203 write to the target, 35 can crash a service |
| Options of test 1.3.6.1.4.1.25623.1.0.103697 | "Disable brute force checks" and "Disable default account checks" are set to yes |
| `auto_enable_dependencies` = no | as shipped, the scanner runs left-out tests again when another test depends on them |
| TCP 102, 502, 1911, 1962, 2404, 4911, 5094, 9600, 20000, 44818 and UDP 3671, 9600, 44818, 47808 | industrial and building controllers |
| TCP and UDP 515, 9100 to 9107 | printers print what arrives there |

`safe_checks` stays on. The scan configuration is `cvengine-sentinel scan without logins and writes`, the port list
`cvengine-sentinel IANA TCP and UDP without print, industrial and SNMP ports`.

A task fails, and no scan starts, when gvmd does not show one of these as set.

## What the server sees

Every result is `partial: true` and has no `host_details`. cvENGINE stores what was found, counts the host as scanned (next
scan after a week) and closes nothing. It words such a run as "stopped at its time budget" although it finished. A finding
that was fixed stays open until a person closes it.

## What this cannot promise

- The list of tests comes from Greenbone's Community Feed 202612310547. An AI model made it with a search by pattern and by
  reading the lines that build the requests. It can miss a test, and it does not know tests added later.
- Tests that stay still send attacks to see whether they work, run harmless commands such as `id`, put made-up names into
  login forms and sign in to FTP as `anonymous`.
- Whether the scan engine honors `auto_enable_dependencies` was read back from gvmd's configuration only.
