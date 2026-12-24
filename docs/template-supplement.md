# Upstream templates between releases (the template supplement)

Status: proposal, 2026-12-24. The mechanism is built. No template is approved, so nothing new runs until the owner decides.

## Why

The image pins one nuclei-templates release, and only files the template index records can run. A check for a newly exploited CVE
therefore waits for the next upstream release. The last five releases came 7 to 20 days apart, and v10.5.4 (2026-12-04) is still the
newest. CVE-2026-142383 (Fortinet FortiWeb) went on CISA KEV on 2026-12-16, and its template reached upstream `main` on 2026-12-17.

## How it works

`cvengine_scanner/data/nuclei_supplement.json` lists single upstream templates. Each entry has:

- the path, the full upstream commit and the sha256 of the file a person read;
- a dated review and a decision, `approved` or `held`;
- `runs_under`: `readonly` when the default policy runs it, `all` when only the "every template" policy does.

The unchanged file sits in this repository, so the pull request shows exactly what would run:

- `docker/nuclei-supplement/approved/` is copied into the image and recorded in the template index;
- `docker/nuclei-supplement/held/` goes into neither, so it cannot run.

What keeps it safe:

- An approved file gets the same rules and the same index entry as a release file. The supplement cannot override a refusal.
- `scripts/template_supplement.py` refuses changed bytes, a branch or tag in place of a commit, a missing review and a file with no entry.
- `scripts/generate_template_index.py` stops when `runs_under` is not what the rules say.
- It also stops when the pinned release already has the file, so each entry leaves with the next bump.
- Only `http/` templates are accepted. Other protocols also need the service-port allowlist, which is reviewed for a whole release.

## Adding one

1. Take the file from a full commit on upstream `main`, unchanged, signature line included. Put it in `held/` with its entry.
2. Run `python3 scripts/template_supplement.py --upstream`. It compares the file with upstream at that commit.
3. Read every request and answer the questions below in the entry's `review`:
   - Does it write, create, delete, upload, log in or start anything on the target?
   - Does it send the exploit, or only look at a version, a page or a setting?
   - What does it read back, and could that be a secret or personal data that would be kept as evidence?
   - Does it reach only the target, and can a host without the flaw match?
4. Run it with the pinned nuclei against a local page that answers like a vulnerable host, and one that answers like a fixed host.
5. The owner approves. Move the file to `approved/`, set the decision, then regenerate the index with the pinned release:
   `python3 scripts/generate_template_index.py --templates DIR --write`.
6. Merge and publish the Sentinel image, then move the server's `cvengine-scanner` pin to the same commit. The server reads the index
   from that pin, so it does not know the template before then. No contract change is needed.

At each nuclei-templates bump, remove the entries the new release contains.

## First case: CVE-2026-142383, Fortinet FortiWeb

Prepared and held. Upstream commit `dff92099feea247fd78781e64f323ea04b795416`, sha256
`c684c37c4c97a3e6838bc907e01bcff4f0e169d89336736163431db184cdc474`.

What it sends:

1. `GET /api/v2.0/cmdb/system/admin`. It goes on only when the answer is 401 or 403.
2. `GET /api/v2.0/system/status.systemstatus%3f/../../../../cgi-bin/fwbcgi` with a `CgiInfo` header. Decoded, the header says
   `{"username":"admin","profname":"prof_admin","vdom":"root","loginname":"admin"}`. A vulnerable FortiWeb answers with its system
   status, as it would to its administrator.

Request 2 goes to any host the run selects that answers 401 or 403 to request 1, not only to a FortiWeb.

### Does it fit the read-only promise?

**It changes nothing, but it does use the exploit, so it does not fit the promise as published.**

- Read-only in the narrow sense: yes. Both requests are GET with no body, and they read one status page.
- "No exploits": no. Request 2 is the authentication bypass itself, with a forged administrator identity. cvengine.live says "the checks
  use no exploits" and "Nothing is exploited". The device may also log it as administrator activity.
- The repository's rule: refused, but for its form (the `flow` key), not for the bypass. With the `flow` line removed, the read-only rule
  accepts it. The rule does not recognize a forged identity in a header such as `CgiInfo`.

The default set already contains checks that send a bypass to read a page, such as CVE-2025-0108 (PAN-OS), CVE-2024-27198 (TeamCity) and
CVE-2023-46805 (Ivanti). None of those three forges an administrator identity, but they strain the same wording. The owner's answer
should cover them too.

### The owner's choices

| Choice | Effect |
| :- | :- |
| **A. Keep it held (recommended)** | No FortiWeb check from this template. The published promise is not stretched further. |
| B. Approve the file unchanged | It runs only where an administrator turned read-only mode off. Customers on the default policy get nothing. |
| C. Approve a version without `flow` | Runs for everyone on the default policy. It is then our own file, without the upstream signature, and it sends the bypass to every host the run selects, whatever request 1 answered. The supplement would need to allow edited files, and the public wording should change first. |

A is recommended because B reaches nobody on the default policy, and C contradicts what customers were told.

## What this will and will not speed up

At that commit, upstream `main` has 23 new templates tagged `kev` that v10.5.4 lacks. The read-only rule accepts 5 of them unchanged:

| CVE | Product | On KEV since | What it does |
| :- | :- | :- | :- |
| CVE-2026-136858 | JetBrains TeamCity | 2026-12-10 | reads the version on the login page |
| CVE-2026-136716 | Drupal core | 2026-11-27 | asks whether the installer page is still served |
| CVE-2026-132165 | Drupal core | 2026-11-24 | asks whether the installer opens at its database step |
| CVE-2026-72529 | TrueConf Server | 2026-08-20 | reads the version on the front page |
| CVE-2026-72530 | TrueConf Server | 2026-08-20 | reads the version on the front page |

These are better first candidates than FortiWeb. Their requests were read for this proposal, but the full review above is still to do.

The other 18 are refused, FortiWeb included. In v10.5.4, 125 of the 640 templates tagged `kev` pass the default policy. So the supplement
removes the wait for a release, but the read-only rule stays the larger limit on KEV coverage.
