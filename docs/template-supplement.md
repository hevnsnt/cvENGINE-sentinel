# Upstream templates between releases (the template supplement)

Status: in use since 2026-12-24. One template is approved: CVE-2026-142383 (Fortinet FortiWeb).

## Why

The image pins one nuclei-templates release, and only files the template index records can run. A check for a newly exploited CVE
therefore waits for the next upstream release. The last five releases came 7 to 20 days apart, and v10.5.4 (2026-12-04) is still the
newest. CVE-2026-142383 (Fortinet FortiWeb) went on CISA KEV on 2026-12-16, and its template reached upstream `main` on 2026-12-17.

## How it works

`cvengine_scanner/data/nuclei_supplement.json` lists single upstream templates. Each entry has:

- the path, the full upstream commit and the sha256 of the file a person read;
- a dated review and a decision, `approved` or `held`;
- `runs_under`: `readonly` when the default policy runs it, `all` when only the "every template" policy does.

The file sits in this repository, so the pull request shows exactly what would run:

- `docker/nuclei-supplement/approved/` is copied into the image and recorded in the template index;
- `docker/nuclei-supplement/held/` goes into neither, so it cannot run.

An edited file also has `edits` (what changed) and `upstream_sha256` (the original at the pinned commit). Edit only when the rules refuse the
original for its form, never to hide what it sends.

What keeps it safe:

- An approved file gets the same rules and the same index entry as a release file. The supplement cannot override a refusal.
- `scripts/template_supplement.py` refuses changed bytes, a branch or tag in place of a commit, a missing review and a file with no entry.
- `scripts/generate_template_index.py` stops when `runs_under` is not what the rules say.
- It also stops when the pinned release already has the file, so an unchanged entry leaves with the next bump. An edited file replaces the
  release's own, until the default policy accepts that one.
- Only `http/` templates are accepted. Other protocols also need the service-port allowlist, which is reviewed for a whole release.

## New templates are found by themselves

`.github/workflows/template-intake.yml` runs `scripts/template_intake.py` once a day, from the default branch. It compares upstream's list of CVE templates with the
template index and the supplement, and keeps the known exploited CVEs (CISA list). Each new file is read at a full commit and judged by the rules:

- A file the default policy would run is proposed in one draft pull request: the file under `held/`, a manifest entry with its commit and sha256, its
  requests as plain lines, the signs that a request uses the flaw itself, and whether a server could also send it as text (contract 4).
- A file the policy refuses is listed with the reason and not added.

**Nothing runs because of it.** A held file is in neither the image nor the index. The review of a prepared entry starts with `PREPARED, NOT REVIEWED.`, and
`scripts/template_supplement.py` refuses an approved entry that still says so. A person does steps 3 to 6 below.

With the secret `TEMPLATE_INTAKE_AI_KEY` and the variable `TEMPLATE_INTAKE_AI_MODEL` a model reads each proposed file once and adds a note: whether a request could
change something, whether it uses the exploit, and what a hit keeps. The note decides nothing. Without them there is no note and no cost.

Checks do not start by themselves on a pull request a workflow opened: close and reopen it, or push to it. When the repository does not let workflows open pull
requests, the proposal is an issue that names the branch.

A cvENGINE server does not wait for this. It finds the same files itself, and one that passes its own gates is sent to a Sentinel as text, bound by sha256,
when its administrator turned on the validation of AI-written checks. The supplement is the way for every install, whatever that setting says.

## Adding one

1. Take the file from a full commit on upstream `main`, unchanged, signature line included. If you must edit it, remove the
   signature and fill in `edits` and `upstream_sha256`. Put it in `held/` with its entry.
2. Run `python3 scripts/template_supplement.py --upstream`. It compares the file with upstream at that commit and prints the
   diff of an edited one.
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

At each nuclei-templates bump, remove the unchanged entries the new release contains, and read an edited one against the new upstream file.

## First case: CVE-2026-142383, Fortinet FortiWeb

Approved by the owner on 2026-12-24 for the default policy, as an edited copy. Upstream commit
`dff92099feea247fd78781e64f323ea04b795416`, original sha256 `c684c37c4c97a3e6838bc907e01bcff4f0e169d89336736163431db184cdc474`.

The edit removes the `flow` key, which the read-only rule refuses, and the signature, which no longer applies. The condition of the flow is
now part of the matcher. The requests are unchanged.

What it sends:

1. `GET /api/v2.0/cmdb/system/admin`. The check matches only when the answer is 401 or 403.
2. `GET /api/v2.0/system/status.systemstatus%3f/../../../../cgi-bin/fwbcgi` with a `CgiInfo` header. Decoded, the header says
   `{"username":"admin","profname":"prof_admin","vdom":"root","loginname":"admin"}`. A vulnerable FortiWeb answers with its system
   status, as it would to its administrator.

Both requests go to every host the run selects, whatever request 1 answered, not only to a FortiWeb.

### Does it fit the read-only promise?

**It changes nothing, but it does use the exploit, so it does not fit the promise as published.**

- Read-only in the narrow sense: yes. Both requests are GET with no body, and they read one status page.
- "No exploits": no. Request 2 is the authentication bypass itself, with a forged administrator identity. cvengine.live says "the checks
  use no exploits" and "Nothing is exploited". The device may also log it as administrator activity.
- The repository's rule: the original is refused for its form (the `flow` key), not for the bypass. The edited copy passes. The rule
  does not recognize a forged identity in a header such as `CgiInfo`.

The default set already contains checks that send a bypass to read a page, such as CVE-2025-0108 (PAN-OS), CVE-2024-27198 (TeamCity) and
CVE-2023-46805 (Ivanti). None of those three forges an administrator identity, but they strain the same wording. The wording
should cover them too.

### The decision

The owner was offered three choices: keep it held, approve the file unchanged (which reaches nobody on the default policy), or approve an
edited copy that runs for everyone. The owner chose the edited copy on 2026-12-24. The public wording on cvengine.live, "the checks use no
exploits", should change before this check reaches customers.

## What this will and will not speed up

At that commit, upstream `main` has 23 new templates tagged `kev` that v10.5.4 lacks. The read-only rule accepts 5 of them unchanged:

| CVE | Product | On KEV since | What it does |
| :- | :- | :- | :- |
| CVE-2026-136858 | JetBrains TeamCity | 2026-12-10 | reads the version on the login page |
| CVE-2026-136716 | Drupal core | 2026-11-27 | asks whether the installer page is still served |
| CVE-2026-132165 | Drupal core | 2026-11-24 | asks whether the installer opens at its database step |
| CVE-2026-72529 | TrueConf Server | 2026-08-20 | reads the version on the front page |
| CVE-2026-72530 | TrueConf Server | 2026-08-20 | reads the version on the front page |

These are the next candidates. Their requests were read for this proposal, but the full review above is still to do.

The other 18 are refused as they are, FortiWeb included. In v10.5.4, 125 of the 640 templates tagged `kev` pass the default policy. So the supplement
removes the wait for a release, but the read-only rule stays the larger limit on KEV coverage.
