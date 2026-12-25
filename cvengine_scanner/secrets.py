"""Kingfisher for the ``secrets_scan`` kind (cvENGINE docs/SECRETS-PLAN.md section 6): the command line, the inputs, and the report read back into
the contract's result. Pure: nothing here runs Kingfisher, fetches a page or reads the environment (``client.tools.run_secrets_scan`` does).

* **One pass** per task, ``scan_argv(...)`` with ``--no-update-check``. ``--no-dedup`` keeps every place a secret was served (cvENGINE
  deduplicates on its own fingerprint).
* **Detection only** (a task without ``validate``, or a Kingfisher that is neither the version the task names nor this image's pin):
  ``--no-validate``, run with ``NO_EGRESS_ENV`` so any unexpected request fails closed at a dead local proxy.
* **Validating** (a task with ``validate: true``, on any Sentinel): Kingfisher's own validators on for every rule that has one (except ``DETECT_ONLY``), one request a
  second, ten seconds, no retry, strict TLS, no internal addresses, and ``--blast-radius`` so a credential the provider confirmed active comes
  back with its access summary (``access``: the account and identity it belongs to and its permissions by level, see ``access_summary``).
* ``check_argv`` refuses anything that could change or revoke a credential or update the binary (``revoke``, ``self-update``), that widens the
  mapping beyond the credential's own default scope (``--aws-region``, ``--gcp-project``), that maps outside a validation pass, or that drops the
  update or validation guard of a detection pass.

The inputs are one file per fetched body (``<n>.<ext>``) and a manifest from file name to URL, so every finding maps back to the URL that served it.
``read_report`` keeps the contract's fields only: never the validation response, never a command line (Kingfisher's ``validate_command`` holds the
value), never resource names from the access map (counts and permission names only), never more than ``MAX_FINDINGS``.
"""
import json
import re
from pathlib import Path, PurePosixPath
from urllib.parse import urljoin, urlsplit

from cvengine_scanner import context as masked_context

KINGFISHER_VERSION = '2.25.0'  # the Dockerfile pin (ARG KINGFISHER_VERSION); a test holds the two together
# Rules whose own validator sends the provider something it could store or bill, so a Sentinel finds the key and never validates it: an analytics event
# (Amplitude), a build job (Coveralls), a run completion (Cypress), a transaction (Proof), a presign (Upstash Blob) and a paid completion (Vercel AI
# Gateway). DETECT_ONLY_FILE holds the pinned release's rules without their validation and replaces the built-in ones in every validating pass
# (scripts/generate_detect_only_rules.py). Read the validators of a new Kingfisher before a bump, and add a rule that writes here.
DETECT_ONLY = ('betterleaks.amplitude-secret-key', 'betterleaks.coveralls-repo-token', 'betterleaks.coveralls-repo-token-coveralls-yml',
               'betterleaks.cypress-record-key', 'betterleaks.proof-full-access-api-key', 'betterleaks.upstash-blob-token.1',
               'betterleaks.vercel-ai-gateway-key')
DETECT_ONLY_FILE = Path(__file__).with_name('data') / 'kingfisher_detect_only.json'
WALL_SECONDS = 300
MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_FINDINGS = 500
MIN_SECRET, MAX_SECRET, MAX_PEM = 8, 1024, 8192
MAX_FILE_MB = 8
SUCCESS_CODES = (0, 200, 205)  # Kingfisher docs/USAGE.md "Exit Codes": no findings, findings, validated findings
NO_INPUT_CODE = 3
FORBIDDEN_WORDS = ('revoke', 'self-update', '--self-update', 'blast-radius', '--access-map', 'access-map', '--aws-region', '--gcp-project')
BLAST_RADIUS = '--blast-radius'  # the validating pass only: Kingfisher maps each credential it validated active (identity and permissions, read-only)
ACCESS_LEVELS = ('admin', 'privilege_escalation', 'risky', 'read_only')  # Kingfisher's permissions_by_severity keys
ACCESS_RISKS = ('unknown', 'low', 'medium', 'high', 'critical')
MAX_ACCESS_NAMES, MAX_ACCESS_TEXT = 10, 200
# Flags that would let a validator reach an internal address (2.20.0 adds per-rule grants: --enable-rule-internal-ips honours a rule's own
# allow_internal_ips, --enable-internal-ips-for grants by rule ID), skip certificate checks, or load a kingfisher.yaml that can set either grant.
INTERNAL_OR_CONFIG = ('--allow-internal-ips', '--enable-rule-internal-ips', '--enable-internal-ips-for', '--ignore-certs', '--config')
DEAD_PROXY = 'http://127.0.0.1:9'
NO_EGRESS_ENV = {'HTTPS_PROXY': DEAD_PROXY, 'HTTP_PROXY': DEAD_PROXY, 'ALL_PROXY': DEAD_PROXY, 'https_proxy': DEAD_PROXY,
                 'http_proxy': DEAD_PROXY, 'all_proxy': DEAD_PROXY, 'NO_PROXY': '', 'no_proxy': ''}
OUTCOMES = ('verified_active', 'assumed', 'locally_derived', 'invalid_material', 'verified_inactive', 'unavailable', 'skipped', 'not_attempted')
META_KEYS = ('restriction', 'active_google_key', 'gemini_access', 'account_type')
RULE_ID = re.compile(r'^[a-z0-9][a-z0-9._:/-]{0,119}$')
TEXT_TYPES = ('application/json', 'application/javascript', 'application/xml', 'application/x-javascript', 'application/ecmascript')
EXTENSIONS = {'script': 'js', 'sourcemap': 'map', 'page': 'html'}
COMPONENTS = {'betterleaks.aws-access-token': ('AWS_SECRET_ACCESS_KEY', 'betterleaks.aws-secret-access-key')}  # a pair's secret half

_BASE = ['--format', 'json', '--no-update-check', '--no-dedup', '--git-history=none', '--no-extract-archives', '--no-binary',
         '--max-file-size', str(MAX_FILE_MB), '--confidence', 'medium', '--validation-filter', 'all', '--no-rule-cache', '--jobs', '2']


class ArgvError(ValueError):
    pass


def is_text(content_type):
    """Text, JSON, JavaScript and XML only, as the server's route check (``cveFeed.sensitive.is_text``)."""
    ct = (content_type or '').split(';')[0].strip().lower()
    return bool(ct) and (ct.startswith('text/') or ct in TEXT_TYPES or ct.endswith('+json') or ct.endswith('+xml'))


def _words(values, limit, length):
    out = []
    for value in values or ():
        if isinstance(value, str) and value.strip() and len(value) <= length and not value.startswith('-'):
            out.append(value.strip())
        if len(out) >= limit:
            break
    return out


def scan_argv(binary, in_dir, out_path, rules_path=None, skip_words=(), skip_regex=(), validate=False, access=False):
    """The one Kingfisher pass of a task. ``validate`` False: detection only (``--no-validate``, run with no egress). ``validate`` True:
    Kingfisher's own validators on for every rule that has one (custom rules never carry one: the server refuses them), paced to one request a
    second, ten seconds, no retry, strict TLS; with ``access`` Kingfisher also maps each credential it validated active (``--blast-radius``,
    read-only). No update check either way."""
    argv = [binary, 'scan', str(in_dir), '--output', str(out_path), *([] if validate else ['--no-validate']), *_BASE]
    if validate:
        argv += ['--validation-rps', '1', '--validation-timeout', '10', '--validation-retries', '0', '--tls-mode', 'strict',
                 *([BLAST_RADIUS] if access else []), '--rules-path', str(DETECT_ONLY_FILE)]
    if rules_path:
        argv += ['--rules-path', str(rules_path)]
    for word in _words(skip_words, 100, 100):
        argv += ['--skip-word', word]
    for pattern in _words(skip_regex, 50, 200):
        argv += ['--skip-regex', pattern]
    check_argv(argv, validating=validate)
    return argv


def check_argv(argv, validating=False):
    """Refuse an argv that could do more than read: a revoke, a self update, a widened mapping scope, an access map outside a validation pass; a
    detection pass without ``--no-validate``; any pass without ``--no-update-check``; internal addresses for a validator (all of them, or a per-rule
    grant), skipped certificate checks, or a project config file."""
    words = [str(a) for a in argv]
    if len(words) < 2 or words[1] != 'scan':
        raise ArgvError('only "kingfisher scan" is ever run')
    bad = sorted({w for w in words if w in FORBIDDEN_WORDS or w.startswith('--self-update') or w.startswith('--aws-region=')
                  or w.startswith('--gcp-project=') or (w.startswith(BLAST_RADIUS) and (w != BLAST_RADIUS or not validating))})
    if bad:
        raise ArgvError(f'refused: {", ".join(bad)}')
    if '--no-update-check' not in words:
        raise ArgvError('every run passes --no-update-check')
    if not validating and '--no-validate' not in words:
        raise ArgvError('a detection pass passes --no-validate')
    if validating and str(DETECT_ONLY_FILE) not in words:
        raise ArgvError('a validating pass replaces the rules whose validator writes')
    if any(w.split('=')[0] in INTERNAL_OR_CONFIG for w in words):
        raise ArgvError('validators never reach internal addresses or skip certificate checks, and no project config is read')
    return argv


def file_name(n, kind):
    return f'{n}.{EXTENSIONS.get(kind, "txt")}'


def manifest_entry(n, url, status, content_type, kind, size, sourcemap_of=None):
    entry = {'url': url, 'status': status, 'content_type': (content_type or '')[:100], 'kind': kind, 'bytes': size}
    if sourcemap_of:
        entry['sourcemap_of'] = sourcemap_of
    return file_name(n, kind), entry


# ----------------------------------------------------------------------------- what a body points at

_SOURCEMAP = re.compile(r'[#@]\s*sourceMappingURL=([^\s\'"*]{1,2000})')


def sourcemap_url(script_url, body, header=''):
    """The source map a script names (``//# sourceMappingURL=``, or the ``SourceMap`` header), absolute, when it is on the script's own origin;
    ``None`` otherwise (an inline ``data:`` map is part of the script already, and a map elsewhere is never fetched)."""
    found = (header or '').strip()
    if not found:
        matches = _SOURCEMAP.findall(body[-4096:] if isinstance(body, str) else '')
        found = matches[-1] if matches else ''
    if not found or found.startswith('data:'):
        return None
    url = urljoin(script_url, found)
    a, b = urlsplit(script_url), urlsplit(url)
    if (a.scheme, (a.netloc or '').lower()) != (b.scheme, (b.netloc or '').lower()):
        return None
    return b._replace(fragment='').geturl()


def sources_content(body):
    """Whether a source map embeds the original sources (a non-empty ``sourcesContent``)."""
    try:
        doc = json.loads(body)
    except (TypeError, ValueError):
        return False
    content = doc.get('sourcesContent') if isinstance(doc, dict) else None
    return isinstance(content, list) and any(isinstance(c, str) and c for c in content)


_REFERENCES = (
    ('firebase_rtdb', re.compile(r'(?i)\b([a-z0-9][a-z0-9-]{0,62}(?:\.[a-z0-9-]{2,30})?)\.(?:firebaseio\.com|firebasedatabase\.app)\b')),
    ('firebase_storage', re.compile(r'(?i)["\']([a-z0-9][a-z0-9-]{0,62}\.(?:appspot\.com|firebasestorage\.app))["\']')),
    ('s3', re.compile(r'(?i)\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\b')),
    ('s3', re.compile(r'(?i)\bs3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\b')),
    ('gcs', re.compile(r'(?i)\bstorage\.(?:googleapis|cloud\.google)\.com/([a-z0-9][a-z0-9._-]{1,220}[a-z0-9])\b')),
    ('gcs', re.compile(r'(?i)\b([a-z0-9][a-z0-9._-]{1,220}[a-z0-9])\.storage\.googleapis\.com\b')),
    ('azure', re.compile(r'(?i)\b([a-z0-9]{3,24})\.blob\.core\.windows\.net(?:/([a-z0-9](?:[a-z0-9]|-(?!-)){1,61}[a-z0-9]))?')),
)
MAX_REFERENCES = 200


def references(text, url, seen=None, limit=MAX_REFERENCES):
    """The storage and databases ``text`` (a body read from ``url``) points at: ``[{kind, value, url}]``, each ``(kind, value)`` once (``seen``
    is shared across bodies). Names only: nothing is fetched here, and the server checks them with its own bucket sweep."""
    seen = set() if seen is None else seen
    out = []
    for kind, pattern in _REFERENCES:
        for match in pattern.finditer(text or ''):
            value = match.group(1).lower()
            if kind == 'firebase_rtdb':
                value = match.group(0).lower()
            elif kind == 'azure' and match.lastindex and match.lastindex >= 2 and match.group(2):
                value = f'{value}/{match.group(2).lower()}'
            if value.startswith(('www.', 'storage.')) or (kind, value) in seen:
                continue
            seen.add((kind, value))
            out.append({'kind': kind, 'value': value[:255], 'url': url})
            if len(seen) >= limit:
                return out
    return out


# ----------------------------------------------------------------------------- the report

def _meta(response):
    """The allow-listed validation metadata in a validator's response (``metadata`` of a Betterleaks validator), or ``{}``. The response
    itself is never kept."""
    try:
        doc = json.loads(response) if isinstance(response, str) and response.strip().startswith('{') else None
    except ValueError:
        return {}
    if not isinstance(doc, dict):
        return {}
    source = doc.get('metadata') if isinstance(doc.get('metadata'), dict) else doc
    out = {}
    for key in META_KEYS:
        value = source.get(key)
        if isinstance(value, bool):
            out[key] = value
        elif isinstance(value, str) and value:
            out[key] = value[:60]
    return out


def _text(value, limit=MAX_ACCESS_TEXT):
    return value.strip()[:limit] if isinstance(value, str) and value.strip() else ''


def _names(values):
    out = []
    for value in values if isinstance(values, list) else ():
        text = _text(value, 120)
        if text and text not in out:
            out.append(text)
        if len(out) >= MAX_ACCESS_NAMES:
            break
    return out


def access_summary(entry):
    """Kingfisher's access map entry for one credential (``access_map[]`` of a ``--blast-radius`` report), cut to the summary cvENGINE keeps:
    ``{provider, account, identity, access_type, counts: {admin, privilege_escalation, risky, read_only}, permissions: {level: [up to 10 names]},
    resources, risk, scopes}``. Resource names are never kept (only how many there are), and nothing else of the entry. ``{}`` when it is not one."""
    if not isinstance(entry, dict):
        return {}
    context = entry.get('context') if isinstance(entry.get('context'), dict) else {}
    by_level = entry.get('permissions_by_severity') if isinstance(entry.get('permissions_by_severity'), dict) else {}
    counts = {level: len(by_level[level]) if isinstance(by_level.get(level), list) else 0 for level in ACCESS_LEVELS}
    permissions = {level: _names(by_level.get(level)) for level in ACCESS_LEVELS if by_level.get(level)}
    resources = 0
    for group in entry.get('groups') if isinstance(entry.get('groups'), list) else ():
        if isinstance(group, dict) and isinstance(group.get('resources'), list):
            resources += len(group['resources'])
    evidence = ((entry.get('provider_metadata') or {}).get('authorization_evidence') or {}) if isinstance(entry.get('provider_metadata'), dict) else {}
    assessment = evidence.get('assessment') if isinstance(evidence, dict) and isinstance(evidence.get('assessment'), dict) else {}
    risk = str(assessment.get('capability_risk') or '').lower()
    token = entry.get('token_details') if isinstance(entry.get('token_details'), dict) else {}
    out = {'provider': _text(entry.get('provider'), 40), 'account': _text(entry.get('account')),
           'identity': _text(context.get('identity_id')) or _text(token.get('username')), 'access_type': _text(context.get('access_type'), 60),
           'counts': counts, 'permissions': permissions, 'resources': resources, 'risk': risk if risk in ACCESS_RISKS else '',
           'scopes': _names(token.get('scopes'))}
    return {k: v for k, v in out.items() if v not in ('', [], {})} if out['provider'] else {}


def access_by_fingerprint(doc):
    """``{finding fingerprint: access summary}`` from a ``--blast-radius`` report (each entry names its finding by ``fingerprint`` and, from
    Kingfisher 2.20, ``finding_fingerprints``)."""
    out = {}
    for entry in doc.get('access_map') if isinstance(doc, dict) and isinstance(doc.get('access_map'), list) else ():
        summary = access_summary(entry)
        if not summary:
            continue
        prints = [entry.get('fingerprint')] + list(entry.get('finding_fingerprints') or [] if isinstance(entry.get('finding_fingerprints'), list) else [])
        for fp in prints:
            if isinstance(fp, str) and fp:
                out.setdefault(fp, summary)
    return out


def _secret_ok(value):
    if not isinstance(value, str):
        return False
    limit = MAX_PEM if 'PRIVATE KEY' in value[:80] else MAX_SECRET
    return MIN_SECRET <= len(value) <= limit


def read_report(text, manifest, keep_validation=False, body_of=None, cuts=None):
    """``(findings, truncated)`` from Kingfisher's JSON report: each finding mapped to the URL of its file (``manifest``: file name -> entry), with
    the contract's fields only. A pair's secret half (an AWS secret key in ``dependent_captures``) is a finding of its own at the same place.
    ``keep_validation`` keeps Kingfisher's outcome (a validation pass); otherwise every outcome is ``not_attempted``.

    ``body_of(file name)`` returns the text of a file Kingfisher read (or ``None``): with it each finding also carries ``context``, the line of that
    file around the match with the value and every other secret-looking token masked here (``cvengine_scanner.context``), so a person can see WHAT was
    found. Kingfisher's ``snippet`` is the value itself and ``line`` and ``column_start`` say where it is: the file is read for the text around it.
    A finding whose snippet cannot be proved clean, or whose value is not on its line, has no ``context`` (and keeps everything else).

    ``secret`` stays what it always was (the value, over the authenticated channel, for the server to fingerprint); the masked ``context`` never holds it."""
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        raise ValueError('the Kingfisher report is not JSON') from None
    records = doc.get('findings') if isinstance(doc, dict) else None
    if not isinstance(records, list):
        raise ValueError('the Kingfisher report has no findings list')
    out, truncated = [], False
    bodies = {}
    access = access_by_fingerprint(doc) if keep_validation else {}
    for record in records:
        rule = record.get('rule') if isinstance(record, dict) else None
        finding = record.get('finding') if isinstance(record, dict) else None
        if not isinstance(rule, dict) or not isinstance(finding, dict):
            continue
        entry = manifest.get(PurePosixPath(str(finding.get('path') or '')).name)
        rule_id = str(rule.get('id') or '')
        if entry is None or not RULE_ID.match(rule_id) or not _secret_ok(finding.get('snippet')):
            continue
        validation = finding.get('validation') if isinstance(finding.get('validation'), dict) else {}
        outcome = validation.get('outcome') if keep_validation and validation.get('outcome') in OUTCOMES else 'not_attempted'
        line = finding.get('line')
        row = {'rule_id': rule_id, 'rule_name': str(rule.get('name') or '')[:200], 'url': entry['url'], 'secret': finding['snippet'],
               'line': line if isinstance(line, int) and not isinstance(line, bool) and line >= 0 else None,
               'confidence': finding.get('confidence') if finding.get('confidence') in ('low', 'medium', 'high') else '',
               'entropy': str(finding.get('entropy') or '')[:20], 'validation': {'outcome': outcome}}
        meta = _meta(validation.get('response')) if keep_validation else {}
        if meta:
            row['validation_meta'] = meta
        mapped = access.get(str(finding.get('fingerprint') or '')) if outcome == 'verified_active' else None
        if mapped:
            row['access'] = mapped
        if body_of is not None and row['line']:
            name = PurePosixPath(str(finding.get('path') or '')).name
            if name not in bodies:
                bodies[name] = body_of(name)
            others = [v for v in (finding.get('dependent_captures') or {}).values() if isinstance(v, str)] if isinstance(finding.get('dependent_captures'), dict) else []
            context = masked_context.finding_context(bodies[name], row['line'], finding['snippet'], finding.get('column_start'), others=others)
            if context:
                row['context'] = context
        rows = [row]
        component = COMPONENTS.get(rule_id)
        captures = finding.get('dependent_captures') if isinstance(finding.get('dependent_captures'), dict) else {}
        if component and _secret_ok(captures.get(component[0])):
            rows.append({**row, 'rule_id': component[1], 'rule_name': '', 'secret': captures[component[0]], 'validation': {'outcome': 'not_attempted'}})
            rows[-1].pop('validation_meta', None)
            rows[-1].pop('access', None)
        for item in rows:
            if len(out) >= MAX_FINDINGS:
                truncated = True
                if cuts is not None:
                    cuts.items('findings', MAX_FINDINGS, 1)  # counted: the stats say truncated, the cuts say how many
                continue
            out.append(item)
    return out, truncated


def exit_ok(code):
    return code in SUCCESS_CODES or code == NO_INPUT_CODE


def version_of(text):
    """The version ``kingfisher --version`` prints (``kingfisher 2.25.0``), or ``''``."""
    found = re.search(r'(\d+\.\d+\.\d+)', text or '')
    return found.group(1) if found else ''


# what a validator could be pointed at another host by: the rules read the provider's base URL from the environment (``env.getOrDefault(
# "GITHUB_BASE_URL", ...)``, ``GITLAB_BASE_URL``) and the AWS SDK behind ``aws.validate`` honours ``AWS_ENDPOINT_URL`` and ``AWS_ENDPOINT_URL_STS``
REDIRECTING_ENV = re.compile(r'^(?:[A-Za-z0-9_]+_BASE_URL|AWS_ENDPOINT_URL(?:_[A-Za-z0-9_]+)?)$', re.IGNORECASE)


def env_for_validation(base):
    """The environment of a validation pass: ``base`` without any variable that would send a found secret to a host other than its provider's
    own API (a ``*_BASE_URL`` the rules read, an ``AWS_ENDPOINT_URL*`` the AWS SDK honours). The allow-list was reviewed for the providers'
    default endpoints; an operator's environment must not quietly retarget them."""
    return {k: v for k, v in dict(base).items() if not REDIRECTING_ENV.match(k)}


def env_without_egress(base):
    """The environment of a detection pass: ``base`` (the caller's environment), with every proxy variable pointing at a closed local port."""
    env = dict(base)
    env.update(NO_EGRESS_ENV)
    return env
