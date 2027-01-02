"""bbot discovery, a streamed task (``bbot_discovery``, contract version 3).

A discovery runs for up to six hours and finds hosts, ports, technologies, findings and screenshots all along the way, so it is reported as it goes:
every few seconds what bbot found since the last batch is POSTed to ``sentinel/tasks/<id>/partial`` with a ``seq`` that starts at 1 and grows by one,
and the usual result closes the run, naming the last ``seq`` sent. A batch is retried until the server takes it (a network error, a server error or
429, with backoff); a 409 or 404 means the task is no longer this Sentinel's (cancelled, expired, or its scan was stopped): bbot is stopped and
nothing more is sent (``Stopped``).

Scope. The task carries the scope it must keep to (``target.scope``). It is applied twice here: bbot is given every denied range, every excluded
name (with its subdomains: an exclusion of one exact name keeps its subdomains out too, the safe side) and this Sentinel's own floor (loopback,
link-local, metadata, documentation ranges, and private space unless this Sentinel is internal) as its blacklist, so none of its modules reaches
them; and everything bbot reports is held to the scope again before it is sent. The server applies the same rules a third time.

Proxy. On the built-in scanner, cvENGINE's egress proxy (``client.egress``) reaches bbot as its ``web.http_proxy`` setting, in the same private file as
the keys, exactly as the server's own bbot run used it; a proxy that suits no scheme bbot takes fails the run rather than go out directly.

Credentials. A task whose project stored API keys for bbot's modules says ``api_keys`` and carries none: they are read once through
``sentinel/tasks/<id>/secret`` (the built-in scanner, or a Sentinel that advertises ``info.features`` ``bbot_keys`` and that the owner has not opted
out) and handed to bbot in a preset file only this user can read, in a fresh private directory deleted when the run ends, never on its command line.
Every key is masked in what bbot writes to its error stream, in every batch posted and in the final result (``scrub``), and a directory a crashed
run left behind is removed at the next start (``sweep_stale``).
"""
import base64
import collections
import ipaddress
import json
import logging
import os
import random
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

import requests

from cvengine_scanner import scope as floor
from cvengine_scanner.parsers import Cuts

from . import egress, httpclient

logger = logging.getLogger('sentinel.bbot')

BBOT_BIN = os.environ.get('CVENGINE_BBOT_BIN', 'bbot')
FLUSH_SECONDS = 5.0  # a batch at most this often while bbot keeps finding things
FLUSH_ITEMS = 300  # or sooner once this many things are waiting
# The most of each list one batch may carry: the contract's maxItems ($defs/partials/bbot_discovery), which the server enforces with a 400.
LIMITS = {'subdomains': 1000, 'ips': 1000, 'ports': 2000, 'urls': 1000, 'technologies': 1000, 'resolutions': 2000, 'edges': 2000,
          'findings': 200, 'http': 500, 'events': 500, 'screenshots': 4, 'assets': 500}
MAX_EVENTS = 5000  # live feed lines sent in all (the server keeps this many per scan)
MAX_HTTP = 5000
MAX_SCREENSHOT_BYTES = 2 * 1024 * 1024
MAX_SCREENSHOTS = 2000
IMAGE_TYPES = ((b'\x89PNG\r\n\x1a\n', 'image/png'), (b'\xff\xd8\xff', 'image/jpeg'))
SEVERITIES = {'INFO': 0, 'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}
# bbot 3's certainty of a FINDING, kept as bbot states it (the server ranks by it): CONFIRMED is a tested result (a verified secret, a takeover the
# provider confirmed), UNKNOWN is what bbot sends when the module did not say.
CONFIDENCES = ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CONFIRMED')
# What discovery learns about the organization that is not a host to scan: inventory, never a target. ``kind`` -> the bbot event type it comes from
# (an affiliate domain is a DNS_NAME bbot tagged ``affiliate``, or a domain an Azure tenant lists). bbot always reports these even outside the
# scope (an organization's buckets, repositories and tenant live on a provider's names), so they are kept whatever their scope distance; nothing
# here is ever connected to by this run beyond what bbot's own modules did.
ASSET_TYPES = {'AZURE_TENANT': 'azure_tenant', 'STORAGE_BUCKET': 'storage_bucket', 'CODE_REPOSITORY': 'code_repository',
               'EMAIL_ADDRESS': 'email', 'ASN': 'asn'}
MAX_ASSETS = 5000
_ASSET_LIST = 100  # the most entries of one list in an asset's detail
_EMAIL = re.compile(r'^[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9.-]{1,253})$')
INTERESTING = ('DNS_NAME', 'IP_ADDRESS', 'OPEN_TCP_PORT', 'URL', 'TECHNOLOGY', 'WAF', 'FINDING', 'VULNERABILITY', 'STORAGE_BUCKET',
               'EMAIL_ADDRESS', 'ASN', 'SOCIAL', 'CODE_REPOSITORY', 'WEBSCREENSHOT', 'PROTOCOL')
POST_GIVE_UP_SECONDS = 600.0  # a batch the server keeps refusing with a retryable answer for this long ends the run
POST_MAX_DELAY = 30.0
_NAME = re.compile(r'^[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*$')
_SCAN_NAME = re.compile(r'^[A-Za-z0-9_.-]{1,100}$')
_MODULE = re.compile(r'^[A-Za-z0-9_-]{1,64}$')
_FILENAME = re.compile(r'[^A-Za-z0-9._-]')
_SOFT_FAIL = re.compile(r'Setup soft-failed for (\w+): (.{1,200})')
_HARD_FAIL = re.compile(r'Setup hard-failed for (\w+): (.{1,200})')
_CONFIG_REJECTED = re.compile(r'Error parsing command-line (?:config option|preset)|Could not find (?:preset|(?:scan |output |internal )?module)', re.I)
_PRESETS = ('subdomain-enum', 'web', 'web-screenshots', 'kitchen-sink')
_FLAGS = ('passive', 'safe')
_EXCLUDE = re.compile(r'^[a-z0-9_]{1,40}$')
# bbot 3.1.0 must not be more aggressive than 3.0.2 was (the owner's network was once blocked by a CDN for aggressive scanning). What 3.1.0 changed, and what
# holds it back here (the command carries these after the task's own values, and nothing in a task can change them):
#  - lightfuzz probes hosts behind a WAF by default (avoid_wafs: try_bypasses) and nowafpls pads request bodies to get past the WAF: lightfuzz is told to
#    skip WAF hosts as 3.0.2 did, and nowafpls never runs (neither is part of the presets a task may name, so this is a guard against a future preset);
#  - js_unpacker (new, in the web flag) requests every source map a script names: not run, 3.0.2 sent nothing of the kind;
#  - dnsdumpster and otilabs (a keyed RapidAPI) now need an API key and soft-fail without one: left out unless the project stored a key for them.
# jadx (kitchen-sink, decompiles downloaded APKs) is held out too: it needs a Java runtime, which this image has never carried, so it could not run here, and
# the image no longer carries the jadx release bbot would install (its bundled libraries had high advisories).
_HELD_OUT = ('nowafpls', 'js_unpacker', 'jadx')
# Modules a task may add by name (``target.modules``, bbot's -m) beyond what its presets turn on. Each is in no preset the default mode names, or is
# flagged loud, so the server lists the ones a mode runs (cvengine.discovery_events.MODES):
#  - dnsbrute: the subdomain brute force (finds hosts no passive source or certificate log knows), at the capped rate below;
#  - waf_bypass: an origin server that answers for a site behind Cloudflare or Imperva, reachable around the WAF. Held to the scope: it only tries
#    addresses that in-scope names resolve to (never the neighbours of those addresses, which nobody showed are the customer's), and bbot's
#    blacklist keeps every denied range out of the candidates;
#  - trufflehog and what feeds it: git_clone, docker_pull and dockerhub download the code repositories and container images
#    discovery finds, and trufflehog checks them (and every page fetched) for secrets. It still runs only when the task allows it (``trufflehog``)
#    and never for a bug bounty project;
#  - fingerprintx: names the service on an open port that is not a web port. It sends the hello of many protocols to every such port, a printer's included
#    (which prints what it gets), so the server names it only when its owner set CVENGINE_BBOT_SERVICE_PROBES=1.
_EXTRA_MODULES = ('dnsbrute', 'waf_bypass', 'trufflehog', 'git', 'git_clone', 'docker_pull', 'dockerhub', 'github_org', 'postman',
                  'postman_download', 'fingerprintx', 'baddns_zone')
# Modules bbot no longer has. bbot stops with an error on a name it does not know, in -m and in -em alike, and every cvENGINE server up to 1.5.4.2 names
# gitdumper in the default discovery, so a removed name is left out of the command. bbot 3.1.1 took gitdumper out for security reasons; its git module
# still reports an exposed .git directory, but discovery no longer downloads one, so trufflehog does not read what is in it.
_REMOVED_MODULES = ('gitdumper',)
# Keyed modules no preset turns on (or only deep's does): a project that stored a key for one gets it in every mode, so a customer who adds a key
# gets the module. Each is added only when the run was handed that module's key (``read_keys``), and never when the task excludes it.
_KEY_ADDS_MODULE = ('dehashed', 'credshed', 'censys_ip', 'shodan_enterprise', 'github_usersearch', 'github_workflows', 'ip2location', 'ipstack',
                    'postman', 'postman_download', 'trickest', 'subdomainradar', 'dnsdumpster', 'otilabs')
_NEEDS_KEY = ('dnsdumpster', 'otilabs')
# DNS. 3.0.2 ran dns.threads 25 under subdomain-enum (its preset set it) and 10 otherwise, per resolver; 3.1.0 raised the default to 50, added a 256 ceiling over
# all resolvers and brute force through up to 600 resolvers with no rate limit and 20 retries a name. dns.max_concurrency is the same number as threads, so the
# total never exceeds what one 3.0.2 resolver was given; the brute force keeps the preset's 1000 in flight but is capped at 1000 queries a second, retried 3 times.
_DNS_THREADS = {'subdomain-enum': 25, 'kitchen-sink': 25}
_DNS_THREADS_OTHER = 10
_BRUTE_RATE = 1000
_BRUTE_RETRIES = 3
# HTTP requests a second of the whole discovery, over all its hosts (bbot 3.1.1's ``web.http_rate_limit``, 0 as shipped: no limit). It is set on the one HTTP
# client every module shares (bbot/core/helpers/helper.py), so the directory search (webbrute), the spider and the page reads are held together.
_HTTP_RATE = 50
# baddns runs every check it has in every mode: dangling CNAME, NS (a delegation to a name server anyone can claim hands over the whole zone), MX, TXT,
# references, DMARC, SPF, MTA-STS, WILDCARD and DELEGATION (a delegated _acme-challenge, _dmarc or DKIM name left dangling). They are DNS lookups and
# reads of the customer's own records; baddns_zone (NSEC walking, zone transfer) runs beside it under the subdomain-enum preset.
_BADDNS = '[CNAME,NS,MX,TXT,references,DMARC,SPF,MTA-STS,WILDCARD,DELEGATION]'
# waf_bypass: every WAF-protected host in scope is tried, not only the target name, and never an address's neighbours (see _EXTRA_MODULES).
_WAF_BYPASS = ('modules.waf_bypass.search_ip_neighbors=false', 'modules.waf_bypass.scan_targets_only=false')
# bbot 3.1 names a technology by its product ("openssh") and carries the CPE in a ``cpe`` field; the server reads a product and a version out of a CPE
# (``cveFeed.correlation.split_name_version``), not out of the bare product, so an application CPE is stored as 3.0.2's shodan_idb sent it.
_APP_CPE = re.compile(r'^cpe:(?:/a:|2\.3:a:)[^:\s]*:[^:\s*-][^:\s]*', re.I)


class Stopped(Exception):
    """The server said the task is no longer this Sentinel's: stop, report nothing."""


class RunError(RuntimeError):
    """bbot could not run, or found nothing before it failed: the task's error."""


# --- the scope -------------------------------------------------------------------------------------------------------------------------

class Policy:
    """The task's scope policy (``$defs/scope_policy``) as this Sentinel applies it to what bbot reports, and the blacklist bbot is given."""

    def __init__(self, scope, internal=False):
        scope = scope if isinstance(scope, dict) else {}
        self.domains = [d.lower().rstrip('.') for d in scope.get('in_scope_domains') or [] if isinstance(d, str) and _NAME.match(d.lower().rstrip('.'))]
        if not self.domains:
            raise RunError('the task names no domain in scope')
        self.exact = scope.get('exact_host') is True
        rows = [r for r in scope.get('exclusions') or [] if isinstance(r, dict) and isinstance(r.get('host'), str)]
        self.excluded = {r['host'].lower().rstrip('.') for r in rows if _NAME.match(r['host'].lower().rstrip('.'))}
        self.excluded_trees = {r['host'].lower().rstrip('.') for r in rows if r.get('subtree') is True}
        self.denied = []
        for cidr in scope.get('deny_ranges') or []:
            try:
                self.denied.append(ipaddress.ip_network(str(cidr), strict=False))
            except ValueError:
                continue
        try:  # this machine's own deny list (CVENGINE_SENTINEL_DENY_RANGES) joins the task's: an old server that sends none still cannot aim bbot at them
            self.denied.extend(n for n in floor.denied_ranges() if n not in self.denied)
        except floor.Denied as exc:
            raise RunError(f'refused: {exc}') from None
        self.internal = internal

    def blacklist(self):
        """What bbot must never touch: the denied ranges, the excluded names (each with what is under it) and this Sentinel's floor."""
        nets = [*self.denied, *floor.ALWAYS_DENIED, *(() if self.internal else floor.PRIVATE)]
        # A single address is written bare, never as a /32 or /128. bbot sorts its blacklist by a (size, text) key, and a one-address network sorts
        # as size 0: it ties with the (0, 0) key of the regex entry the kitchen-sink preset adds to the blacklist (``RE:/.*(sign|log)[_-]?out``), the
        # tie falls through to comparing the text with the 0, and bbot dies at start with ``TypeError: '<' not supported between 'int' and 'str'``
        # (bbot/scanner/target.py, Target.add) before it scans anything. The bare address is the same host and sorts as size -1.
        return sorted({str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n) for n in nets}) + sorted(self.excluded) + sorted(floor.DENIED_NAMES)

    def address(self, value):
        try:
            ip = ipaddress.ip_address(str(value).strip().strip('[]'))
        except ValueError:
            return None
        if floor.denied_by(ip, self.denied) is not None:  # also an IPv4 hidden in an IPv6 address (mapped, 6to4, NAT64)
            return None
        return ip.compressed

    def name(self, value):
        name = str(value or '').strip().lower().rstrip('.')
        if not name or len(name) > 253 or not _NAME.match(name):
            return None
        if not any(name == d or (not self.exact and name.endswith('.' + d)) for d in self.domains):
            return None
        if name in self.excluded or any(name.endswith('.' + t) for t in self.excluded_trees):
            return None
        return name

    def host(self, value):
        text = str(value or '').strip()
        return self.address(text) if text and (':' in text or text.replace('.', '').isdigit()) else self.name(text)

    def url(self, value):
        if not isinstance(value, str) or not value or len(value) > 2000:
            return None
        try:
            parts = urlsplit(value)
            host = parts.hostname
        except ValueError:
            return None
        if parts.scheme not in ('http', 'https') or not host or parts.username or parts.password or self.host(host) is None:
            return None
        return value


# --- what bbot reports, as batches ------------------------------------------------------------------------------------------------------

def _text(value, limit):
    return ''.join(c for c in str(value or '') if c.isprintable())[:limit]


def _finding_port(*candidates):
    """The port a FINDING is about: the payload's, the event's, else the one its URL names (explicit, or 443 and 80 for https and http); ``None`` when none is a port."""
    for value in candidates[:2]:
        if isinstance(value, str) and value.isdigit():
            value = int(value)
        if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535:
            return value
    try:
        parts = urlsplit(candidates[2]) if candidates[2] else None
        return (parts.port or {'https': 443, 'http': 80}.get(parts.scheme)) if parts else None
    except ValueError:
        return None


def _payload(event):
    data = event.get('data')
    return data if data is not None else event.get('data_json')


def _label(etype, payload, host):
    if isinstance(payload, str):
        return payload
    if isinstance(payload, dict):
        if etype == 'TECHNOLOGY':
            return f"{payload.get('technology', '?')} on {payload.get('host') or host or '?'}"
        if etype == 'WAF':
            return f"WAF {str(payload.get('waf') or '?')[:80]} on {payload.get('host') or host or '?'}"
        if etype in ('FINDING', 'VULNERABILITY'):
            return str(payload.get('description') or payload.get('name') or 'finding')[:200]
        if etype == 'ASN':
            return f"AS{payload.get('asn', '?')} {payload.get('name', '')}".strip()
        return str(payload.get('url') or payload.get('host') or next(iter(payload.values()), ''))[:200]
    return host or ''


def _is_wildcard(name, tags):
    """True for the name bbot makes up for a wildcard zone (``_wildcard.<parent>``, a label that starts ``_wildcard``) and for a name bbot tagged exactly ``wildcard``
    (it resolves only through the zone's catch-all answer; ``wildcard-domain`` marks the zone that has one, which is a real name): neither is a host, and every later stage would scan it and see the same answer."""
    labels = name.lower().split('.')
    return any(label.startswith('_wildcard') for label in labels) or any(str(t).lower() == 'wildcard' for t in (tags or []) if isinstance(t, str))


def _status(tags):
    for tag in tags or []:
        if isinstance(tag, str) and tag.startswith('status-') and tag[7:].isdigit() and len(tag) <= 10:
            return int(tag[7:])
    return 0


def _image_type(raw):
    return next((kind for magic, kind in IMAGE_TYPES if raw.startswith(magic)), None)


MAX_FILENAME = 120  # the contract's bound on a screenshot's file name
IMAGE_EXTENSIONS = {'image/png': ('png',), 'image/jpeg': ('jpg', 'jpeg')}  # the server keeps a screenshot only when its extension is its type's


def _screenshot_name(basename, kind):
    """A contract-safe file name for a screenshot of type ``kind``: unsafe characters become ``_``, a long name loses the end of its stem, never its
    extension, and a name whose extension is not the picture's type (or that has none) gets the type's own (``.png``, ``.jpg``). The server drops a
    screenshot whose extension does not match its content type, so a name cut at 120 characters must still end in it."""
    stem, dot, ext = _FILENAME.sub('_', basename).lstrip('.').rpartition('.')
    if not dot:
        stem, ext = ext, ''
    if ext.lower() not in IMAGE_EXTENSIONS[kind]:
        stem, ext = (f'{stem}.{ext}' if dot and stem else stem or ext), IMAGE_EXTENSIONS[kind][0]
    stem = stem.rstrip('.')[:MAX_FILENAME - len(ext) - 1].rstrip('.') or 'screenshot'
    return f'{stem}.{ext}'


class Collector:
    """Folds bbot's JSON events into what has not been sent yet, held to the scope, and cuts it into batches no list of which is over its cap."""

    def __init__(self, policy, scan_dir):
        self.policy, self.scan_dir = policy, scan_dir  # scan_dir: bbot's output directory (-o), where its scans' screenshots are written
        self.pending = {key: [] for key in LIMITS}
        self.seen = {key: set() for key in LIMITS if key not in ('findings', 'http', 'screenshots')}
        self.hosts = {}  # event id -> host, so a child event links to its parent's host
        self.scan_name = ''
        self.web_events = {'URL': 0, 'HTTP_RESPONSE': 0}
        self.sent_events = self.sent_http = self.sent_screenshots = 0
        self.found_any = False
        self.cuts = Cuts()  # what the run's caps and clips left out: the result's ``cuts`` (contract 5)
        self.capped_events = set()  # events past the cap already counted, so a repeated one is counted once
        self.sent_assets = 0

    def _t(self, what, value, limit):
        """``_text`` that counts the characters a clip removes."""
        text = ''.join(c for c in str(value or '') if c.isprintable())
        self.cuts.chars(what, limit, len(text) - limit)
        return text[:limit]

    def _add(self, key, item, dedupe=None):
        marker = dedupe if dedupe is not None else item
        if key in self.seen:
            if marker in self.seen[key]:
                return
            self.seen[key].add(marker)
        self.pending[key].append(item)
        self.found_any = True

    def waiting(self):
        return sum(len(v) for v in self.pending.values())

    def add(self, event):
        """Fold one decoded bbot event in. Anything outside the scope, or that bbot itself marks as a neighbour (``scope_distance`` above 0), is
        dropped."""
        if not isinstance(event, dict):
            return
        etype, payload, host = event.get('type'), _payload(event), event.get('host')
        if etype == 'SCAN' and not self.scan_name and isinstance(payload, dict) and _SCAN_NAME.match(str(payload.get('name') or '')):
            self.scan_name = payload['name']
        distance = event.get('scope_distance') or 0
        if etype in ASSET_TYPES or (etype == 'DNS_NAME' and distance > 0):
            self._asset(etype, payload, event)
        if distance > 0:
            if etype == 'FINDING' and event.get('module') == 'trufflehog' and isinstance(payload, dict):
                self._downloaded_secret(payload, host)
            return
        if etype in self.web_events:
            self.web_events[etype] += 1
        host = str(host) if isinstance(host, (str, int)) else ''
        if host and event.get('id'):
            self.hosts[str(event['id'])[:200]] = host
        parent_host = self.hosts.get(str(event.get('parent') or ''), '')
        p = self.policy
        if etype == 'DNS_NAME' and isinstance(payload, str):
            name = p.name(payload)
            if name and _is_wildcard(name, event.get('tags')):
                name = ''  # a name that only resolves because its zone answers everything is not a host (review M5)
            if name:
                self._add('subdomains', name)
                for ip in event.get('resolved_hosts') or []:
                    address = p.address(ip) if isinstance(ip, str) else None
                    if address:
                        self._add('ips', address)
                        self._add('resolutions', {'name': name, 'ip': address}, (name, address))
        elif etype == 'IP_ADDRESS' and isinstance(payload, str):
            address = p.address(payload)
            if address:
                self._add('ips', address)
        elif etype == 'OPEN_TCP_PORT' and isinstance(payload, str) and ':' in payload:
            where, _, port = payload.rpartition(':')
            where = p.host(where.strip('[]'))
            if where and port.isdigit() and 1 <= int(port) <= 65535:
                self._add('ports', {'host': where, 'port': int(port)}, (where, int(port)))
        elif etype == 'URL' and isinstance(payload, str) and p.url(payload):
            self._add('urls', {'url': payload, 'status': min(_status(event.get('tags')), 999)}, payload)
        elif etype in ('TECHNOLOGY', 'WAF') and isinstance(payload, dict):
            where = p.host(payload.get('host') or host)
            name = payload.get('technology') if etype == 'TECHNOLOGY' else re.sub(r'\s*\([^)]*\)\s*$', '', str(payload.get('waf') or '')).strip()
            cpe = payload.get('cpe') if etype == 'TECHNOLOGY' else None
            if isinstance(cpe, str) and _APP_CPE.match(cpe.strip()):
                name = cpe.strip().lower()
            name = _text(name, 500)
            if where and name and name.lower() not in ('generic detection', 'unknown', 'none'):
                self._add('technologies', {'host': where, 'technology': name}, (where, name))
        elif etype == 'HTTP_RESPONSE' and isinstance(payload, dict):
            self._http(payload, host)
        elif etype == 'WEBSCREENSHOT' and isinstance(payload, dict):
            self._screenshot(payload, host)
        if etype in ('FINDING', 'VULNERABILITY') and isinstance(payload, dict):
            self._finding(payload, host, event.get('module'), event.get('port'))
        edge_host, parent = p.host(host), p.host(parent_host)
        if edge_host and parent and edge_host != parent:
            self._add('edges', {'parent': parent, 'child': edge_host}, (parent, edge_host))
        if etype in INTERESTING and (not host or p.host(host)) and (not parent_host or p.host(parent_host)):
            label = self._t('label', _label(etype, payload, host), 500)
            if self.sent_events + len(self.pending['events']) < MAX_EVENTS:
                self._add('events', {'type': etype, 'label': label, 'host': host[:500].lower(), 'parent_host': parent_host[:500].lower(),
                                     'module': _text(event.get('module'), 64)}, (etype, label))
            elif (etype, label) not in self.seen['events'] and (etype, label) not in self.capped_events:  # past the cap: counted, not stored
                if len(self.capped_events) < 200000:
                    self.capped_events.add((etype, label))
                self.cuts.items('events', MAX_EVENTS, 1)

    def _http(self, payload, host):
        url = payload.get('url')
        if not self.policy.url(url):
            return
        if self.sent_http + len(self.pending['http']) >= MAX_HTTP:
            self.cuts.items('http', MAX_HTTP, 1)
            return
        parts = urlsplit(url)
        where = self.policy.host(payload.get('host') or parts.hostname or host)
        if not where:
            return
        headers = payload.get('header') if isinstance(payload.get('header'), dict) else {}
        lowered = {str(k).lower().replace('_', '-'): v for k, v in headers.items()}

        def header(name):
            value = lowered.get(name, '')
            return str(value[0] if isinstance(value, list) and value else value)

        def number(value, high):
            try:
                value = int(value or 0)
            except (TypeError, ValueError):
                return 0
            return value if 0 <= value <= high else 0
        port = number(payload.get('port') or parts.port or (443 if parts.scheme == 'https' else 80), 65535)
        self._add('http', {'host': where, 'url': url, 'port': port, 'status': number(payload.get('status_code'), 999),
                           'title': self._t('title', payload.get('title'), 500), 'webserver': self._t('webserver', payload.get('webserver') or header('server'), 300),
                           'content_type': self._t('content_type', payload.get('content_type') or header('content-type'), 200),
                           'location': self._t('location', payload.get('location') or header('location'), 500)})

    def _finding(self, payload, host, module, event_port=None):
        description = str(payload.get('description') or payload.get('name') or 'Finding')
        where = str(payload.get('host') or host or '').lower()
        url = payload.get('url') if isinstance(payload.get('url'), str) else ''
        if (where and not self.policy.host(where)) or (url and not self.policy.url(url)):
            return
        severity = SEVERITIES.get(str(payload.get('severity', 'INFO')).upper(), 0)
        name = _text(description.split(' - ')[0].split(': ')[0], 200).strip() or 'Finding'
        row = {'name': name, 'informational': severity == 0, 'severity': severity, 'host': self.policy.host(where) if where else '',
               'url': url, 'description': self._t('description', description, 4000), 'module': _text(module, 64)}
        port = _finding_port(payload.get('port'), event_port, url)
        if port:
            row['port'] = port  # a TLS or TCP finding is about one port of the host (contract 5, optional)
        confidence = str(payload.get('confidence') or '').upper()
        if confidence in CONFIDENCES:
            row['confidence'] = confidence  # optional: bbot 3's certainty, absent from an older scanner's findings
        self._add('findings', row)

    def _downloaded_secret(self, payload, host):
        """A secret trufflehog found in something discovery downloaded from outside the scope (a repository on GitHub, an image on Docker Hub, a
        Postman collection): bbot names the provider's host, which is never in scope, but the download was reached from the organization (its own
        site, its own organization page), so the finding is the scanned domain's, with where it was found kept in the description. Nothing is
        connected to: this is bbot's report of a file it already read."""
        where = str(payload.get('host') or host or '').lower()[:253] or 'a downloaded repository'
        description = str(payload.get('description') or 'Secret found') + f' Found in a repository, image or collection discovery downloaded from {where}.'
        self._finding({**payload, 'host': self.policy.domains[0], 'url': '', 'description': description}, self.policy.domains[0], 'trufflehog')

    def _asset(self, etype, payload, event):
        """One inventory item (``assets``, see ``ASSET_TYPES``): what it is, its value and a short detail. Never a target: the server keeps them as the
        organization's inventory and every scan of one still passes its own scope gate."""
        if self.sent_assets + len(self.pending['assets']) >= MAX_ASSETS:
            self.cuts.items('assets', MAX_ASSETS, 1)
            return
        module = _text(event.get('module'), 64)
        tags = [t for t in event.get('tags') or [] if isinstance(t, str)]

        def add(kind, value, detail=None):
            value = _text(value, 500).strip()
            if value:
                item = {'kind': kind, 'value': value, 'module': module, 'detail': detail or {}}
                self._add('assets', item, (kind, value.lower()))

        def names(values):
            return [_text(v, 253).lower() for v in (values if isinstance(values, list) else [])[:_ASSET_LIST] if isinstance(v, str) and v]
        if etype == 'DNS_NAME':
            name = str(payload or '').strip().lower().rstrip('.')
            if 'affiliate' in tags and _NAME.match(name) and not self.policy.name(name):
                add('affiliate_domain', name, {'source': module})
        elif etype == 'AZURE_TENANT' and isinstance(payload, dict):
            domains = names(payload.get('domains'))
            add('azure_tenant', payload.get('tenant-id') or payload.get('tenant_id') or '',
                {'names': names(payload.get('tenant-names') or payload.get('tenant_names')), 'domains': domains})
            for domain in domains:
                if _NAME.match(domain) and not self.policy.name(domain):
                    add('affiliate_domain', domain, {'source': 'azure_tenant'})
        elif etype == 'STORAGE_BUCKET' and isinstance(payload, dict):
            add('storage_bucket', payload.get('url') or payload.get('name') or '',
                {'name': _text(payload.get('name'), 253), 'provider': next((t[6:] for t in tags if t.startswith('cloud-') and len(t) < 40), '')})
        elif etype == 'CODE_REPOSITORY' and isinstance(payload, dict):
            add('code_repository', payload.get('url') or '', {'type': next((t for t in tags if t in ('git', 'docker', 'postman')), '')})
        elif etype == 'EMAIL_ADDRESS' and isinstance(payload, str):
            found = _EMAIL.match(payload.strip())
            if found and self.policy.name(found.group(1)):  # an address at one of the organization's own names
                add('email', payload.strip().lower())
        elif etype == 'ASN' and isinstance(payload, dict) and str(payload.get('asn') or '').isdigit():
            subnets = [_text(n, 50) for n in (payload.get('subnets') if isinstance(payload.get('subnets'), list) else [])[:_ASSET_LIST] if isinstance(n, str)]
            add('asn', f"AS{payload['asn']}", {'name': _text(payload.get('name'), 200), 'description': _text(payload.get('description'), 200),
                                              'country': _text(payload.get('country'), 10), 'subnets': subnets})

    def _screenshot(self, payload, host):
        """A gowitness screenshot bbot wrote under its scan directory: read, checked to be the PNG or JPEG it looks like and at most 2 MiB, and kept
        for the next batch. A path outside the scan directory (event fields are tool output) is never read."""
        if not self.scan_name:
            return
        if self.sent_screenshots + len(self.pending['screenshots']) >= MAX_SCREENSHOTS:
            self.cuts.items('screenshots', MAX_SCREENSHOTS, 1)
            return
        where = self.policy.host(host or urlsplit(str(payload.get('url') or '')).hostname)
        rel = payload.get('path')
        if not where or not isinstance(rel, str) or not rel:
            return
        base = os.path.realpath(os.path.join(self.scan_dir, self.scan_name))
        source = os.path.realpath(os.path.join(base, rel))
        if not source.startswith(base + os.sep) or not os.path.isfile(source) or os.path.getsize(source) > MAX_SCREENSHOT_BYTES:
            return
        try:
            with open(source, 'rb') as handle:
                raw = handle.read(MAX_SCREENSHOT_BYTES + 1)
        except OSError:
            return
        kind = _image_type(raw)
        if not raw or len(raw) > MAX_SCREENSHOT_BYTES or kind is None:
            return
        name = _screenshot_name(os.path.basename(source), kind)
        self._add('screenshots', {'host': where, 'url': self.policy.url(payload.get('url')) or '', 'filename': name, 'content_type': kind,
                                  'data': base64.b64encode(raw).decode('ascii')})

    def take(self, seq):
        """The next batch (``seq`` set), at most each list's cap; what does not fit stays for the one after."""
        body = {'seq': seq}
        if self.scan_name:
            body['scan_name'] = self.scan_name
        for key, cap in LIMITS.items():
            body[key], self.pending[key] = self.pending[key][:cap], self.pending[key][cap:]
        self.sent_events += len(body['events'])
        self.sent_http += len(body['http'])
        self.sent_screenshots += len(body['screenshots'])
        self.sent_assets += len(body['assets'])
        return body


# --- talking to the server ---------------------------------------------------------------------------------------------------------------

def _retryable(exc):
    if isinstance(exc, requests.RequestException):
        return True
    status = getattr(exc, 'status', None)
    return isinstance(status, int) and (status >= 500 or status == 429)


class Sender:
    """Posts batches in order, each until the server takes it."""

    def __init__(self, client, task_id, halted=None, sleep=None, secrets=()):
        self.client, self.task_id, self.seq = client, task_id, 0
        self.secrets = list(secrets)  # key values masked in every batch before it leaves this machine
        self.halted = halted or threading.Event()
        self.sleep = sleep or (lambda seconds: self.halted.wait(seconds))

    def send(self, body):
        seq = self.seq + 1
        body['seq'] = seq
        body = scrub(body, self.secrets)
        give_up_at, delay = time.monotonic() + POST_GIVE_UP_SECONDS, 1.0
        while True:
            try:
                self.client.call('POST', f'sentinel/tasks/{self.task_id}/partial', body)
                self.seq = seq  # taken, or a duplicate of one already taken (a retry whose answer was lost): either way the next is seq + 1
                return
            except (httpclient.ApiError, requests.RequestException) as exc:
                status = getattr(exc, 'status', None)
                if status in (404, 409):
                    raise Stopped(str(exc)) from None
                if not _retryable(exc):
                    raise RunError(f'the server refused a batch of results: {exc}') from None
                if time.monotonic() + delay > give_up_at:
                    raise RunError(f'could not deliver a batch of results for {int(POST_GIVE_UP_SECONDS)} seconds: {exc}') from None
                logger.warning('could not deliver batch %s of task %s (%s); retrying in %.0fs', seq, self.task_id, exc, delay)
                if self.sleep(delay * random.uniform(0.75, 1.0)):
                    raise Stopped('the Sentinel is shutting down') from None
                delay = min(POST_MAX_DELAY, delay * 2)


def read_keys(client, task_id):
    """The project's API keys for bbot's modules (``{modules: {...}}``) through the single-use secure read, or ``{}`` when they cannot be read (the
    run goes on without them; bbot then skips the modules that need one)."""
    try:
        reply = client.call('POST', f'sentinel/tasks/{task_id}/secret')
    except (httpclient.ApiError, requests.RequestException) as exc:
        logger.warning('could not read the API keys of task %s (%s); running without them', task_id, exc)
        return {}
    config = reply.get('bbot_config') if isinstance(reply, dict) else None
    modules = config.get('modules') if isinstance(config, dict) else None
    if not isinstance(modules, dict):
        return {}
    clean = {}
    for module, options in modules.items():
        if isinstance(module, str) and _MODULE.match(module) and isinstance(options, dict):
            kept = {k: v for k, v in options.items() if isinstance(k, str) and _MODULE.match(k) and isinstance(v, str) and v and len(v) <= 4096}
            if kept:
                clean[module] = kept
    return {'modules': clean} if clean else {}


WORK_PREFIX = 'cvengine-bbot-'


def scrub(value, secrets):
    """``value`` (a batch, a result: nested dicts, lists and strings) with every key masked in every string, keys and values alike. A screenshot's
    ``data`` is image bytes, not text, and is passed as is."""
    if not secrets:
        return value
    if isinstance(value, str):
        return redact(value, secrets)
    if isinstance(value, list):
        return [scrub(v, secrets) for v in value]
    if isinstance(value, dict):
        return {(redact(k, secrets) if isinstance(k, str) else k): (v if k == 'data' and isinstance(v, str) and 'content_type' in value else scrub(v, secrets))
                for k, v in value.items()}
    return value


def sweep_stale(root=None):
    """Remove the key and scan directories a run that crashed (a kill, a power loss) left in the temp directory: they hold a keys file. Called once
    at start, before any task runs, by the Sentinel that owns this temp directory. Only plain directories this user owns are touched. Returns how many
    were removed."""
    root = root or tempfile.gettempdir()
    removed = 0
    try:
        names = os.listdir(root)
    except OSError:
        return 0
    for name in names:
        path = os.path.join(root, name)
        try:
            info = os.lstat(path)
            if not name.startswith(WORK_PREFIX) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
                continue
        except OSError:
            continue
        shutil.rmtree(path, ignore_errors=True)
        removed += not os.path.exists(path)
    if removed:
        logger.info('removed %d stale bbot work director%s left by an earlier run', removed, 'y' if removed == 1 else 'ies')
    return removed


def secrets_of(config):
    return [v for options in (config.get('modules') or {}).values() for v in options.values()]


def redact(text, secrets):
    for secret in sorted(secrets, key=len, reverse=True):
        text = text.replace(secret, '***')
        for part in secret.split(':'):
            if len(part) >= 6:
                text = text.replace(part, '***')
    return text


# --- running bbot ------------------------------------------------------------------------------------------------------------------------

def is_deep(target):
    """Whether ``target`` is a deep discovery (mode ``deep`` or the kitchen-sink preset). One such run peaks near the whole 2 GB a Sentinel container is
    given, and three started together were killed by the kernel (-9), so the daemon runs them one at a time (``Daemon._deep_bbot``)."""
    if not isinstance(target, dict):
        return False
    presets = target.get('presets')
    return target.get('mode') == 'deep' or (isinstance(presets, (list, tuple)) and 'kitchen-sink' in presets)


def build_command(target, out_dir, blacklist_file, keys_file=None, keys=None):
    """The bbot command line for ``target`` (``$defs/targets/bbot_discovery``): what the server's own local run of the same mode runs. Every value is
    checked against the contract's enums and patterns: nothing from the task reaches the command line as free text but the target's domain, which
    must be a plain host name."""
    try:  # a plain host name (each label starts and ends with a letter or digit, so nothing reads as an option), never a local or metadata name
        domain = floor.check_host(str(target.get('domain') or ''), internal=True, resolve=False)
    except floor.ScopeError:
        raise RunError('the task target is not a host name') from None
    if not _NAME.match(domain):
        raise RunError('the task target is not a host name')
    presets = [p for p in target.get('presets') or [] if p in _PRESETS] or ['subdomain-enum']
    flags = [f for f in target.get('require_flags') or [] if f in _FLAGS]
    exclude = [m for m in target.get('exclude_modules') or [] if isinstance(m, str) and _EXCLUDE.match(m) and m not in _REMOVED_MODULES]
    scope = target.get('scope') if isinstance(target.get('scope'), dict) else {}
    if (scope.get('bounty') is True or target.get('trufflehog') is not True) and 'trufflehog' not in exclude:
        exclude.append('trufflehog')  # it verifies a found secret against its issuer: never for a bug bounty project, never unless allowed
    keyed = (keys or {}).get('modules') if isinstance((keys or {}).get('modules'), dict) else {}
    exclude += [m for m in _HELD_OUT + tuple(m for m in _NEEDS_KEY if not (isinstance(keyed.get(m), dict) and keyed[m].get('api_key'))) if m not in exclude]
    modules = [m for m in dict.fromkeys(target.get('modules') or []) if m in _EXTRA_MODULES and m not in exclude]
    modules += [m for m in _KEY_ADDS_MODULE if isinstance(keyed.get(m), dict) and any(keyed[m].values()) and m not in exclude and m not in modules]
    cmd = [BBOT_BIN, '-t', domain, '-p', *presets, *([keys_file] if keys_file else [])]
    if modules:
        cmd += ['-m', *modules]
    if exclude:
        cmd += ['-em', *exclude]
    threads = max([_DNS_THREADS.get(p, _DNS_THREADS_OTHER) for p in presets])
    cmd += ['-c', f'dns.threads={threads}', f'dns.max_concurrency={threads}', f'dns.brute_rate_limit={_BRUTE_RATE}', f'dns.brute_retries={_BRUTE_RETRIES}',
            f'web.http_rate_limit={_HTTP_RATE}', f'modules.baddns.enabled_submodules={_BADDNS}', 'modules.lightfuzz.avoid_wafs=always', *_WAF_BYPASS]
    if target.get('strict_scope') is True:
        cmd.append('--strict-scope')
    if flags:
        cmd += ['-rf', ','.join(flags)]
    if target.get('force') is True:
        cmd.append('--force')
    # --no-deps: this image installs every module's dependencies when it is built and a running Sentinel has no root and no sudo. Without it bbot
    # looks up each module in its own record of installed dependencies, which is keyed by (among other things) the container's hostname, finds
    # none, and tries to install as root: ``PermissionError: Permission denied: 'sudo'`` before it has scanned anything.
    return cmd + ['--no-deps', '-b', blacklist_file, '-o', out_dir, '--json', '-y', '--no-color']


_NEEDS_ROOT = re.compile(r"Permission denied: 'sudo'|No such file or directory: 'sudo'|needs root privileges to install its dependencies", re.I)


def start_failure(lines):
    """A plain sentence for a bbot that could not start for a cause this Sentinel knows (bbot's own text is a Python traceback), or ''."""
    text = '\n'.join(lines)
    if _NEEDS_ROOT.search(text):
        found = re.search(r'Installing dependencies for module "(\w+)"|Module "(\w+)" needs root', text)
        module = (found.group(1) or found.group(2)) if found else ''
        return ('bbot cannot start: it tried to install a module dependency' + (f' ({module})' if module else '') +
                ' and that needs root, which this Sentinel does not have. The image lacks something bbot needs; update or rebuild it')
    return ''


_EXC_LINE = re.compile(r'^(?:[A-Za-z_][\w.]*\.)?[A-Za-z_]\w*(?:Error|Exception|Exit|Interrupt|Warning)\b: .+|^\[(?:ERRR|CRIT)\] Unhandled exception: .+')
_FRAME = re.compile(r'File "[^"]*?/site-packages/([^"]+)", line (\d+), in (\w+)')
_MODULE_ERROR = re.compile(r'Error in (\w+)\.(\w+)')


def crash_summary(lines):
    """What a bbot that died says it died of, from the tail of its error stream: the exception line, and where (the last bbot or library frame of
    the traceback, or the module bbot names in ``Error in <module>.<hook>``). bbot's own last line is often only a log line, so the cause is looked
    up in the whole tail. '' when the tail holds no exception."""
    exception = next((ln.strip() for ln in reversed(lines) if _EXC_LINE.match(ln.strip())), '')
    if not exception:
        return ''
    exception = re.sub(r'^\[(?:ERRR|CRIT)\] Unhandled exception: ', 'Unhandled exception: ', exception)
    where = ''
    for ln in reversed(lines):
        found = _FRAME.search(ln)
        if found:
            where = f'{found.group(1)}:{found.group(2)} in {found.group(3)}'
            break
    module = next((f'{m.group(1)}.{m.group(2)}' for ln in reversed(lines) for m in [_MODULE_ERROR.search(ln)] if m), '')
    return exception[:150] + (f' [at {where}]' if where else '') + (f' [module {module}]' if module and not where else '')


def _stop(proc):
    try:
        os.killpg(proc.pid, 15)
        proc.wait(timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        try:
            os.killpg(proc.pid, 9)
        except OSError:
            pass


class _Handle:
    def __init__(self, proc):
        self.proc = proc

    def poll(self):
        return self.proc.poll()

    def kill(self):
        _stop(self.proc)


def run_bbot_discovery(target, client, task_id, register=None, internal=False, halted=None, popen=subprocess.Popen):
    """Run the discovery a task describes, posting batches as it goes; returns the final result (``outcome: done``). Raises ``Stopped`` when the
    server ended the task (nothing is to be reported) and ``RunError`` when bbot could not run, or failed before it found anything."""
    if not isinstance(target, dict):
        raise RunError('the task target is not an object')
    policy = Policy(target.get('scope'), internal=internal)
    timeout = target.get('timeout_seconds') if isinstance(target.get('timeout_seconds'), int) and not isinstance(target.get('timeout_seconds'), bool) else 21600
    timeout = max(60, min(86400, timeout))
    keys = read_keys(client, task_id) if target.get('api_keys') is True else {}
    secrets = secrets_of(keys) if keys else []
    try:  # the built-in scanner's egress proxy (client.egress), as the server's own bbot run used it: bbot's web.http_proxy, in the private file
        proxy = egress.for_tool('bbot', [str(target.get('domain') or '')])
    except egress.ProxyUnavailable as exc:
        raise RunError(str(exc)) from None
    config = {**keys, **({'web': {'http_proxy': proxy[0]}} if proxy else {})}
    secrets += [proxy[0]] if proxy else []
    work = tempfile.mkdtemp(prefix=WORK_PREFIX)  # 0700: the key file and bbot's scan output live here and go with it
    sender = Sender(client, task_id, halted=halted, secrets=secrets)
    problems, hard_failures, stderr_tail = [], [], collections.deque(maxlen=200)
    try:
        blacklist_file = os.path.join(work, 'blacklist.txt')
        with open(blacklist_file, 'w', encoding='utf-8') as handle:
            handle.write('\n'.join(policy.blacklist()) + '\n')
        keys_file = None
        if config:
            keys_file = os.path.join(work, 'keys.yml')  # JSON is YAML: bbot reads the preset as is
            fd = os.open(keys_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                json.dump({'config': config}, handle)
        out_dir = os.path.join(work, 'scans')
        os.mkdir(out_dir, 0o700)
        collector = Collector(policy, out_dir)
        proc = popen(build_command(target, out_dir, blacklist_file, keys_file, keys), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                     bufsize=1, start_new_session=True)
        if register is not None:
            register(_Handle(proc))

        def drain_stderr():
            for line in proc.stderr:
                line = redact(line.rstrip('\n'), secrets)
                stderr_tail.append(line[:500])
                for pattern, sink in ((_SOFT_FAIL, problems), (_HARD_FAIL, hard_failures)):
                    found = pattern.search(line)
                    if found and len(sink) < 50 and found.group(1) not in [m for m, _ in sink]:
                        sink.append((found.group(1)[:64], found.group(2).strip()[:200]))
        reader = threading.Thread(target=drain_stderr, name=f'bbot-stderr-{task_id}', daemon=True)
        reader.start()
        timed_out = threading.Event()

        def on_timeout():
            if proc.poll() is None:
                timed_out.set()
                _stop(proc)
        timer = threading.Timer(timeout, on_timeout)
        timer.daemon = True
        timer.start()
        last_flush = time.monotonic()
        try:
            for line in proc.stdout:
                line = line.strip()
                if line.startswith('{'):
                    try:
                        collector.add(json.loads(line))
                    except (ValueError, RecursionError):
                        continue
                if collector.waiting() >= FLUSH_ITEMS or (collector.waiting() and time.monotonic() - last_flush >= FLUSH_SECONDS):
                    while collector.waiting():
                        sender.send(collector.take(sender.seq + 1))
                    last_flush = time.monotonic()
        except BaseException:
            _stop(proc)
            raise
        finally:
            timer.cancel()
            if proc.poll() is None:
                _stop(proc)
            proc.wait()
            reader.join(timeout=5)
        while collector.waiting():
            sender.send(collector.take(sender.seq + 1))
        incomplete = ''
        if timed_out.is_set():
            incomplete = f'bbot reached its time limit of {timeout} seconds'
        elif proc.returncode not in (0, None):
            reason = crash_summary(stderr_tail) or next((ln for ln in reversed(stderr_tail) if ln.strip()), 'no error output')
            logger.error('bbot of task %s exited with status %s; the end of its error stream:\n%s', task_id, proc.returncode, '\n'.join(stderr_tail))
            incomplete = ('bbot was killed, almost always for lack of memory' if proc.returncode in (-9, 137)
                          else start_failure(stderr_tail) or f'bbot exited with status {proc.returncode}: {reason}')[:300]
        elif not collector.found_any and any(_CONFIG_REJECTED.search(ln) for ln in stderr_tail):
            incomplete = 'bbot refused its configuration and scanned nothing'
        if incomplete and not collector.found_any:
            raise RunError(incomplete)
        if timed_out.is_set():
            collector.cuts.time('time_limit', timeout)
        result = {'outcome': 'done', 'partials': sender.seq, 'mode': target.get('mode') if target.get('mode') in ('passive', 'standard', 'deep') else 'passive',
                'incomplete': incomplete[:300], 'scan_name': collector.scan_name, 'web_events': dict(collector.web_events),
                'problems': [{'module': m, 'reason': r} for m, r in problems if _MODULE.match(m)],
                'hard_failures': [{'module': m, 'reason': r} for m, r in hard_failures if _MODULE.match(m)]}
        if collector.cuts:
            result['cuts'] = collector.cuts.as_list()  # a capped list, a clipped text or the time limit: said, never silent (contract 5)
        return scrub(result, secrets)
    except RunError as exc:
        raise RunError(redact(str(exc), secrets)) from None
    finally:
        shutil.rmtree(work, ignore_errors=True)
