"""The scan policy both sides of the wire share: the command-line flags every tool runs with (and the builders that put them together), the
reviewed NSE scripts, the UDP port list, the extra and closed probe ports, the nuclei exclusion floor (``-etags dos``), ``host_of`` and the
limits that mirror the cvENGINE server's own. The Sentinel's runners (``client.tools``) build their argv from these, and the server builds its
local runs, its targets and reads results with the same values, so a flag changed here changes it for both.

Nothing in here runs a tool or reads the environment: it is data and pure functions. A setting the server reads from its environment (the UDP
port list, the packet rate) is passed in by the caller.
"""
import ipaddress
import re
from urllib.parse import urlparse

from . import printers

MAX_TARGETS = 64  # matches agentapi.sentinel_broker.MAX_ADDRESSES: a task never names more than this many

NAABU_FLAGS = ['-p', '-', '-rate', '1000', '-retries', '2', '-c', '25', '-warm-up-time', '2', '-json', '-silent', '-nc']
# --- nuclei ------------------------------------------------------------------------------------------------------------
NUCLEI_SEVERITIES = 'info,low,medium,high,critical'  # what a run reports when the task names no severities ('unknown' is left out)
# The exclusion floor for every nuclei run, local or on a Sentinel: denial-of-service templates never run, whatever tags were asked for.
NUCLEI_EXCLUDED_TAGS = ('dos',)
# Templates that send credentials (vendor default logins, brute force) never run unless a person turned them on: the task says so with
# ``allow_credential_checks`` (the server's "Allow checks that send credentials" setting, off unless set). Without it they are in the exclusion of
# every web and local run, and a targeted tag filter never names them. The service-port runs never send credentials, whatever the task says.
NUCLEI_CREDENTIAL_TAGS = ('default-login', 'bruteforce')
NUCLEI_EXCLUDE_FLAGS = ['-etags', ','.join((*NUCLEI_EXCLUDED_TAGS, *NUCLEI_CREDENTIAL_TAGS))]
# No -ni: the out-of-band (OAST) templates run. nuclei registers with an interactsh server and a template that asks the target to call back (blind
# RCE, SSRF, Log4Shell class: in v10.5.4, 549 templates the default policy approves, 432 of them CVE checks and 145 tagged kev) matches only when that call arrives. Which server
# is used is ``nuclei_oast_flags``'s choice, from the Sentinel's own setting.
_NUCLEI_RUN = ['-jsonl', '-silent', '-duc', '-nc', '-rl', '150', '-c', '40', '-timeout', '10', '-retries', '1']
# A Sentinel's run. The raw request and response are kept (no -omit-raw): parse_nuclei_jsonl keeps them, clipped and with credentials redacted,
# as the evidence of a finding (review M2). The severity filter is the task's own (client.tools adds -severity only when the task names one).
NUCLEI_FLAGS = [*_NUCLEI_RUN, *NUCLEI_EXCLUDE_FLAGS]
# The server's local run: the default severities up front, raw pairs kept (it stores the matching request and response).
NUCLEI_BASE_FLAGS = ['-severity', NUCLEI_SEVERITIES, *_NUCLEI_RUN, *NUCLEI_EXCLUDE_FLAGS]
# A lighter run for when the normal one was stopped for lack of memory: fewer hosts in parallel, a gentler rate.
NUCLEI_LIGHT_FLAGS = {'-rl': '50', '-c': '10'}
NUCLEI_TECH_FLAGS = ['-tags', 'tech']

# --- nuclei: out-of-band (OAST) checks through interactsh ----------------------------------------------------------------
# With no server named, nuclei uses ProjectDiscovery's public interactsh pool (oast.pro, oast.live, oast.site, oast.online, oast.fun, oast.me): the
# OAST templates work out of the box, and the pool sees the callback each one triggers (a random subdomain, and the request the target made to it). A
# self-hosted interactsh-server keeps those callbacks on a machine the owner runs. ``off`` turns the OAST templates off (``-ni``).
NUCLEI_OAST_OFF = ('off', 'none', 'no', 'false', '0')
_OAST_HOST = r'(?:https?://)?[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::[0-9]{1,5})?/?'
_OAST_SERVERS = re.compile(rf'{_OAST_HOST}(?:,{_OAST_HOST}){{0,9}}')
_OAST_TOKEN = re.compile(r'[A-Za-z0-9._~+/=:][A-Za-z0-9._~+/=:-]{0,255}')  # never a leading '-': nuclei would read it as a flag


def nuclei_oast_problem(server=None, token=None):
    """Why the interactsh setting cannot be used, or ''. A server is a host name or ``http(s)://host[:port]``, or up to ten of them separated by commas
    (nuclei's own form); a token is one printable word. ``off`` is a valid setting."""
    server, token = str(server or '').strip(), str(token or '').strip()
    if server.lower() in NUCLEI_OAST_OFF:
        return ''
    if server and not _OAST_SERVERS.fullmatch(server):
        return 'the interactsh server is not a host name or an http(s) URL'
    if token and not server:
        return 'an interactsh token needs the self-hosted server it belongs to'
    if token and not _OAST_TOKEN.fullmatch(token):
        return 'the interactsh token is not one printable word (letters, digits and ._~+/=:-, not starting with -)'
    return ''


def nuclei_oast_flags(server=None, token=None):
    """The interactsh flags of a nuclei run: none (nuclei's public pool) when no server is set, ``-iserver`` and, with a token, ``-itoken`` for a
    self-hosted server, and ``-ni`` (no OAST template can match) when the setting is ``off`` or unusable. An unusable setting never falls back to the public
    pool: whoever named a server of their own did not want the callbacks to reach anyone else's."""
    server, token = str(server or '').strip(), str(token or '').strip()
    if server.lower() in NUCLEI_OAST_OFF or nuclei_oast_problem(server, token):
        return ['-ni']
    if not server:
        return []
    return ['-iserver', server, *(['-itoken', token] if token else [])]

NUCLEI_DEFAULT_PORTS = (80, 443)  # the ports a bare host or address is probed on by the web templates

# --- nuclei: what speaks on a port, and how hard one service may be hit --------------------------------------------------
# A port only receives the templates of the protocol that speaks there. Before, the whole template set (11,000+ http templates and the network,
# javascript and ssl ones) was sent to every ``host:port`` of a task, so scanning a host sent tens of thousands of connections to its SSH and mail
# daemons (sshd answered "banner exchange: invalid format" and throttled new logins for the whole scan). The server labels each ``host:port`` of a task
# with one of these classes from what it observed (nmap, the http probe, the port inventory); a Sentinel that is sent no label reads the port
# number in ``NUCLEI_SERVICE_PORTS`` itself.
NUCLEI_WEB = 'web'  # an http or https service: the http and ssl templates, and every other template type that is not a raw tcp one
NUCLEI_UNKNOWN = 'unknown'  # an open port whose service has no class of its own, or that nothing says what speaks on: the generic network templates
NUCLEI_TCP_TYPES = ('tcp', 'javascript')  # nuclei's raw-socket template types (nuclei calls "network" templates "tcp"): they connect to the template's own ports
NUCLEI_NETWORK_TYPES = (*NUCLEI_TCP_TYPES, 'ssl')  # what a port that is not web may receive: never an http template
# class -> (the nuclei tags of its templates, the template types that may run on it). An empty tag list means every tag: the class is picked by type
# alone (a TLS endpoint gets the ssl templates: a handshake and what the certificate says, nothing that speaks a protocol on top).
NUCLEI_SERVICES = {
    'ssh': (('ssh', 'openssh'), NUCLEI_TCP_TYPES), 'ftp': (('ftp',), NUCLEI_TCP_TYPES), 'telnet': (('telnet',), NUCLEI_TCP_TYPES),
    'smtp': (('smtp',), NUCLEI_TCP_TYPES), 'imap': (('imap',), NUCLEI_TCP_TYPES), 'pop3': (('pop3',), NUCLEI_TCP_TYPES),
    'mysql': (('mysql',), NUCLEI_TCP_TYPES), 'postgres': (('postgres', 'postgresql'), NUCLEI_TCP_TYPES), 'mssql': (('mssql',), NUCLEI_TCP_TYPES),
    'redis': (('redis',), NUCLEI_TCP_TYPES), 'mongodb': (('mongodb',), NUCLEI_TCP_TYPES), 'memcached': (('memcached',), NUCLEI_TCP_TYPES),
    'ldap': (('ldap',), NUCLEI_TCP_TYPES), 'smb': (('smb',), NUCLEI_TCP_TYPES), 'rdp': (('rdp',), NUCLEI_TCP_TYPES), 'vnc': (('vnc',), NUCLEI_TCP_TYPES),
    'tls': ((), ('ssl',)),  # a TLS-wrapped service that is not http (smtps, imaps, pop3s, ldaps, ftps)
}
# what nmap calls them (``Port.service_name``, with a leading ``ssl/`` removed by the caller) -> class
NUCLEI_SERVICE_NAMES = {
    'ssh': 'ssh', 'ftp': 'ftp', 'telnet': 'telnet', 'smtp': 'smtp', 'submission': 'smtp', 'imap': 'imap', 'pop3': 'pop3',
    'mysql': 'mysql', 'postgresql': 'postgres', 'ms-sql-s': 'mssql', 'redis': 'redis', 'mongod': 'mongodb', 'mongodb': 'mongodb',
    'memcached': 'memcached', 'ldap': 'ldap', 'microsoft-ds': 'smb', 'netbios-ssn': 'smb', 'ms-wbt-server': 'rdp', 'vnc': 'vnc',
    'smtps': 'tls', 'imaps': 'tls', 'pop3s': 'tls', 'ldapssl': 'tls', 'ldaps': 'tls', 'ftps': 'tls',
}
# The default ports of AI model servers and agent dashboards that nmap's top thousand leaves out (the others are in it: LM Studio 1234, Open WebUI
# 3000 and 8080, AnythingLLM 3001, LiteLLM 4000, KoboldCpp 5001, vLLM 8000, llama.cpp 8080). An open one answers prompts, pulls models or runs an
# agent's tools for whoever reaches it; cvENGINE reads what answers there with its version source reads (only fixed status GETs). The fingerprint
# pass scans them (EXTRA_PORTS), and a port nmap could not name is sent the web templates (NUCLEI_SERVICE_PORTS).
AI_PORTS = (
    7860,   # Gradio apps (text-generation-webui, Stable Diffusion web UI) and Langflow
    8188,   # ComfyUI
    8265,   # Ray dashboard and Jobs API
    9119,   # Hermes Agent dashboard (Nous Research)
    11434,  # Ollama
    18789,  # OpenClaw gateway and Control UI (formerly Clawdbot, Moltbot)
)
# the IANA port of each class, read only when the port has no service name and no web evidence (an older server, a port the port scan found but
# nmap could not name); the well-known web ports are here too, so a task with no labels still sends HTTP to a web port and to nothing else
NUCLEI_SERVICE_PORTS = {
    22: 'ssh', 21: 'ftp', 23: 'telnet', 25: 'smtp', 587: 'smtp', 2525: 'smtp', 143: 'imap', 110: 'pop3', 465: 'tls', 993: 'tls', 995: 'tls',
    636: 'tls', 990: 'tls', 3306: 'mysql', 5432: 'postgres', 1433: 'mssql', 6379: 'redis', 27017: 'mongodb', 11211: 'memcached', 389: 'ldap',
    445: 'smb', 139: 'smb', 3389: 'rdp', 5900: 'vnc',
    **{p: 'web' for p in (80, 443, 3000, 8000, 8008, 8080, 8081, 8443, 8888, 9443)},
    **{p: 'web' for p in AI_PORTS},
}
# What one host:port of a non-web service receives from one task. nuclei paces only its http and dns requests (its rate limiter, ``-rl``, is called by
# the http and dns protocols and by nothing else: measured on nuclei 3.11.1, an ``-rl 2`` run opened 47 to 141 connections to one port within a tenth
# of a second), and a template that sets its own ``threads`` ignores the concurrency flags. So a Sentinel paces the connections itself: each
# template of a service runs as its own nuclei process, one at a time (-c 1, one host, one payload, one javascript runtime), and a new one starts no
# sooner than ``pause_ms`` after the previous one ended. A template that sets its own parallelism is not run. The bound on one host:port is therefore:
# one connection in flight per template run, one template run per ``pause_ms``, and ``seconds`` in all. Measured numbers are in docs/SENTINELS.md.
# ``pause_ms`` is the one value a task can raise but never lower; ``seconds`` and ``web_rate`` it can lower but never raise.
NUCLEI_SERVICE_BUDGET = {'pause_ms': 500, 'seconds': 300, 'web_rate': 25}
NUCLEI_SERVICE_FLOOR = {'seconds': 10, 'web_rate': 1}  # a task can ask for less, never for nothing
NUCLEI_SERVICE_PAUSE_MAX = 10000
# The pause a class needs of its own. OpenSSH 9.8 and later (PerSourcePenalties, on by default) adds 5 seconds of penalty to a source for each failed
# authentication and refuses the source once 15 seconds have built up. Each of the 15 javascript ssh templates opens a session and makes one authentication
# attempt with no credential (an unknown user, to read the methods the server offers), so a pause of 500 ms made a real OpenSSH 10.3 refuse the
# Sentinel after the fourth template (measured: "drop connection ... penalty: attempted authentication by invalid user"). A pause of 5.5 seconds between
# template runs keeps the penalty from building up (measured: no penalty over the whole class). The task's own pause counts when it is longer.
NUCLEI_SERVICE_CLASS_PAUSE_MS = {'ssh': 5500}
# Tags no service run ever has: the web floor (``dos``) and every template that guesses credentials, fuzzes or says it is intrusive. A credential attempt
# is off unless the owner turns it on: the same rule the OpenVAS and nmap runs follow (no brute force family, no intrusive script). The tags are only the
# first line: many credential templates carry other tags (enum, vuln, authenticated), so the Sentinel also reads each template and refuses one with
# ``payloads``, a login or an authentication step (``client.tools._paced_template``). No setting turns that on: no nuclei service run sends credentials.
NUCLEI_SERVICE_EXCLUDED_TAGS = (*NUCLEI_EXCLUDED_TAGS, *NUCLEI_CREDENTIAL_TAGS, 'fuzz', 'intrusive')
# the hosts that stop being scanned after this many failed requests (nuclei -mhe; its default is 30): a port that does not speak the protocol stops being tried
NUCLEI_SERVICE_HOST_ERRORS = 10
NUCLEI_SERVICE_SILENT_RUNS = 3  # template runs that get no answer at all before the port is given up on (one can fail for its own reasons)
NUCLEI_SERVICE_TEMPLATE_SECONDS = 30  # one template run is stopped after this long
NUCLEI_SERVICE_MAX_REQUESTS = 10  # a template that declares more requests than this (``max-request``) is not run on a service: it is a spray, not a check
# The share of a task's time the non-web ports may use together: the web pass runs first and is stopped when only this share is left, so a task with
# many slow service ports cannot starve the web scan. Ports not reached are reported (``not_checked``), never silently dropped.
NUCLEI_SERVICE_TIME_SHARE = 0.35
NUCLEI_SERVICE_MAX_PORTS = 6  # the most non-web ports the server puts in one task (it splits the rest): kept equal in cveFeed.nuclei_services
# the most one web host receives per second: nuclei's per-host rate limit (``-per-host-rate-limit``) with ``-rl`` as the per-host rate. The global rate
# is shared out among the hosts of a pass so no host gets more than its share and the pass as a whole stays at the global rate (``nuclei_web_flags``).
NUCLEI_WEB_HOST_RATE = 25


# --- nuclei: the network detection pass (contract 10) ---------------------------------------------------------------------
# The light pass's ``-tags tech`` reaches the http technology templates only: a non-web port gets nothing from it (no network template is tagged tech), so
# RDP, Redis, MongoDB, RabbitMQ, ActiveMQ, VNC and the SSH and FTP variants were never named by nuclei. A ``nuclei_light`` task that carries
# ``network_detection: true`` (contract 10) runs the network detection templates instead, on its non-web host:port targets only: each port gets the
# templates of its class that are on the service-port allowlist (``nuclei_allowlist``) AND whose reviewed path is under ``network/detection/``, through the same
# paced, one-template-at-a-time service run as every other non-web port (``NUCLEI_SERVICE_BUDGET``, ``NUCLEI_SERVICE_EXCLUDED_TAGS``, the content rule). Never
# ``network/cves``, ``network/misconfig``, a javascript or an ssl template, a web target or a tag the task names. The server sends the field only to a Sentinel
# that declared contract ``NUCLEI_DETECTION_SINCE`` or later: an older one would ignore it and run the light pass's tech filter, which checks nothing there.
NUCLEI_DETECTION_DIR = 'network/detection/'
NUCLEI_DETECTION_SINCE = 10
NUCLEI_DETECTION_TYPES = ('tcp',)  # every template under network/ is nuclei's raw tcp type
# the per-port budget the server asks for (a task may only make it gentler: ``nuclei_service_budget``) and how many ports one task carries, so a light task's
# own time (``TASK_LIMITS['nuclei_light']``: 840 s at least) covers each port's whole budget: 3 x 240 s. The FTP class has the most templates (79 in v10.5.4).
NUCLEI_DETECTION_BUDGET = {'pause_ms': 500, 'seconds': 240, 'web_rate': 25}
NUCLEI_DETECTION_MAX_PORTS = 3


# --- nuclei: the approved template set from the template index (contract 11) -----------------------------------------------
# The server keeps no copy of the template library: a nuclei task's ``template_policy`` carries ``source: "index"`` and the Sentinel builds the approved set
# itself, from the templates baked into its image (the release ``nuclei_templates`` the image pins) and the template index shipped with this library
# (``cvengine_scanner.template_index``): only a file whose path and sha256 the index records, and whose recorded verdict passes the policy the task names, is
# run. An installed template a ``nuclei_validate`` test runs is named by ``template_path`` (read from the same baked set), never sent as text. A target whose
# host scope refuses (a name that now resolves to an address no Sentinel may scan) is not run and is reported in ``unreachable`` and ``not_checked`` with a
# reason that starts with ``NUCLEI_REFUSED_PREFIX``, instead of failing the whole task: the server resolves no target name itself. The server sends such work
# only to a Sentinel that declared ``TEMPLATE_INDEX_SINCE`` or later.
TEMPLATE_INDEX_SINCE = 11
# A secrets_scan validating pass maps each credential its provider confirmed active (Kingfisher ``--blast-radius``) and sends the summary as the
# finding's ``access``, only to a server whose contract is ``ACCESS_SUMMARY_SINCE`` or later: an older server's result check refuses the field.
ACCESS_SUMMARY_SINCE = 12
# A bucket verdict's names past the first 20 and its ``object_key``, and a route's ``sensitive`` ``items``, only to a server whose contract is
# ``EVIDENCE_SINCE`` or later: an older server's result check refuses the extra names and the field (``older_server_evidence``).
EVIDENCE_SINCE = 13
OLD_BUCKET_NAMES = 20
TEMPLATE_INDEX_SOURCE = 'index'
NUCLEI_REFUSED_PREFIX = 'refused by scope: '
# ``template_policy.reviewed`` of a nuclei pass: which templates that can change a host were judged harmless, and which ones to leave out
# (``template_index.reviewed_allows``). The server sends it only to a Sentinel that declared this contract or later.
REVIEWED_SINCE = 16


def nuclei_detection_selection(service):
    """``{'types', 'tags', 'etags'}`` of the network detection pass on a port of class ``service``: the class's own templates (``nuclei_service_selection``
    with no task tags: a task's tags never widen or narrow it), of nuclei's raw tcp type only, with ``NUCLEI_SERVICE_EXCLUDED_TAGS`` always excluded.
    ``None`` for web (the pass never sends an http template) and for a class with no tcp templates of its own (``tls``: ssl templates only)."""
    if service == NUCLEI_WEB or (service != NUCLEI_UNKNOWN and service not in NUCLEI_SERVICES):
        return None
    if service != NUCLEI_UNKNOWN and not set(NUCLEI_SERVICES[service][1]) & set(NUCLEI_DETECTION_TYPES):
        return None
    selection = nuclei_service_selection(service, ())
    return {**selection, 'types': list(NUCLEI_DETECTION_TYPES)}


def is_detection_path(path):
    """Whether a template's reviewed library path (``nuclei_allowlist``'s ``path``) is under ``network/detection/``: a relative path, no ``..``."""
    if not isinstance(path, str) or path.startswith(('/', '\\')) or '\\' in path:
        return False
    parts = path.split('/')
    return path.startswith(NUCLEI_DETECTION_DIR) and '..' not in parts and '.' not in parts and path.endswith('.yaml')


def nuclei_service_budget(requested=None):
    """The per-service budget a run uses: what the task asked for (``{'pause_ms', 'seconds', 'web_rate'}``) held to this library's bounds. A task can
    lower ``seconds`` and ``web_rate`` and raise ``pause_ms`` (a gentler run), never the other way, so no server can make a Sentinel hit a service harder
    than this library says. A missing, malformed or boolean value is the library's own."""
    asked = requested if isinstance(requested, dict) else {}

    def number(key):
        value = asked.get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) else None
    out = dict(NUCLEI_SERVICE_BUDGET)
    pause = number('pause_ms')
    if pause is not None:
        out['pause_ms'] = min(NUCLEI_SERVICE_PAUSE_MAX, max(NUCLEI_SERVICE_BUDGET['pause_ms'], pause))
    for key in ('seconds', 'web_rate'):
        value = number(key)
        if value is not None:
            out[key] = min(NUCLEI_SERVICE_BUDGET[key], max(NUCLEI_SERVICE_FLOOR[key], value))
    return out


def nuclei_label_key(target):
    """``(host, port)`` of a ``host:port`` or ``[ipv6]:port`` nuclei target in one canonical spelling (lower case, no trailing dot, an address as
    ``ipaddress`` writes it, a name in its ASCII form, the port as a number), or ``None`` for a bare host, an address or a URL. Both the server's labels and the
    targets a Sentinel validated are keyed with it, so a spelling the validation changed still finds its label."""
    if not isinstance(target, str) or '://' in target:
        return None
    text = target.strip()
    if text.startswith('['):
        host, _, rest = text[1:].partition(']')
        port = rest[1:] if rest.startswith(':') else ''
    elif text.count(':') == 1:
        host, _, port = text.partition(':')
    else:
        return None
    if not port.isdigit() or not host:
        return None
    host = host.strip().lower().rstrip('.')
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        try:
            host = host.encode('idna').decode('ascii')
        except UnicodeError:
            pass
    return host, int(port)


def nuclei_service_pause_ms(service, budget=None):
    """The pause between two template runs on a port of class ``service``: the budget's, or the class's own when it needs more (``NUCLEI_SERVICE_CLASS_PAUSE_MS``)."""
    return max(NUCLEI_SERVICE_CLASS_PAUSE_MS.get(service, 0), nuclei_service_budget(budget)['pause_ms'])


def nuclei_service_class(port, label=None):
    """The class of the nuclei target ``host:port`` for a Sentinel: the server's ``label`` when it is one this library knows
    (``web``, ``unknown`` or a key of ``NUCLEI_SERVICES``); a label it does not know is ``unknown`` (a newer server's class is never guessed at). Without a
    label the port number decides, and a port that is in no table is ``unknown``, never web: HTTP goes only to a port that is known to speak it."""
    if isinstance(label, str):
        return label if label in NUCLEI_SERVICES or label in (NUCLEI_WEB, NUCLEI_UNKNOWN) else NUCLEI_UNKNOWN
    return NUCLEI_SERVICE_PORTS.get(port, NUCLEI_UNKNOWN)


def nuclei_service_selection(service, task_tags=()):
    """``{'types', 'tags', 'etags'}`` of the templates one service class takes, or ``None`` when the task's tags name nothing that speaks this protocol.
    The class's own tags, narrowed to the ones the task asked for when it asked for tags. A class with no tags of its own (a TLS endpoint) takes the task's
    tags alone. The unknown class takes every network template that belongs to no class of its own (it excludes every class's tags) and the task's tags.
    ``etags`` are ``NUCLEI_SERVICE_EXCLUDED_TAGS``, always."""
    asked = sorted({t for t in task_tags or () if isinstance(t, str)})
    etags = list(NUCLEI_SERVICE_EXCLUDED_TAGS)
    if service == NUCLEI_UNKNOWN:
        owned = sorted({tag for tags, _types in NUCLEI_SERVICES.values() for tag in tags})
        return {'types': list(NUCLEI_NETWORK_TYPES), 'tags': asked, 'etags': [*etags, *[t for t in owned if t not in asked]]}
    own, types = set(NUCLEI_SERVICES[service][0]), list(NUCLEI_SERVICES[service][1])
    if not own:
        return {'types': types, 'tags': asked, 'etags': etags}
    if not asked:
        return {'types': types, 'tags': sorted(own), 'etags': etags}
    both = own & set(asked)
    return {'types': types, 'tags': sorted(both), 'etags': etags} if both else None


def nuclei_service_flags(selection, budget=None):
    """The nuclei flags of one template run on one non-web host:port: the shared run flags, one template at a time (-c 1), one host, one payload, one
    javascript runtime, no http probing, the template types of the class, the excluded tags of ``selection`` and the host dropped after
    ``NUCLEI_SERVICE_HOST_ERRORS`` failures. No retry: a service that did not answer is not asked again. ``-rl`` stays at one: nuclei applies it to http
    and dns only (see ``NUCLEI_SERVICE_BUDGET``); the pacing is the pause between runs."""
    flags = list(NUCLEI_FLAGS)
    for flag, value in (('-rl', 1), ('-c', 1), ('-retries', 0), ('-timeout', 5), ('-etags', ','.join(selection['etags']))):
        flags[flags.index(flag) + 1] = str(value)
    flags += ['-bs', '1', '-pc', '1', '-jsc', '1', '-nh', '-mhe', str(NUCLEI_SERVICE_HOST_ERRORS), '-pt', ','.join(selection['types'])]
    return flags


def nuclei_service_listing_flags(selection):
    """The flags of the listing (``nuclei -tl``: no network) of the templates one service class would run, for the Sentinel to cache once per bundle."""
    flags = ['-tl', '-silent', '-duc', '-nc', '-pt', ','.join(selection['types']), '-etags', ','.join(selection['etags'])]
    return flags + (['-tags', ','.join(selection['tags'])] if selection['tags'] else [])


def _allow_credentials(argv):
    """``argv`` with the credential tags taken out of its ``-etags`` (a person turned credential checks on); ``dos`` stays."""
    argv = list(argv)
    argv[argv.index('-etags') + 1] = ','.join(NUCLEI_EXCLUDED_TAGS)
    return argv


def nuclei_web_flags(hosts=1, budget=None, allow_credential_checks=False):
    """The shared run flags for web targets: raw tcp and javascript templates left out, because they connect to the ports their template names
    (22, 25, 3306...) whatever the target's own port is, so a bare host name would reach every one of them. The rate is per host
    (``-per-host-rate-limit``): ``NUCLEI_WEB_HOST_RATE`` (the task can lower it), or the global rate shared among ``hosts`` when that is less, so one host
    never receives the whole global rate and a pass of many hosts stays near it. The credential tags (``NUCLEI_CREDENTIAL_TAGS``) are excluded
    unless ``allow_credential_checks`` is true."""
    flags = [*(_allow_credentials(NUCLEI_FLAGS) if allow_credential_checks else NUCLEI_FLAGS), '-ept', ','.join(NUCLEI_TCP_TYPES)]
    global_rate = int(flags[flags.index('-rl') + 1])
    per_host = max(1, min(nuclei_service_budget(budget)['web_rate'], global_rate // max(1, int(hosts))))
    flags[flags.index('-rl') + 1] = str(per_host)
    return flags + ['-per-host-rate-limit']


def nuclei_flags(tags=None, profile='normal', severities=None, tech=False, templates_dir=None, secret_file=None, proxy_args=(), allow_credential_checks=False):
    """The nuclei flags of the server's local run (``cveFeed.nuclei_scan``), optionally narrowed to ``tags`` (an iterable of tag names the caller
    already checked against its allowlist, ``cveFeed.nuclei_templates``). ``profile='light'`` lowers concurrency and rate for a memory-constrained
    retry. ``severities`` narrows the severity list, and ``tech`` is the light technology-fingerprint pass (the http/technologies templates, info
    severity). ``secret_file`` (the path of a nuclei secrets file) makes it an authenticated run: nuclei reads the headers from that file, so no
    value is ever on the command line, and ``-dr`` stops it following redirects, which could carry a header to another host. ``proxy_args`` is the
    egress proxy's argument list (empty for a direct run). ``-etags dos`` is always there, and the credential tags with it unless
    ``allow_credential_checks`` is true."""
    flags = _allow_credentials(NUCLEI_BASE_FLAGS) if allow_credential_checks else list(NUCLEI_BASE_FLAGS)
    if templates_dir:
        flags += ['-t', templates_dir]
    if severities or tech:
        flags[flags.index('-severity') + 1] = ','.join(severities) if severities else 'info'
    if profile == 'light':
        for flag, value in NUCLEI_LIGHT_FLAGS.items():
            flags[flags.index(flag) + 1] = value
        flags += ['-bs', '10']
    if tech:
        flags += NUCLEI_TECH_FLAGS
    elif tags:
        flags += ['-tags', ','.join(sorted(tags))]
    if secret_file:
        flags += ['-sf', secret_file, '-dr']
    return flags + list(proxy_args)


# The OS guess only holds when nmap's probes cross the network unchanged. Docker Desktop, WSL2, OrbStack and boot2docker run containers in a VM
# behind a proxy that answers probes itself, so the guess describes the gateway: neither side stores it. The server reads its own kernel release
# against this list (cveFeed.os_detection), a Sentinel its own (client.tools.os_guess_reliable).
KERNEL_MARKERS = ('linuxkit', 'moby', 'microsoft', 'wsl2', 'orbstack', 'boot2docker')

# --- nmap: the reviewed NSE scripts, the fingerprint pass, the extra and closed probe ports ------------------------------
# NSE scripts that read what a service says about itself and its host. All are in nmap's safe or discovery categories and none exploits
# anything: banner (the raw greeting), ssh-hostkey and ssh2-enum-algos (SSH server identity), ssl-cert (certificate subject, issuer, validity),
# http-headers, http-title, http-server-header (the Server header when -sV could not read it) and http-generator (the generator meta tag of the
# front page: one GET), ftp-anon (whether anonymous login is accepted, and the top level listing it shows), rdp-ntlm-info (the OS build, host and
# domain names RDP's NTLM challenge reveals, without logging in), rdp-enum-encryption (which RDP security layers the server accepts, so a server
# that does not insist on NLA is visible), smb-os-discovery and nbstat (OS, host and domain names over SMB and NetBIOS). mysql-info,
# mongodb-info, redis-info, memcached-info and couchdb-stats read each database's own pre-authentication greeting for its version and build
# details; ms-sql-ntlm-info reads the same NTLM challenge rdp-ntlm-info does, over SQL Server's own protocol; ms-sql-info asks the SQL Server
# Browser service, once per host, which instances exist and their exact version. None of these sends a credential or reads a
# credential-protected value. Scripts only run on ports whose service matches.
#
# Industrial (ICS/OT) protocols, each answered with the device's own identity and nothing written: s7-info (Siemens S7 COTP and SZL read of module and
# firmware), enip-info (EtherNet/IP List Identity), fox-info (Niagara Fox hello), omron-info (FINS controller data read) and pcworx-info (Phoenix Contact
# PC Worx info request).
OT_NSE_SCRIPTS = ('s7-info', 'enip-info', 'fox-info', 'omron-info', 'pcworx-info')
# Four more that nmap files as "intrusive", because a fragile controller can hang on a stranger's packet: modbus-discover (Report Slave ID, function 17),
# iec-identify (IEC 104: TESTFR, STARTDT, which can disturb a controller that takes one active master, and a general interrogation), iec61850-mms (MMS
# Initiate, Identify and two nameplate reads) and hartip-info (a HART-IP session, Read Unique Identifier and Read Long Tag). They run only when the task says
# ``industrial_scripts`` (contract 16: the owner of the server set CVENGINE_NMAP_INDUSTRIAL_SCRIPTS=1). Without them the open port and its service name are still
# reported, and the device's own identity is not. The same switch decides whether INDUSTRIAL_PORTS get service probes and scripts at all, and whether
# INDUSTRIAL_UDP_PORTS are in the UDP sweep.
# nmap also files iec61850-mms under "version", and -sV runs that whole category by itself, so
# the image takes it out of the category (Dockerfile): leaving the name out here would not be enough.
INTRUSIVE_OT_NSE_SCRIPTS = ('modbus-discover', 'iec-identify', 'iec61850-mms', 'hartip-info')
# Medical imaging (DICOM): dicom-ping (an A-ASSOCIATE request with the default AE titles, then release) and dicom-info (the same, plus the
# implementation class and version the server returns). An open PACS that accepts any calling AE title is a patient data exposure.
DICOM_NSE_SCRIPTS = ('dicom-ping', 'dicom-info')
# Unauthenticated data and remote-control exposure (nmap's safe category): nfs-showmount (the exports rpc mountd lists, and who may mount them),
# x11-access (whether the X server lets anyone connect), vnc-info (the security types a VNC server offers: "None" means no password),
# realvnc-auth-bypass (RealVNC 4.1.0 to 4.1.1 accepting security type None when it did not offer it, CVE-2006-2369), rmi-dumpregistry (the objects a
# Java RMI registry lists without authentication) and ldap-rootdse (the anonymous root DSE: naming contexts and the AD domain of a directory).
EXPOSURE_NSE_SCRIPTS = ('nfs-showmount', 'x11-access', 'vnc-info', 'realvnc-auth-bypass', 'rmi-dumpregistry', 'ldap-rootdse')
NSE_SCRIPTS = ('banner', 'ssh-hostkey', 'ssh2-enum-algos', 'ssl-cert', 'http-headers', 'http-title', 'http-server-header', 'http-generator',
               'ftp-anon',
               'rdp-ntlm-info', 'rdp-enum-encryption', 'smb-os-discovery', 'nbstat', 'mysql-info', 'ms-sql-info',
               'ms-sql-ntlm-info', 'mongodb-info', 'redis-info', 'memcached-info', 'couchdb-stats',
               *OT_NSE_SCRIPTS, *DICOM_NSE_SCRIPTS, *EXPOSURE_NSE_SCRIPTS)
NSE_FLAGS = ['--script', ','.join(NSE_SCRIPTS), '--script-timeout', '30s']
# The UDP sweep adds five scripts, each reviewed as read-only: snmp-sysdescr (one SNMP GET of sysDescr and the uptime with the default community
# "public": a reply is proof that community works), snmp-info (the SNMPv3 engine ID, the probe -sV sends), ntp-info (the time and the "readvar"
# variables: version, system, processor), upnp-info (one SSDP M-SEARCH: the server string and device description) and ipmi-version (one Get
# Channel Authentication Capabilities request: the IPMI version and the authentication types offered, no login). ntp-monlist is deliberately
# absent: nmap files it under "intrusive" and says the target records the request. Together with nbstat (UDP 137) they only run on UDP ports
# whose service matches. dns-recursion asks UDP 53 to resolve a name it is not authoritative for (one recursive query, nmap's default and safe
# categories): a server that answers is an open resolver, used for DDoS amplification. bacnet-info (BACnet Read Property of the device object on UDP
# 47808), knx-gateway-info (a KNX/IP description request on UDP 3671), enip-info and omron-info (as in OT_NSE_SCRIPTS, over UDP) read the identity of
# a building or industrial controller: those four ports are in the sweep only when the owner of the server allows it (INDUSTRIAL_UDP_PORTS).
UDP_NSE_SCRIPTS = ('snmp-sysdescr', 'snmp-info', 'ntp-info', 'upnp-info', 'ipmi-version', 'dns-recursion', 'bacnet-info', 'knx-gateway-info',
                   'enip-info', 'omron-info')
# nmap's own documentation says a version scan "automatically executes the scripts in the version category" (rpcinfo, hnap-info, vmware-version,
# skypev2-version, and more) whenever -sV runs, regardless of --script; these "cannot be selected explicitly". Their output is still written to
# -oX. None of them has been reviewed the way NSE_SCRIPTS has, so ``reviewed_scripts`` drops anything -sV smuggled in from the reviewed output; what they
# printed (no request of ours) is kept apart, as text the server only reads for a version (``version_scripts`` of a port, parsers._version_script_texts).
NSE_SCRIPT_SET = frozenset(NSE_SCRIPTS) | frozenset(UDP_NSE_SCRIPTS) | frozenset(INTRUSIVE_OT_NSE_SCRIPTS)  # what is kept of a result: also of a run that was allowed them


def reviewed_scripts(scripts):
    """``scripts`` (``{script id: output}``) with every id outside NSE_SCRIPT_SET dropped."""
    return {sid: text for sid, text in (scripts or {}).items() if sid in NSE_SCRIPT_SET}


# The fingerprint pass (the nmap kind): service detection at intensity 7, the OS guess, the reviewed scripts. The ports come last: the
# task's own list (nmap_pass_flags), or the top thousand when it names none.
TOP_PORTS = 1000
NMAP_HOST_TIMEOUT = '8m'  # nmap gives up on a host after this; the host is then flagged timed_out, never read as clean (review H3)
# --exclude-ports keeps the raw print ports (printers.PRINT_PORTS: 515, 9100 to 9107) out of this pass whole. nmap's own service probe file
# excludes 9100 to 9107 from -sV only: its scripts still ran there (a TLS ClientHello reached 9100) and -sV still probed 515 with HTTP, TLS and
# RPC requests, and a printer printed them. Whether those ports are open is read by NMAP_PRINT_PORT_FLAGS, a SYN-only pass that sends no data.
#
# The industrial ports (INDUSTRIAL_PORTS) are read the same way, with a SYN and no byte of data: a fragile controller can hang on the requests of protocols it
# does not know, which is what -sV sends to a port that did not name itself. The task's ``industrial_scripts`` (contract 16) puts them back into the pass.
# Siemens S7 and IEC 61850 (102), Modbus (502), Niagara Fox (1911, and 4911 over TLS), PC Worx (1962), IEC 60870-5-104 (2404), HART-IP (5094), Omron FINS
# (9600), DNP3 (20000), EtherNet/IP (44818). 9600 is an ordinary web port on some hosts: such a page is not named or read either. The one list of this
# repository; the server's copy is cveFeed.safe_tools.INDUSTRIAL_PORTS, and a test there holds the two equal.
INDUSTRIAL_PORTS = (102, 502, 1911, 1962, 2404, 4911, 5094, 9600, 20000, 44818)
_FAST_SCAN_FLAGS = ['-sV', '--version-intensity', '7', '-O', '--osscan-limit', '-Pn', '-T4', '--max-retries', '2', '--min-hostgroup', '32',
                    '--defeat-rst-ratelimit', *NSE_FLAGS, '--exclude-ports', printers.nmap_exclude_argument(INDUSTRIAL_PORTS)]
NMAP_FAST_FLAGS = [*_FAST_SCAN_FLAGS, '--top-ports', str(TOP_PORTS)]  # the top thousand, as the server's own fingerprint pass runs it
NMAP_FULL_PORT_FLAGS = ['-p-', '--open', '-T4', '-Pn']
# nmap's --top-ports ranks ports by how often they are open across the internet, not by how dangerous an open one is, so the thousand it picks
# leave out most of the services an exposure check cares about (Redis is 2742th, MongoDB 2169th, the Docker API 3217th, kubelet is not ranked
# at all). The fingerprint pass scans the top thousand plus these, about 3% more probes.
# Industrial and medical ports: Siemens S7 and IEC 61850 MMS (102), DICOM (104, 2761, 2762, 4242, 11112), Niagara Fox (1911, 4911), PC Worx
# (1962), IEC 60870-5-104 (2404), HART-IP (5094), Modbus (502), Omron FINS (9600), DNP3 (20000, no reviewed script: the open port itself is the
# finding) and EtherNet/IP (44818).
OT_PORTS = (102, 104, 502, 1911, 1962, 2404, 2761, 2762, 4242, 4911, 5094, 9600, 11112, 20000, 44818)
EXTRA_PORTS = (
    2181, 2375, 2376, 2379, 2380,     # Zookeeper, Docker API (plain and TLS), etcd
    3100, 4369, 5601, 5672, 5984,     # Loki, Erlang epmd, Kibana, AMQP, CouchDB
    6379, 6380, 6443, 7474, 8086,     # Redis, Kubernetes API, Neo4j, InfluxDB
    8161, 8200, 8500, 8834, 8983,     # ActiveMQ console, Vault, Consul, Nessus, Solr
    9042, 9092, 9200, 9300,           # Cassandra, Kafka, Elasticsearch HTTP and transport (9100, node exporter, is a raw print port: printers.py)
    9443, 10250, 10255, 11211, 15672,  # alternate HTTPS, kubelet, kubelet read-only, Memcached, RabbitMQ console
    16686, 27017, 27018, 50070, 61616, 1883, 8883,  # Jaeger, MongoDB, Hadoop, ActiveMQ, MQTT (plain and TLS)
    5005, 5006, 5007, 5008, 5009, 5010, 8787, 9009,  # Java debug (JDWP) ports: an open one runs any code it is sent (see JDWP_VERSION_SCRIPT)
    *AI_PORTS,                        # AI model servers and agent dashboards
    *OT_PORTS,                        # industrial control and medical imaging (OT_NSE_SCRIPTS, DICOM_NSE_SCRIPTS)
    111, 2049, 389, 636, 1098, 1099, 5900, 5901, 5902, 6000, 6001,  # rpcbind and NFS, LDAP, Java RMI, VNC, X11 (EXPOSURE_NSE_SCRIPTS)
)
# nmap's jdwp-version is a "version" category script: it cannot be named in --script, and -sV runs it by itself, at intensity 7 or more, on a port
# that closed on nmap's NULL probe (a JDWP debuggee hangs up after two seconds without a handshake, so the port reads as tcpwrapped). Reviewed as
# read-only: it sends the 14-byte "JDWP-Handshake" and then the one command VirtualMachine.Version (command set 1, command 1), and stores what it
# read as the port's service ("jdwp"), product and version. Both the fingerprint pass (--version-intensity 7) and the version probe (--version-all)
# run it. Its result is the port row itself, never script output, so ``reviewed_scripts`` has nothing of it to drop. cvENGINE reads that port as a Java
# runtime and as an open debug port (cveFeed.java_runtime); the java_runtime kind asks the same two questions of a debug port nmap left unidentified.
JDWP_VERSION_SCRIPT = 'jdwp-version'
JDWP_PORTS = (5005, 5006, 5007, 5008, 5009, 5010, 8000, 8787, 9009)  # the debug ports the java_runtime kind may be asked to try
# nmap's OS detection (-O --osscan-limit) needs one open and one CLOSED TCP port, and a pass over naabu's open ports alone has no closed one, so
# the host was never OS-fingerprinted. These unassigned ports are nearly always answered with a reset when the host answers at all: one is
# enough, two tolerate a firewall that drops one of them.
CLOSED_PROBE_PORTS = (1, 3)


def port_argument(ports):
    """A compact nmap ``-p`` argument ("22,80,8000-8010") for a set of ports."""
    ports = sorted(set(ports))
    parts, start, prev = [], None, None
    for port in ports + [None]:
        if start is None:
            start = prev = port
        elif port is not None and port == prev + 1:
            prev = port
        else:
            parts.append(str(start) if start == prev else f'{start}-{prev}')
            start = prev = port
    return ','.join(parts)


MAX_NMAP_PORTS = 4096  # the most ports one fingerprint task names (the contract's bound on the nmap target's ports)


def nmap_pass_flags(ports=None, industrial=False):
    """The flags of the fingerprint pass (the address goes after them). With ``ports`` (what naabu found, from the server) the pass scans
    those plus EXTRA_PORTS and CLOSED_PROBE_PORTS: the extended set the pipeline is meant to fingerprint, and the closed port OS detection
    needs. Without ``ports`` it scans nmap's top thousand, as NMAP_FAST_FLAGS does. ``-n`` (no reverse DNS, the targets are addresses),
    ``--open`` and the host timeout are always there. ``industrial`` (only ``True``): the owner of the server allows service probes and all the industrial
    scripts on INDUSTRIAL_PORTS; without it those ports are not in this pass (``nmap_syn_only_flags`` reads them)."""
    if ports is None:
        port_flags = ['--top-ports', str(TOP_PORTS)]
    else:
        if not isinstance(ports, (list, tuple, set, frozenset)) or len(ports) > MAX_NMAP_PORTS:
            raise ValueError(f'a fingerprint task names at most {MAX_NMAP_PORTS} ports')
        if any(isinstance(p, bool) or not isinstance(p, int) or not 0 < p < 65536 for p in ports):
            raise ValueError('a port must be a whole number from 1 to 65535')
        named = {*ports, *EXTRA_PORTS, *CLOSED_PROBE_PORTS} - (set() if industrial is True else set(INDUSTRIAL_PORTS))
        port_flags = ['-p', port_argument(printers.without_print_ports(named))]
    scan = list(_FAST_SCAN_FLAGS)
    if industrial is True:
        scan[scan.index('--script') + 1] = ','.join((*NSE_SCRIPTS, *INTRUSIVE_OT_NSE_SCRIPTS))
        scan[scan.index('--exclude-ports') + 1] = printers.nmap_exclude_argument()
    return [*scan, '-n', '--open', '--host-timeout', NMAP_HOST_TIMEOUT, *port_flags]


# The raw print ports of every address of a fingerprint pass, read with a SYN and nothing else: no -sV, no script, no OS probe, so no byte of
# data reaches a printer (``printers``). An open one is reported as nmap's port table names it (jetdirect, printer) with method "table".
NMAP_PRINT_PORT_FLAGS = ['-sS', '-Pn', '-n', '--open', '--max-retries', '1', '--host-timeout', '60s', '-p', printers.nmap_exclude_argument()]


def syn_only_ports(industrial=False):
    """The ports the fingerprint pass leaves out and the SYN-only pass reads: the raw print ports, and INDUSTRIAL_PORTS unless the owner allowed probes there."""
    return frozenset(printers.PRINT_PORTS) | (frozenset() if industrial is True else frozenset(INDUSTRIAL_PORTS))


def nmap_syn_only_flags(industrial=False):
    """The flags of that pass (NMAP_PRINT_PORT_FLAGS with the ports of ``syn_only_ports``)."""
    return [*NMAP_PRINT_PORT_FLAGS[:-1], printers.nmap_exclude_argument(() if industrial is True else INDUSTRIAL_PORTS)]


# The time one task of a kind may take, by how many hosts it names: ``(smallest, seconds per host, largest)``. nmap's numbers are the ones
# the Sentinel has always used. naabu's come from a measured full sweep: 65,535 SYN probes at 1000 per second took 138 s on one loopback
# host (proofs/scan3-lab/naabu-live.txt), so one host gets 150 s and a task of more than 24 hosts is split (review H5). The Sentinel and the
# server both read a task's limit here, so neither gives up a task the other is still running (review M7).
# (smallest, per host, largest) seconds. The nuclei kinds end 60 seconds before the server stops waiting for them (agentapi.sentinel_dispatch: COMPLETION_CEILING
# plus PER_TARGET_SECONDS for each target beyond the first), so what a run found reaches the server instead of arriving after it gave up. Before, the daemon
# passed no limit and every nuclei run could take 3600 s: 13 nuclei_targeted results in two days on the VPS came back after the server had stopped waiting.
TASK_LIMITS = {'nmap': (600, 90, 3600), 'naabu': (900, 150, 3600),
               'nuclei_light': (840, 20, 3600), 'nuclei_targeted': (1740, 30, 3600), 'nuclei_deep': (3540, 60, 7200)}
NAABU_MAX_SECONDS = TASK_LIMITS['naabu'][2]


def task_seconds(kind, count, requested=None):
    """Seconds one ``kind`` task over ``count`` hosts may take. ``requested``, the task's own time limit when the server sends one, is used
    inside the kind's range only: a boolean, a float or text is no time at all, and anything out of range is held to the nearest end."""
    smallest, per_host, largest = TASK_LIMITS[kind]
    if isinstance(requested, int) and not isinstance(requested, bool):
        return min(largest, max(smallest, requested))
    return min(largest, max(smallest, per_host * max(1, int(count))))


def hosts_per_task(kind):
    """How many hosts one ``kind`` task can cover inside its largest time limit: the most a server should put in one chunk for it."""
    _smallest, per_host, largest = TASK_LIMITS[kind]
    return max(1, largest // per_host)


# The version probe's nmap run on one port (the server's cveFeed.probes): the safe scripts for the service it answered with, all of them in
# NSE_SCRIPTS.
PROBE_NMAP_SCRIPTS = {'http': 'http-server-header,http-headers,http-generator,http-title,ssl-cert,banner', 'ssh': 'ssh2-enum-algos,ssh-hostkey,banner',
                      'mysql': 'mysql-info', 'redis': 'redis-info', 'memcached': 'memcached-info', 'mongodb': 'mongodb-info',
                      'ms-sql': 'ms-sql-info', 'smtp': 'banner', 'ftp': 'banner,ftp-anon', 'imap': 'banner', 'pop3': 'banner'}


def probe_nmap_flags(port, service=''):
    """The flags of the version probe's nmap run on one ``port`` (the address goes last, after these): a full version scan of that port and the
    reviewed scripts for ``service`` (``banner`` when it is none of the known ones), XML to standard output."""
    printers.check_port(int(port))  # a raw print port is never version probed (printers.PRINT_PORTS)
    name = re.sub(r'^(ssl/|tcp)', '', str(service or '').lower())
    key = next((k for k in PROBE_NMAP_SCRIPTS if name.startswith(k)), 'http' if name.startswith('http') or name == 'https' else '')
    scripts = PROBE_NMAP_SCRIPTS.get(key, 'banner')
    return ['-sV', '--version-all', '-Pn', '-p', str(int(port)), '--script', scripts, '--script-timeout', '20s', '--host-timeout', '90s',
            '-oX', '-']

DISCOVER_FLAGS = ['-sn', '-T4', '-PE', '-PP', '-PS21,22,23,25,80,135,443,445,3389,8080', '-PA80,443', '-PU53,161', '--max-retries', '2',
                  '--host-timeout', '30s']
MAX_DISCOVER_ADDRESSES = 512  # a /23: the server sweeps in /24 chunks, so anything larger is not a task this server would send
MAX_DISCOVER_HOSTS = 512

MAX_OPEN_PER_IP = 500  # an address with more "open" ports than this is a tarpit or a firewall that accepts everything

def host_of(line):
    """Hostname or IP a nuclei result line names (``host`` may be a URL or host:port); mirrors
    ``cveFeed.nuclei_scan.host_of`` so a Sentinel-reported finding names the same host a local run would."""
    raw = next((v for v in (line.get('host'), line.get('ip')) if isinstance(v, str) and v), '').strip()
    try:
        if '://' in raw:
            return (urlparse(raw).hostname or '').lower()
    except ValueError:
        return ''
    if raw.count(':') == 1:
        return raw.rsplit(':', 1)[0].strip('[]').lower()
    return raw.strip('[]').lower()

# Same options cveFeed.testssl_scan.BASE_ARGS uses: protocols, cipher categories, server defaults and certificate,
# vulnerabilities, forward secrecy. --nodns none: the task already names a vetted ip, never resolved again here.
TESTSSL_FLAGS = ['--quiet', '--warnings', 'off', '--color', '0', '--nodns', 'none', '--connect-timeout', '15',
                 '--openssl-timeout', '15', '--overwrite', '-p', '-s', '-S', '-U', '-f']

# --- nmap -sU: the UDP exposure sweep --------------------------------------------------------------------------------------
# The curated list: what matters for exposure, not what is common (each is described in the server's docs/PIPELINE.md).
UDP_PORTS = (53, 67, 68, 69, 111, 123, 137, 500, 514, 623, 1194, 1812, 1813, 1900, 4500, 5060, 5353, 11211)
# SNMP is out of the list: nmap cannot look at UDP 161 without the community "public", which is a default password. Its payload for that port, its service probe
# (SNMPv1public) and the script snmp-sysdescr all send it. The task's ``snmp_public`` (contract 16: CVENGINE_SNMP_PUBLIC=1 on the server) adds the port.
SNMP_PORT = 161
# KNX/IP (3671), Omron FINS (9600), EtherNet/IP (44818) and BACnet (47808) are out of the list too. UDP has no SYN: the only way to see such a port is to send
# it a request, and a fragile controller can hang on one. The task's ``industrial_scripts`` (contract 16: CVENGINE_NMAP_INDUSTRIAL_SCRIPTS=1 on the server) adds
# them. The server's copy is cveFeed.safe_tools.INDUSTRIAL_UDP_PORTS, and a test there holds the two equal.
INDUSTRIAL_UDP_PORTS = (3671, 9600, 44818, 47808)
UDP_VERSION_INTENSITY = '3'  # nmap's default is 7; 3 still tries the probes registered for NTP, SNMP, SSDP and DNS
UDP_SCRIPT_TIMEOUT = '30s'
UDP_MAX_RATE = 20  # packets per second


def udp_ports(snmp_public=False, industrial=False):
    """The ports of one UDP sweep: UDP_PORTS, and what the owner of the server allowed (only ``True`` counts): SNMP_PORT, INDUSTRIAL_UDP_PORTS."""
    return tuple(sorted({*UDP_PORTS, *((SNMP_PORT,) if snmp_public is True else ()), *(INDUSTRIAL_UDP_PORTS if industrial is True else ())}))


def udp_nmap_flags(ports=UDP_PORTS, max_rate=UDP_MAX_RATE):
    """The flags of one UDP sweep (the address goes after them): UDP scan, service detection at a low intensity (it probes only the ports that
    did not say closed), no host discovery and no DNS, one retry, a low packet rate, and only the reviewed scripts (UDP_NSE_SCRIPTS plus
    nbstat). The server passes its own ``CVENGINE_UDPSCAN_PORTS`` and ``CVENGINE_UDPSCAN_MAX_RATE``; a Sentinel runs the defaults."""
    scripts = ','.join(('nbstat', *UDP_NSE_SCRIPTS))
    return ['-sU', '-sV', '--version-intensity', UDP_VERSION_INTENSITY, '-Pn', '-n', '--max-retries', '1', '--max-rate', str(max_rate),
            '--script', scripts, '--script-timeout', UDP_SCRIPT_TIMEOUT, '-p', 'U:' + ','.join(str(p) for p in ports)]

# The quick pass: mixed detection, no TLS verification (the target is whatever the server named, already vetted there), a bounded
# max-scan-duration so a slow site still reports what it found before the process would be killed. Vulnerable plugins and themes (vp, vt) are
# looked for in mixed mode: besides what the page HTML references, WPScan asks the site for each slug its database lists as vulnerable (a few
# thousand requests, not the 100,000 of every known plugin), because a vulnerable plugin the theme never links is WordPress's main way in.
# Without an API token WPScan refuses vp and vt, and ``client.tools.wpscan_args_for`` turns them into p and t with passive detection again (mixed
# p would ask for every plugin). A hosted install that is licence-safe sends no WPScan task at all (the server's cveFeed.license_safe).
#
# Two parts of WPScan do more than read, read in the source of 4.2.1, and there is no option for each alone, so their whole group is passive:
#  - ``--users-detection passive``: in mixed mode app/finders/users/login_error_messages.rb posts a random password to wp-login.php for every user name
#    found. Lost with it: the names of the users REST route, the author archive ids, the RSS feed and the sitemaps. Author links on the pages and the
#    oEmbed answer still give names.
#  - ``--interesting-findings-detection passive``: in mixed mode wp_cron.rb requests wp-cron.php, which starts the site's scheduled jobs, and xml_rpc.rb
#    posts to xmlrpc.php. Lost with it: the direct requests for debug.log, the readme, open registration, the listing of the upload folder, backup and
#    installer leftovers and must-use plugins. The headers and an XML-RPC link of the front page are still read.
# Core, plugin and theme versions, vulnerable plugins and themes, configuration backups (cb) and database exports (dbe) use other options and stay mixed.
# The owner of the server brings the rest back with CVENGINE_WPSCAN_ACTIVE=1: the task then says ``active_checks`` (contract 16, ``wpscan_active``).
WPSCAN_PASSIVE_GROUPS = ('--users-detection', '--interesting-findings-detection')
_WPSCAN_SAFE = [word for option in WPSCAN_PASSIVE_GROUPS for word in (option, 'passive')]
WPSCAN_ARGS = ['--format', 'json', '--no-banner', '--random-user-agent', '--throttle', '100', '--request-timeout', '30',
               '--connect-timeout', '15', '--detection-mode', 'mixed', '--plugins-detection', 'mixed',
               '--themes-detection', 'mixed', *_WPSCAN_SAFE, '--disable-tls-checks', '--enumerate', 'vp,vt,cb,dbe,u1-5']
WPSCAN_QUICK_TIMEOUT = 1500  # seconds: the vulnerable-slug probing at one request per 100 ms; the server waits 1800 for a wpscan task

# The thorough pass (kind ``wpscan_thorough``): the same base options, but plugin and theme detection in mixed mode asks the site for every plugin
# and theme slug WPScan knows (about 170,000 requests, hours per site), and the timthumb check. A fixed list for this kind: nothing in a task
# changes it, only the time limit does (``thorough_timeout``).
WPSCAN_THOROUGH_ARGS = ['--format', 'json', '--no-banner', '--random-user-agent', '--throttle', '100', '--request-timeout', '30',
                        '--connect-timeout', '15', '--detection-mode', 'mixed', '--plugins-detection', 'mixed',
                        '--themes-detection', 'mixed', *_WPSCAN_SAFE, '--disable-tls-checks', '--enumerate', 'ap,at,tt']
WPSCAN_THOROUGH_DEFAULT_SECONDS = 12 * 3600  # the server's default; the contract's range for a task's timeout_seconds is 600 to 86400
WPSCAN_THOROUGH_MIN_SECONDS = 600
WPSCAN_THOROUGH_MAX_SECONDS = 24 * 3600


def wpscan_active(args):
    """``args`` as the owner of the server allowed them: the two passive groups (``WPSCAN_PASSIVE_GROUPS``) in WPScan's mixed mode, which calls wp-cron.php and
    tries one wrong password per user name."""
    return ['mixed' if i and args[i - 1] in WPSCAN_PASSIVE_GROUPS else word for i, word in enumerate(args)]


def thorough_timeout(value):
    """The seconds one thorough run may take: the task's ``timeout_seconds`` when it is a whole number, held to the contract's range (a boolean, a
    float, text or nothing is the default). The run ends its own scan 30 seconds before this and reports what it read."""
    if isinstance(value, bool) or not isinstance(value, int):
        return WPSCAN_THOROUGH_DEFAULT_SECONDS
    return min(WPSCAN_THOROUGH_MAX_SECONDS, max(WPSCAN_THOROUGH_MIN_SECONDS, value))


# wafw00f, the options cveFeed.waf_scan.run_wafw00f builds: -a tries every fingerprint instead of stopping at the first, -r does not follow
# redirects, and the report is JSON in a file the runner names with -o. No version or confidence comes out of it, so none is reported.
WAFW00F_TIMEOUT = 60  # seconds one site's check may take before it is killed
WAFW00F_REQUEST_TIMEOUT = 15  # wafw00f's own per-request timeout (-T), cut to the run's timeout when that is shorter
WAF_NAME_LEN = 100  # a product or manufacturer name is cut to this: the ``waf`` result's bound in sentinel_contract.json
MAX_WAF_PRODUCTS = 20  # the most products one site's result names (the contract's list bound)
GENERIC_WAF_NAMES = frozenset({'generic', 'unknown', 'none', ''})  # something blocks, or nothing does: no product is named


def wafw00f_flags(timeout):
    """The flags of one wafw00f run that may take ``timeout`` seconds, ``-T`` (a request's timeout) never longer than that."""
    return ['-a', '-r', '-T', str(min(timeout, WAFW00F_REQUEST_TIMEOUT)), '--no-colors', '-f', 'json']


# nmap_full: every TCP port of one address, open ports only (cveFeed.nmap_scan.FULL_PORT_FLAGS and HOST_TIMEOUT_FULL). -n: the target is an address.
# --max-rate: nmap alone would send as fast as the answers let it; 1000 packets a second is naabu's rate (NAABU_FLAGS). It fits the time: 65,535 ports sent once take
# 66 s, twice (a host that answers nothing) 131 s, and -T4's most, seven times, 459 s of the 600 s nmap may spend on the host. naabu's own rate cannot go
# lower without more time: 8 addresses, each port sent twice, take 1049 s of the 1200 s such a task may run (TASK_LIMITS).
NMAP_FULL_MAX_RATE = 1000
NMAP_FULL_FLAGS = [*NMAP_FULL_PORT_FLAGS, '-n', '--max-rate', str(NMAP_FULL_MAX_RATE), '--host-timeout', '10m']
# nmap_verify: service detection on the named ports of one address; the intensity and the NSE scripts come from the task, each checked here.
NMAP_VERIFY_FLAGS = ['-sV', '-Pn', '-n', '--exclude-ports', printers.nmap_exclude_argument()]  # never a raw print port (printers.py)
# The NSE scripts an nmap_verify task may name are NSE_SCRIPTS above, the server's reviewed list: a name not on it is refused, whatever the server
# sent, so a task can never run an intrusive or a brute-force script.
NSE_SCRIPT_TIMEOUT = '20s'
MAX_VERIFY_PORTS = 64

# path_probe: whether the path a scan leaves from answers a malformed segment (cveFeed.path_probe). nmap sends both segments, since only nmap holds
# the raw-socket capability in the Sentinel image: a plain SYN (-sS) and nmap's T7 probe, FIN+PSH+URG (-sF --scanflags FINPSHURG). --reason says
# whether a reset came back. One closed port per address, no retries.
PATH_PROBE_PLAIN = ['-sS', '-Pn', '-n', '--reason', '--max-retries', '0', '--host-timeout', '15s']
PATH_PROBE_ODD = ['-sF', '--scanflags', 'FINPSHURG', '-Pn', '-n', '--reason', '--max-retries', '0', '--host-timeout', '15s']
MAX_PATH_TARGETS = 8  # cveFeed.path_probe.MAX_TARGETS

# nuclei_validate: an AI-written or approved template, checked or run exactly as cveFeed.templategen does on the server.
NUCLEI_VALIDATE_FLAGS = ['-validate', '-duc', '-silent']
NUCLEI_FIXTURE_FLAGS = ['-jsonl', '-silent', '-duc', '-ni', '-rl', '2', '-timeout', '2', '-retries', '0']
# a test of one installed template against hosts (a fix retest among them): out-of-band checks on, as in a scan, so an OAST finding's retest can match
# again instead of reading as fixed
NUCLEI_TEMPLATE_FLAGS = ['-jsonl', '-silent', '-duc', '-rl', '10', '-timeout', '10', '-retries', '0']
MAX_TEMPLATE_BYTES = 200_000  # cveFeed.validation.MAX_INSTALLED_TEMPLATE_BYTES: the contract's bound on the template text
