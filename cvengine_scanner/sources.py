"""Kingfisher for the ``source_scan`` kind: a connected source (a code host, an image, an issue tracker, a bucket, one Git repository, an uploaded
archive) read and scanned for secrets in one Kingfisher pass. Pure: nothing here runs Kingfisher, reads a token or touches the network
(``client.source_scan`` does).

* **One fixed argv builder per kind** (``scan_argv``). Each kind maps to one ``kingfisher scan`` subcommand (``SUBCOMMAND``) and uses only flags that
  subcommand's ``--help`` documents in Kingfisher 2.25.0 (``documented_flags``; a test holds every built argv to it, and the CI job holds it to the real
  binary). Every value comes from the task target, is checked here (no leading ``-``, no control characters, bounded) and is passed as its own argv
  element, never through a shell.
* **One pass.** ``--format json --no-update-check --no-dedup``, Kingfisher's validators on (no ``--no-validate``) paced like the ``secrets_scan``
  validating pass (one request a second, ten seconds, no retry, strict TLS) and ``--blast-radius``, so a credential its provider confirmed active comes
  back with its access summary. ``--redact`` is never passed: the server fingerprints the value and stores it encrypted.
* **Caps** on every run: ``--max-file-size`` (8 MB), ``--git-repo-timeout`` (1800 s), ``--repo-clone-limit`` where the subcommand has it (GitHub,
  GitLab; 200), ``--max-results`` for Jira and Confluence (never ``--all``), and an object budget (4 GB) the client enforces on the task's temporary
  directory, where ``--object-cache-dir`` puts the downloaded objects. A kind without ``--repo-clone-limit`` is capped by excluding the repositories past
  the limit by name, from a ``--list-only`` pass (``overflow_exclusions``).
* **Preview**: ``mode: list`` runs the subcommand's ``--list-only`` (the repositories it would read); a kind without one answers with the inputs the task
  names and runs nothing.
* **Incremental history** for one repository (``git_url``): the first scan reads the full history; a later task names the head it last scanned and the
  run adds ``--since-commit``.
* **Never**: ``--include-contributors``, ``--all-organizations``, ``--all-groups``, ``--all-workspaces``, ``--public-events`` (they widen a source past
  what the customer connected), ``--all`` (no result cap), ``--redact``, a config file, a profile or user file, internal addresses for validators, and
  everything ``secrets.check_argv`` refuses (``revoke``, ``self-update``, a widened mapping scope).

``read_report`` turns Kingfisher's JSON report into the ``secrets_scan`` finding shape plus a ``locator`` (repository, commit, file and line; image and
path; bucket and key; issue or page), and ``repositories`` from the report's audit (each repository's status and the head it scanned).
"""
import json
import re
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from cvengine_scanner import secrets as kf

KINDS = ('github', 'gitlab', 'azure_repos', 'bitbucket', 'gitea', 'huggingface', 'docker', 'jira', 'confluence', 's3', 'gcs', 'azure_blob',
         'git_url', 'archive')
SUBCOMMAND = {'github': 'github', 'gitlab': 'gitlab', 'azure_repos': 'azure', 'bitbucket': 'bitbucket', 'gitea': 'gitea',
              'huggingface': 'huggingface', 'docker': 'docker', 'jira': 'jira', 'confluence': 'confluence', 's3': 's3', 'gcs': 'gcs',
              'azure_blob': 'azure-blob', 'git_url': None, 'archive': None}  # None: ``kingfisher scan <input>`` itself
REPO_HOSTS = ('github', 'gitlab', 'azure_repos', 'bitbucket', 'gitea', 'huggingface')  # the kinds that enumerate repositories
STORAGE = ('s3', 'gcs', 'azure_blob', 'huggingface')  # the kinds that download objects into ``--object-cache-dir``
UPLOADS = ('archive', 'docker')  # the kinds that may scan a file the server hands over (``target.upload``)

MAX_FILE_MB = 8
MAX_REPOS = 200
GIT_REPO_TIMEOUT = 1800
MAX_RESULTS = 1000  # Jira issues or Confluence pages a task may ask for (Kingfisher's default is 100; ``--all`` is never passed)
DEFAULT_RESULTS = 100
OBJECT_BUDGET_MB = 4096
WALL_SECONDS = 4 * 3600  # the longest one task may run (a large organization with full history); the task may ask for less
MIN_WALL_SECONDS = 300
MAX_LISTED = 2000  # repositories a preview returns
MAX_REPOSITORIES = 500  # repository audit rows a result returns
MAX_EXCLUSIONS = 2000  # names a capped run may exclude past the clone limit
GITHUB_RETRY_WAIT = '300'  # KF_GITHUB_MAX_RETRY_WAIT_SECS: GitHub pacing, five minutes at most per request
COMMIT = re.compile(r'^[0-9a-f]{40}(?:[0-9a-f]{24})?$')

# The flags Kingfisher 2.25.0 documents (``kingfisher scan [<subcommand>] --help`` of the linux x64 release binary): the set every subcommand shares,
# then each subcommand's own. ``scan_argv`` uses nothing outside ``documented_flags(kind)``; client/tests/test_source_kingfisher.py checks the real
# binary's help in CI.
COMMON_FLAGS = frozenset((
    '--alert-detail', '--alert-dry-run', '--alert-finding-filter', '--alert-format', '--alert-include-secret', '--alert-min-confidence', '--alert-on',
    '--alert-prevent-empty', '--alert-report-url', '--alert-webhook', '--allow-internal-ips', '--audit-log', '--aws-region', '--baseline-file',
    '--blast-radius', '--confidence', '--config', '--disk-offload', '--enable-internal-ips-for', '--enable-rule-internal-ips', '--endpoint',
    '--endpoint-config', '--exclude-rule', '--exclude-vendor', '--extraction-depth', '--fallbacks', '--file-extension', '--format', '--full-validation-response',
    '--gcp-project', '--git-repo-timeout', '--help', '--ignore-comment', '--include-hidden-findings', '--jobs', '--load-builtins', '--manage-baseline',
    '--max-file-size', '--max-validation-response-length', '--min-entropy', '--modified-after', '--no-base64', '--no-binary', '--no-dedup', '--no-extract-archives',
    '--no-ignore', '--no-ignore-if-contains', '--no-limits', '--no-rule-cache', '--no-safe-list', '--no-timeouts', '--no-update-check', '--no-validate', '--only-valid',
    '--output', '--path-prefix', '--preview', '--prune-rule-cache', '--quiet', '--redact', '--rule', '--rule-cache-dir', '--rule-cache-max-age',
    '--rule-cache-max-entries', '--rule-stats', '--rules-path', '--self-update', '--skip-aws-account', '--skip-aws-account-file',
    '--skip-file-extension', '--skip-path-prefix', '--skip-regex', '--skip-word', '--tls-mode', '--turbo', '--user-agent-suffix', '--validation-filter',
    '--validation-retries', '--validation-rps', '--validation-rps-rule', '--validation-timeout', '--verbose', '--view-report', '--view-report-address',
    '--view-report-port'))
OWN_FLAGS = {
    None: frozenset(('--branch', '--branch-root', '--branch-root-commit', '--commit-metadata', '--exclude', '--git-clone', '--git-clone-dir',
                     '--git-history', '--git-url', '--include-contributors', '--keep-clones', '--repo-artifacts', '--repo-clone-limit',
                     '--scan-nested-repos', '--since-commit', '--since-hours', '--staged')),
    'github': frozenset(('--all-organizations', '--api-url', '--event-lookback-hours', '--exclude', '--github-exclude', '--include-contributors',
                         '--include-gists', '--list-only', '--organization', '--public-events', '--repo-clone-limit', '--repo-type', '--user',
                         '--user-file')),
    'gitlab': frozenset(('--all-groups', '--api-url', '--exclude', '--gitlab-exclude', '--group', '--include-contributors', '--include-snippets',
                         '--include-subgroups', '--list-only', '--repo-clone-limit', '--repo-type', '--user', '--user-file')),
    'azure': frozenset(('--all-projects', '--azure-exclude', '--azure-organization', '--azure-project', '--base-url', '--exclude', '--list-only',
                        '--repo-type')),
    'bitbucket': frozenset(('--all-workspaces', '--api-url', '--bitbucket-exclude', '--exclude', '--include-snippets', '--list-only', '--project',
                            '--repo-type', '--user', '--workspace')),
    'gitea': frozenset(('--all-organizations', '--api-url', '--exclude', '--gitea-exclude', '--list-only', '--organization', '--repo-type', '--user')),
    'huggingface': frozenset(('--huggingface-bucket', '--huggingface-dataset', '--huggingface-exclude', '--huggingface-model',
                              '--huggingface-organization', '--huggingface-space', '--huggingface-user', '--list-only', '--object-cache-dir')),
    'docker': frozenset(('--archive', '--exclude')),
    'jira': frozenset(('--all', '--exclude', '--include-attachments', '--include-changelog', '--include-comments', '--include-project-properties',
                       '--jql', '--max-issue-number', '--max-results', '--skip-project', '--url', '--walk-project')),
    'confluence': frozenset(('--all', '--cql', '--exclude', '--include-attachments', '--include-databases', '--include-versions', '--max-results',
                             '--space', '--status', '--url')),
    's3': frozenset(('--exclude', '--object-cache-dir', '--prefix', '--profile', '--role-arn')),
    'gcs': frozenset(('--exclude', '--object-cache-dir', '--prefix', '--service-account')),
    'azure-blob': frozenset(('--exclude', '--object-cache-dir')),
}
# Never passed, whatever the task says: each widens a source past what was connected (another organization, every group or workspace the token sees,
# contributors' own repositories, the public event stream), lifts a cap, reads a local profile or file, or hides the value from the server.
NEVER = frozenset(('--include-contributors', '--all-organizations', '--all-groups', '--all-workspaces', '--public-events', '--event-lookback-hours',
                   '--all', '--all-projects', '--redact', '--no-limits', '--no-timeouts', '--user-file', '--profile', '--role-arn', '--config',
                   '--endpoint-config', '--git-url', '--alert-webhook', '--view-report', '--disk-offload', '--only-valid', '--manage-baseline',
                   '--baseline-file', '--audit-log', '--rule-cache-dir', '--full-validation-response'))
HAS_LIST_ONLY = ('github', 'gitlab', 'azure_repos', 'bitbucket', 'gitea', 'huggingface')
HAS_CLONE_LIMIT = ('github', 'gitlab')

# The pass shared by every kind: JSON to a file, no update check, every place a secret was found, the image's caps, the validators on and paced, the
# access map of each credential validated active. ``--no-rule-cache``: nothing outside the task's directory is written.
_BASE = ['--format', 'json', '--no-update-check', '--no-dedup', '--max-file-size', str(MAX_FILE_MB), '--confidence', 'medium',
         '--validation-filter', 'all', '--no-rule-cache', '--jobs', '2']
_VALIDATE = ['--validation-rps', '1', '--validation-timeout', '10', '--validation-retries', '0', '--tls-mode', 'strict', kf.BLAST_RADIUS]

# The credential of each kind, as the server's secure read hands it over (``{field: value}``), and the Kingfisher environment variable each field
# becomes. Nothing else of the reply is read, and nothing is written to disk except a GCS service account, which Kingfisher reads only from a file
# (``SERVICE_ACCOUNT_FIELD``: a private file on a memory file system, wiped when the run ends).
CREDENTIAL_ENV = {
    'github': {'token': 'KF_GITHUB_TOKEN'},
    'gitlab': {'token': 'KF_GITLAB_TOKEN'},
    'azure_repos': {'token': 'KF_AZURE_TOKEN', 'pat': 'KF_AZURE_PAT', 'username': 'KF_AZURE_USERNAME'},
    'bitbucket': {'token': 'KF_BITBUCKET_TOKEN', 'username': 'KF_BITBUCKET_USERNAME'},
    'gitea': {'token': 'KF_GITEA_TOKEN', 'username': 'KF_GITEA_USERNAME'},
    'huggingface': {'token': 'KF_HUGGINGFACE_TOKEN', 'username': 'KF_HUGGINGFACE_USERNAME'},
    'docker': {'token': 'KF_DOCKER_TOKEN'},
    'jira': {'token': 'KF_JIRA_TOKEN', 'user': 'KF_JIRA_USER'},
    'confluence': {'token': 'KF_CONFLUENCE_TOKEN', 'user': 'KF_CONFLUENCE_USER'},
    's3': {'access_key': 'KF_AWS_KEY', 'secret_key': 'KF_AWS_SECRET', 'session_token': 'KF_AWS_SESSION_TOKEN'},
    'gcs': {},
    'azure_blob': {'sas': 'KF_AZURE_STORAGE_SAS', 'key': 'KF_AZURE_STORAGE_KEY', 'account': 'KF_AZURE_STORAGE_ACCOUNT',
                   'token': 'KF_AZURE_STORAGE_TOKEN'},
    'archive': {},
}
SERVICE_ACCOUNT_FIELD = 'service_account'  # gcs: the service account JSON, passed as --service-account <private file>
GIT_PROVIDERS = ('github', 'gitlab', 'azure_repos', 'bitbucket', 'gitea', 'huggingface')  # whose token a ``git_url`` source may use
MAX_CREDENTIAL = 16384

# The environment a run never inherits from the Sentinel: Kingfisher's own variables (only the task's credential is set), anything that would point a
# client at another endpoint, and any ambient cloud, registry or Git identity of the machine, so a source is read with its own credential or none.
_DROPPED_ENV = re.compile(r'^(?:KF_.*|.*_BASE_URL|AWS_.*|GOOGLE_.*|GCE_.*|GCLOUD_.*|CLOUDSDK_.*|AZURE_.*|MSI_.*|IDENTITY_.*|IMDS_.*|DOCKER_.*|'
                          r'HF_.*|HUGGING_FACE_.*|GITHUB_.*|GH_.*|GITLAB_.*|GIT_.*|SSH_.*|BITBUCKET_.*|GITEA_.*|JIRA_.*|CONFLUENCE_.*|HOME|TMPDIR|XDG_.*)$',
                          re.IGNORECASE)
DEAD_METADATA = '127.0.0.1:9'  # where a cloud SDK's metadata lookup is sent: a closed local port, so a machine's own cloud identity is never used


class SourceError(ValueError):
    """The task names a source this client will not build a command for. The message never contains a credential."""


# ----------------------------------------------------------------------------- checking what the task says

_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._~/@+-]{0,254}$')
_GLOB = re.compile(r'^[A-Za-z0-9*?\[\]][A-Za-z0-9._~/@+*?\[\]:!-]{0,254}$')
_PREFIX = re.compile(r'^[^\x00-\x1f\x7f]{1,1024}$')
_BUCKET = re.compile(r'^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$')
_IMAGE = re.compile(r'^[a-z0-9][a-z0-9._/:@-]{0,499}$')
_PROJECT_KEY = re.compile(r'^[A-Za-z][A-Za-z0-9_]{0,99}$')
_QUERY = re.compile(r'^[^\x00-\x08\x0b-\x1f\x7f]{1,2000}$')


def documented_flags(kind):
    """Every flag Kingfisher 2.25.0's help documents for the subcommand ``kind`` runs."""
    return COMMON_FLAGS | OWN_FLAGS[SUBCOMMAND[kind]]


def _text(source, key, pattern, what, required=False):
    value = source.get(key)
    if value is None or value == '':
        if required:
            raise SourceError(f'the source names no {what}')
        return None
    if not isinstance(value, str) or value.startswith('-') or not pattern.match(value):
        raise SourceError(f'the {what} is not one this client accepts')
    return value


def _list(source, key, pattern, what, most=100):
    values = source.get(key) or []
    if not isinstance(values, list) or len(values) > most:
        raise SourceError(f'the {what} list is not one this client accepts')
    return [_text({key: v}, key, pattern, what, required=True) for v in values]


def _flag(source, key):
    value = source.get(key, True)  # on unless the task turns it off: gists, snippets, subgroups, comments and history are read by default
    if not isinstance(value, bool):
        raise SourceError(f'{key} is not a boolean')
    return value


def https_url(value, what, path=True):
    """``value`` when it is a plain ``https`` URL with a host and no login, query or fragment (and no path, unless ``path``); ``SourceError``
    otherwise. Its host still goes through the client's scope floor before anything connects."""
    if not isinstance(value, str) or not 8 <= len(value) <= 2000 or any(not c.isprintable() or c.isspace() for c in value):
        raise SourceError(f'the {what} is not a URL this client accepts')
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - a bad port raises here
    except ValueError:
        raise SourceError(f'the {what} is not a URL this client accepts') from None
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise SourceError(f'the {what} must be an https URL with no login, query or fragment')
    if not path and parts.path not in ('', '/'):
        raise SourceError(f'the {what} must name a host only')
    return value


# The service each kind reaches when the task names no host of its own (Kingfisher's defaults), so the scope floor and the operator's deny list judge
# them too. A bucket is reached under its provider's storage host.
DEFAULT_HOSTS = {'github': ('api.github.com', 'github.com'), 'gitlab': ('gitlab.com',), 'azure_repos': ('dev.azure.com',),
                 'bitbucket': ('api.bitbucket.org', 'bitbucket.org'), 'gitea': ('gitea.com',), 'huggingface': ('huggingface.co',),
                 's3': ('s3.amazonaws.com',), 'gcs': ('storage.googleapis.com',)}
DOCKER_HUB = 'registry-1.docker.io'


def _registry(image):
    first = image.split('/', 1)[0]
    return first.split(':')[0].lower() if '/' in image and ('.' in first or ':' in first or first == 'localhost') else DOCKER_HUB


def hosts_of(kind, source):
    """The host names a run of ``source`` connects to: the ones the task names (a custom API base, a Jira site, a container URL, a repository URL, an
    image's registry) or, without one, the service's own (``DEFAULT_HOSTS``). The client judges each against its scope floor and deny list before
    Kingfisher starts."""
    urls = [source.get(k) for k in ('api_url', 'base_url', 'url', 'container_url') if isinstance(source.get(k), str)]
    hosts = {urlsplit(u).hostname.lower() for u in urls if urlsplit(u).hostname}
    if kind == 'docker':
        hosts |= {_registry(i) for i in source.get('images') or [] if isinstance(i, str)}
    elif not hosts:
        hosts |= set(DEFAULT_HOSTS.get(kind, ()))
    return sorted(hosts)


def _one_of(source, keys, what):
    named = [k for k in keys if source.get(k) not in (None, '', [])]
    if len(named) != 1:
        raise SourceError(f'the source names exactly one {what} ({", ".join(keys)})')
    return named[0]


def limits_of(target):
    """The task's caps, each held to this client's ceiling: ``(max_file_mb, repo_clone_limit, git_repo_timeout, max_results, object_budget_mb,
    wall_seconds)``."""
    raw = target.get('limits') if isinstance(target.get('limits'), dict) else {}

    def cap(key, default, low, high):
        value = raw.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int):
            value = default
        return max(low, min(high, value))
    return {'max_file_mb': cap('max_file_mb', MAX_FILE_MB, 1, MAX_FILE_MB), 'repo_clone_limit': cap('repo_clone_limit', MAX_REPOS, 1, MAX_REPOS),
            'git_repo_timeout': cap('git_repo_timeout', GIT_REPO_TIMEOUT, 60, GIT_REPO_TIMEOUT),
            'max_results': cap('max_results', DEFAULT_RESULTS, 1, MAX_RESULTS), 'object_budget_mb': cap('object_budget_mb', OBJECT_BUDGET_MB, 1, OBJECT_BUDGET_MB),
            'wall_seconds': cap('timeout_seconds', WALL_SECONDS, MIN_WALL_SECONDS, WALL_SECONDS)}


# ----------------------------------------------------------------------------- the per-kind argv

def _source_args(kind, source, limits, cache_dir=None, upload_path=None, service_account_path=None):
    """The subcommand's own arguments for ``source`` (everything after ``scan [<subcommand>]`` that names what is read)."""
    args = []
    if kind == 'github':
        key = _one_of(source, ('organization', 'user'), 'organization or user')
        args += [f'--{key}', _text(source, key, _NAME, key, True)]
        for name in _list(source, 'exclude', _GLOB, 'excluded repository'):
            args += ['--github-exclude', name]
        args += ['--repo-type', _choice(source, 'repo_type', ('source', 'fork', 'all'), 'all')]
        if _flag(source, 'include_gists') and key == 'user':
            args.append('--include-gists')
        args += _api(source, 'api_url', '--api-url')
        args += ['--repo-clone-limit', str(limits['repo_clone_limit'])]
    elif kind == 'gitlab':
        key = _one_of(source, ('group', 'user'), 'group or user')
        args += [f'--{key}', _text(source, key, _NAME, key, True)]
        if key == 'group' and _flag(source, 'include_subgroups'):
            args.append('--include-subgroups')
        if _flag(source, 'include_snippets'):
            args.append('--include-snippets')
        for name in _list(source, 'exclude', _GLOB, 'excluded project'):
            args += ['--gitlab-exclude', name]
        args += ['--repo-type', _choice(source, 'repo_type', ('all', 'owner', 'member'), 'all')]
        args += _api(source, 'api_url', '--api-url')
        args += ['--repo-clone-limit', str(limits['repo_clone_limit'])]
    elif kind == 'azure_repos':
        key = _one_of(source, ('organization', 'projects'), 'organization or projects')
        if key == 'organization':
            args += ['--azure-organization', _text(source, 'organization', _NAME, 'organization', True)]
        else:
            for project in _list(source, 'projects', _NAME, 'project', most=20):
                args += ['--azure-project', project]
        for name in _list(source, 'exclude', _GLOB, 'excluded repository'):
            args += ['--azure-exclude', name]
        args += ['--repo-type', _choice(source, 'repo_type', ('source', 'fork', 'all'), 'all')]
        args += _api(source, 'base_url', '--base-url')
    elif kind == 'bitbucket':
        key = _one_of(source, ('workspace', 'project', 'user'), 'workspace, project or user')
        args += [f'--{key}', _text(source, key, _NAME, key, True)]
        if _flag(source, 'include_snippets') and key != 'project':
            args.append('--include-snippets')
        for name in _list(source, 'exclude', _GLOB, 'excluded repository'):
            args += ['--bitbucket-exclude', name]
        args += ['--repo-type', _choice(source, 'repo_type', ('source', 'fork', 'all'), 'all')]
        args += _api(source, 'api_url', '--api-url')
    elif kind == 'gitea':
        key = _one_of(source, ('organization', 'user'), 'organization or user')
        args += [f'--{key}', _text(source, key, _NAME, key, True)]
        for name in _list(source, 'exclude', _GLOB, 'excluded repository'):
            args += ['--gitea-exclude', name]
        args += ['--repo-type', _choice(source, 'repo_type', ('source', 'fork', 'all'), 'all')]
        args += _api(source, 'api_url', '--api-url')
    elif kind == 'huggingface':
        named = 0
        for key in ('organization', 'user'):
            value = _text(source, key, _NAME, key)
            if value:
                args += [f'--huggingface-{key}', value]
                named += 1
        for key, flag in (('models', '--huggingface-model'), ('datasets', '--huggingface-dataset'), ('spaces', '--huggingface-space'),
                          ('buckets', '--huggingface-bucket')):
            for value in _list(source, key, _NAME, key[:-1], most=50):
                args += [flag, value]
                named += 1
        if not named:
            raise SourceError('the source names no Hugging Face organization, user, model, dataset, space or bucket')
        for name in _list(source, 'exclude', _GLOB, 'excluded resource'):
            args += ['--huggingface-exclude', name]
        args += ['--object-cache-dir', str(cache_dir)]
    elif kind == 'docker':
        images = _list(source, 'images', _IMAGE, 'image', most=20)
        if upload_path is not None:
            if images:
                raise SourceError('a Docker source names images or an uploaded archive, not both')
            args += ['--archive', str(upload_path)]
        elif images:
            args += images
        else:
            raise SourceError('the source names no image')
    elif kind == 'jira':
        args += ['--url', https_url(source.get('url'), 'Jira URL'), '--jql', _text(source, 'jql', _QUERY, 'JQL query', True)]
        for key in _list(source, 'skip_projects', _PROJECT_KEY, 'project key'):
            args += ['--skip-project', key]
        args += ['--max-results', str(limits['max_results'])]
        if _flag(source, 'include_comments'):
            args.append('--include-comments')
        if _flag(source, 'include_changelog'):
            args.append('--include-changelog')
    elif kind == 'confluence':
        args += ['--url', https_url(source.get('url'), 'Confluence URL'), '--cql', _text(source, 'cql', _QUERY, 'CQL query', True),
                 '--max-results', str(limits['max_results'])]
    elif kind in ('s3', 'gcs'):
        args.append(_text(source, 'bucket', _BUCKET, 'bucket', True))
        prefix = _text(source, 'prefix', _PREFIX, 'prefix')
        if prefix:
            args += ['--prefix', prefix]
        if kind == 'gcs' and service_account_path is not None:
            args += ['--service-account', str(service_account_path)]
        args += ['--object-cache-dir', str(cache_dir)]
    elif kind == 'azure_blob':
        url = https_url(source.get('container_url'), 'container URL')
        if not urlsplit(url).path.strip('/'):
            raise SourceError('the container URL names no container')
        args += [url, '--object-cache-dir', str(cache_dir)]
    else:
        raise SourceError(f'unknown source kind {str(kind)[:40]!r}')
    return args


def _choice(source, key, allowed, default):
    value = source.get(key) or default
    if value not in allowed:
        raise SourceError(f'{key} is not one of {", ".join(allowed)}')
    return value


def _api(source, key, flag):
    value = source.get(key)
    return [flag, https_url(value, 'API URL')] if value else []


def scan_argv(binary, kind, source, out_path, limits=None, cache_dir=None, upload_path=None, service_account_path=None, list_only=False,
              since_commit=None, clone_dir=None, rules_path=None, skip_words=(), skip_regex=(), exclusions=(), validate=True):
    """The one Kingfisher run of a ``source_scan`` task (``list_only``: the subcommand's ``--list-only``, which prints the repositories it would read
    and fetches nothing else). ``exclusions``: repositories past the clone limit of a kind without ``--repo-clone-limit`` (``overflow_exclusions``).
    ``since_commit`` (``git_url`` only): the head the last scan read, so only what came after it is read. ``validate`` False (a Kingfisher that is not
    the reviewed version) runs ``--no-validate`` and maps nothing; everything else is the same."""
    if kind not in KINDS:
        raise SourceError(f'unknown source kind {str(kind)[:40]!r}')
    if not isinstance(source, dict):
        raise SourceError('the source is not an object')
    limits = limits or limits_of({})
    sub = SUBCOMMAND[kind]
    if list_only and kind not in HAS_LIST_ONLY:
        raise SourceError(f'Kingfisher has no --list-only for {kind}')
    if since_commit is not None and (kind != 'git_url' or not isinstance(since_commit, str) or not COMMIT.match(since_commit)):
        raise SourceError('only a git_url source takes a since_commit, and it is a full commit hash')
    argv = [binary, 'scan']
    if kind == 'git_url':
        url = https_url(source.get('url'), 'repository URL')
        argv.append(url)
        if source.get('provider') in ARTIFACT_PROVIDERS and _flag(source, 'include_artifacts'):
            argv.append('--repo-artifacts')  # the repository's issues, pull requests and wiki (GitHub, GitLab, Gitea), read with the same token
        if since_commit:
            argv += ['--since-commit', since_commit]
        if clone_dir is not None:
            argv += ['--git-clone-dir', str(clone_dir), '--keep-clones']  # inside the task's directory, which is removed afterwards
    elif kind == 'archive':
        if upload_path is None:
            raise SourceError('an archive source needs its uploaded file')
        argv += [str(upload_path)]
    else:
        argv.append(sub)
        argv += _source_args(kind, source, limits, cache_dir=cache_dir, upload_path=upload_path, service_account_path=service_account_path)
        if exclusions:
            flag = EXCLUDE_FLAG.get(kind)
            if not flag or len(exclusions) > MAX_EXCLUSIONS:
                raise SourceError('the repositories past the clone limit cannot be excluded')
            for name in exclusions:
                argv += [flag, _text({'x': name}, 'x', _GLOB, 'excluded repository', True)]
    if list_only:
        argv += ['--list-only', '--no-update-check']
        return check_argv(argv, kind, list_only=True)
    argv += ['--output', str(out_path), *([] if validate else ['--no-validate']), *_BASE]
    argv[argv.index('--max-file-size') + 1] = str(limits['max_file_mb'])
    argv += ['--git-repo-timeout', str(limits['git_repo_timeout'])]
    if validate:
        argv += [*_VALIDATE, '--rules-path', str(kf.DETECT_ONLY_FILE)]  # the rules whose validator writes are detected, never validated
    if rules_path:
        argv += ['--rules-path', str(rules_path)]
    for word in kf._words(skip_words, 100, 100):
        argv += ['--skip-word', word]
    for pattern in kf._words(skip_regex, 50, 200):
        argv += ['--skip-regex', pattern]
    return check_argv(argv, kind, validating=validate)


ARTIFACT_PROVIDERS = ('github', 'gitlab', 'gitea')  # the hosts whose server-side artifacts --repo-artifacts reads (USAGE.md)
EXCLUDE_FLAG = {'github': '--github-exclude', 'gitlab': '--gitlab-exclude', 'azure_repos': '--azure-exclude', 'bitbucket': '--bitbucket-exclude',
                'gitea': '--gitea-exclude', 'huggingface': '--huggingface-exclude'}


def check_argv(argv, kind, validating=True, list_only=False):
    """Refuse an argv this kind's subcommand does not document, any flag in ``NEVER``, and everything ``secrets.check_argv`` refuses (a revoke, a self
    update, a widened mapping scope, internal addresses for validators, a config file, a missing ``--no-update-check``). A ``--list-only`` run has no
    report and no validation: it lists and stops."""
    words = [str(a) for a in argv]
    flags = {w.split('=')[0] for w in words[2:] if w.startswith('--')}
    unknown = sorted(flags - documented_flags(kind))
    if unknown:
        raise kf.ArgvError(f'not documented for this subcommand: {", ".join(unknown)}')
    never = sorted(flags & NEVER)
    if never:
        raise kf.ArgvError(f'refused: {", ".join(never)}')
    if any(w.startswith('-') and not w.startswith('--') for w in words[2:]):  # no value the task supplies may start with '-' (checked where it is read)
        raise kf.ArgvError('short flags are never passed')
    if list_only:
        if flags - {'--list-only', '--no-update-check', *SOURCE_VALUE_FLAGS} or '--no-update-check' not in flags:
            raise kf.ArgvError('a list-only run names its source and nothing else, and never checks for updates')
        return argv
    kf.check_argv(argv, validating=validating)
    if '--format' not in words or words[words.index('--format') + 1] != 'json':
        raise kf.ArgvError('every run writes JSON')
    return argv


# flags whose next word is a value the task supplied (it may begin with anything allowed by its own check, never with "-")
SOURCE_VALUE_FLAGS = frozenset(('--organization', '--user', '--group', '--workspace', '--project', '--azure-organization', '--azure-project',
                                '--github-exclude', '--gitlab-exclude', '--azure-exclude', '--bitbucket-exclude', '--gitea-exclude',
                                '--huggingface-exclude', '--huggingface-organization', '--huggingface-user', '--huggingface-model',
                                '--huggingface-dataset', '--huggingface-space', '--huggingface-bucket', '--repo-type', '--api-url', '--base-url',
                                '--include-gists', '--include-snippets', '--include-subgroups', '--repo-clone-limit', '--object-cache-dir'))


# ----------------------------------------------------------------------------- the clone cap of kinds without --repo-clone-limit

_HF_URL = re.compile(r'^https://huggingface\.co/(?:(datasets|spaces)/)?([A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*?)(?:\.git)?/?$')
_HF_BUCKET = re.compile(r'^hf://buckets/([A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*)/?$')
_SAFE = re.compile(r'^[A-Za-z0-9._ -]+$')
HF_TYPES = {'datasets': 'dataset', 'spaces': 'space'}


def exclusion_for(kind, url):
    """The ``--<kind>-exclude`` name of one repository Kingfisher's ``--list-only`` printed, or ``None`` when its URL does not map to one plainly (a
    glob character in a name, an unknown URL form)."""
    text = str(url or '').strip()
    if kind == 'huggingface':
        found = _HF_BUCKET.match(text)
        if found:
            return f'bucket:{found.group(1)}'
        found = _HF_URL.match(text)
        if found:
            return f'{HF_TYPES.get(found.group(1), "model")}:{found.group(2)}'
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    segments = [s for s in parts.path.split('/') if s]
    if segments and segments[-1].endswith('.git'):
        segments[-1] = segments[-1][:-4]
    if kind == 'azure_repos':  # https://dev.azure.com/<org>/<project>/_git/<repo>, or https://<org>.visualstudio.com/<project>/_git/<repo>
        if '_git' not in segments:
            return None
        at = segments.index('_git')
        before = segments[:at]
        if parts.hostname and parts.hostname.endswith('.visualstudio.com'):
            before = [parts.hostname.split('.')[0], *before]
        if len(before) < 2 or len(segments) != at + 2:
            return None
        names = [before[-2], before[-1], segments[at + 1]]
    elif kind in ('bitbucket', 'gitea', 'github', 'gitlab'):
        if kind == 'bitbucket' and segments[:1] == ['scm']:
            segments = segments[1:]  # Bitbucket Server: /scm/<project>/<repo>.git
        if len(segments) < 2:
            return None
        names = segments[-2:] if kind != 'gitlab' else segments
    else:
        return None
    if not all(_SAFE.match(n) for n in names):
        return None
    return '/'.join(names)


def overflow_exclusions(kind, listed, limit):
    """The exclusions that hold a kind without ``--repo-clone-limit`` to ``limit`` repositories: every listed one past the first ``limit`` (in the order
    Kingfisher lists them), as ``(names, dropped)``. ``SourceError`` when one of them cannot be named plainly or there are more than this client passes:
    the run would then read more than its cap."""
    over = list(listed)[limit:]
    if not over:
        return [], 0
    if len(over) > MAX_EXCLUSIONS:
        raise SourceError(f'the source lists {len(listed)} repositories, more than {limit + MAX_EXCLUSIONS}: name the ones to read or exclude the rest')
    names = []
    for url in over:
        name = exclusion_for(kind, url)
        if name is None:
            raise SourceError('a repository past the clone limit cannot be excluded by name; narrow the source')
        names.append(name)
    return names, len(over)


def read_listed(text, most=MAX_LISTED):
    """The repositories (and Hugging Face resources) a ``--list-only`` run printed, one URL a line, as ``(urls, dropped)``."""
    urls = []
    for line in (text or '').splitlines():
        line = line.strip()
        if not line or len(line) > 2000 or not line.startswith(('https://', 'http://', 'hf://', 'ssh://', 'git@')):
            continue
        if line not in urls:
            urls.append(line)
    return urls[:most], max(0, len(urls) - most)


# ----------------------------------------------------------------------------- the report

def _git_locator(meta, line):
    commit = meta.get('commit') if isinstance(meta.get('commit'), dict) else {}
    file = meta.get('file') if isinstance(meta.get('file'), dict) else {}
    out = {'type': 'git', 'repository': _clip(meta.get('repository_url'), 2000), 'commit': commit.get('id') if COMMIT.match(str(commit.get('id') or '')) else None,
           'path': _clip(file.get('path'), 1000), 'line': line, 'url': _clip(file.get('url') or commit.get('url') or meta.get('repository_url'), 2000)}
    return out


def _clip(value, most):
    return value[:most] if isinstance(value, str) and value else None


def locator(kind, finding, work=None):
    """Where one finding is, from Kingfisher's report: ``{type, ...}`` with ``type`` one of ``git`` (repository, commit, path, line), ``image`` (image
    and path inside it), ``object`` (bucket and key), ``issue`` (Jira issue key), ``page`` (Confluence page), ``file`` (archive and path inside it).
    ``url`` is the best link Kingfisher gave (the file at its commit, the issue, the object URL), else its own path text. A path inside the task's own
    temporary directory ``work`` is never sent."""
    line = finding.get('line') if isinstance(finding.get('line'), int) and not isinstance(finding.get('line'), bool) and finding['line'] >= 0 else None
    meta = finding.get('git_metadata')
    if isinstance(meta, dict) and meta.get('repository_url'):
        return {k: v for k, v in _git_locator(meta, line).items() if v is not None}
    path = str(finding.get('path') or '')
    inside = bool(work) and path.startswith(str(work))
    if inside:
        path = path[len(str(work)):].lstrip('/')
    out = {'line': line}
    if path.startswith(('s3://', 'gs://')):
        bucket, _, key = path[5:].partition('/')
        out.update(type='object', bucket=bucket[:255], key=key[:1024], url=path[:2000])
    elif path.startswith('hf://buckets/'):
        rest = path[len('hf://buckets/'):].split('/')
        out.update(type='object', bucket='/'.join(rest[:2])[:255], key='/'.join(rest[2:])[:1024], url=path[:2000])
    elif kind == 'azure_blob' and path.startswith('https://'):
        segments = urlsplit(path).path.lstrip('/').split('/')
        out.update(type='object', bucket=segments[0][:255], key='/'.join(segments[1:])[:1024], url=path[:2000])
    elif kind == 'jira' and path.startswith(('https://', 'http://')):  # Kingfisher names an issue by its /browse/<key> link
        out.update(type='issue', issue=path.rstrip('/').rsplit('/', 1)[-1][:100], url=path[:2000])
    elif kind == 'confluence' and path.startswith(('https://', 'http://')):
        found = re.search(r'/pages/(\d+)', path)  # Confluence's own link: .../spaces/<space>/pages/<id>/<title>
        out.update(type='page', page=(found.group(1) if found else path.rstrip('/').rsplit('/', 1)[-1])[:200], url=path[:2000])
    elif kind == 'docker' and ' | ' in path:
        image, _, inner = path.partition(' | ')
        image = PurePosixPath(image).name if inside or image.startswith('/') else image  # an uploaded archive: its file name, never the task's path
        out.update(type='image', image=image[:500], path=inner[:1000], url=f'{image} | {inner}'[:2000])
    elif kind == 'archive' and '!' in path:  # Kingfisher names a file inside an archive <archive>!<path>
        archive, _, inner = path.partition('!')
        out.update(type='file', archive=PurePosixPath(archive).name[:255], path=inner[:1000], url=f'{PurePosixPath(archive).name}!{inner}'[:2000])
    else:
        out.update(type='file', path=PurePosixPath(path).name[:1000] if path.startswith('/') else path[:1000], url=(path or kind)[:2000])
    return {k: v for k, v in out.items() if v not in (None, '')}


def read_report(text, kind, keep_validation=True, work=None, cuts=None):
    """``(findings, repositories, truncated)`` from Kingfisher's JSON report of a source scan: each finding in the ``secrets_scan`` shape (rule, value,
    line, confidence, entropy, the validation outcome, its allow-listed metadata, the access summary of a credential validated active) with its
    ``url`` and ``locator``; a pair's secret half as a finding of its own at the same place. ``repositories``: the report's audit, one row per
    repository (its URL, scan status and the head it scanned). Never the validation response, a command line or a path inside the task's directory."""
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        raise ValueError('the Kingfisher report is not JSON') from None
    records = doc.get('findings') if isinstance(doc, dict) else None
    if not isinstance(records, list):
        raise ValueError('the Kingfisher report has no findings list')
    out, truncated = [], False
    access = kf.access_by_fingerprint(doc) if keep_validation else {}
    for record in records:
        rule = record.get('rule') if isinstance(record, dict) else None
        finding = record.get('finding') if isinstance(record, dict) else None
        if not isinstance(rule, dict) or not isinstance(finding, dict):
            continue
        rule_id = str(rule.get('id') or '')
        if not kf.RULE_ID.match(rule_id) or not kf._secret_ok(finding.get('snippet')):
            continue
        place = locator(kind, finding, work)
        validation = finding.get('validation') if isinstance(finding.get('validation'), dict) else {}
        outcome = validation.get('outcome') if keep_validation and validation.get('outcome') in kf.OUTCOMES else 'not_attempted'
        row = {'rule_id': rule_id, 'rule_name': str(rule.get('name') or '')[:200], 'url': place.get('url') or kind, 'secret': finding['snippet'],
               'line': place.get('line'), 'confidence': finding.get('confidence') if finding.get('confidence') in ('low', 'medium', 'high') else '',
               'entropy': str(finding.get('entropy') or '')[:20], 'validation': {'outcome': outcome}, 'locator': place}
        meta = kf._meta(validation.get('response')) if keep_validation else {}
        if meta:
            row['validation_meta'] = meta
        mapped = access.get(str(finding.get('fingerprint') or '')) if outcome == 'verified_active' else None
        if mapped:
            row['access'] = mapped
        rows = [row]
        component = kf.COMPONENTS.get(rule_id)
        captures = finding.get('dependent_captures') if isinstance(finding.get('dependent_captures'), dict) else {}
        if component and kf._secret_ok(captures.get(component[0])):
            rows.append({**row, 'rule_id': component[1], 'rule_name': '', 'secret': captures[component[0]], 'validation': {'outcome': 'not_attempted'}})
            rows[-1].pop('validation_meta', None)
            rows[-1].pop('access', None)
        for item in rows:
            if len(out) >= kf.MAX_FINDINGS:
                truncated = True
                if cuts is not None:
                    cuts.items('findings', kf.MAX_FINDINGS, 1)
                continue
            out.append(item)
    return out, repositories(doc, work), truncated


_STATUS = re.compile(r'^[a-z_]{1,20}$')


def repositories(doc, work=None):
    """One row per repository the report's audit names: ``{url, status, head?, error?}``. ``head`` (the tip a full scan read) is what a later
    ``git_url`` task passes as ``since_commit``. A local working copy (an image or issue export Kingfisher made in the task's directory) is not a
    repository and is left out."""
    audit = doc.get('audit') if isinstance(doc, dict) and isinstance(doc.get('audit'), dict) else {}
    rows = []
    for repo in audit.get('repositories') if isinstance(audit.get('repositories'), list) else ():
        if not isinstance(repo, dict):
            continue
        url = str(repo.get('repository') or '')
        if repo.get('source') == 'local' or not url.startswith(('https://', 'http://', 'hf://', 'ssh://')) or (work and str(work) in url):
            continue
        scan = repo.get('scan') if isinstance(repo.get('scan'), dict) else {}
        git = repo.get('git') if isinstance(repo.get('git'), dict) else {}
        row = {'url': url[:2000], 'status': scan.get('status') if _STATUS.match(str(scan.get('status') or '')) else 'unknown'}
        head = git.get('tip_sha')
        if isinstance(head, str) and COMMIT.match(head):
            row['head'] = head
        fetch = repo.get('fetch') if isinstance(repo.get('fetch'), dict) else {}
        error = scan.get('error') or fetch.get('error')
        if isinstance(error, str) and error:
            row['error'] = ''.join(c for c in error if c.isprintable())[:200]
        rows.append(row)
        if len(rows) >= MAX_REPOSITORIES:
            break
    return rows


def since_commit_failed(doc, stderr=''):
    """Whether a run told to start after a commit could not find it (a rewritten history, a pruned branch): Kingfisher then scans nothing for that
    repository and marks it partial, so the client scans its full history instead of reporting an empty result."""
    if 'Failed to resolve --since-commit' in (stderr or ''):
        return True
    audit = doc.get('audit') if isinstance(doc, dict) and isinstance(doc.get('audit'), dict) else {}
    for repo in audit.get('repositories') if isinstance(audit.get('repositories'), list) else ():
        git = repo.get('git') if isinstance(repo, dict) and isinstance(repo.get('git'), dict) else {}
        scan = repo.get('scan') if isinstance(repo, dict) and isinstance(repo.get('scan'), dict) else {}
        if git.get('base_ref') and not git.get('base_sha') and scan.get('status') in ('partial', 'failed'):
            return True
    return False


def stats_of(doc):
    """Kingfisher's own counts from the report's metadata: ``{blobs, bytes}``."""
    meta = doc.get('metadata') if isinstance(doc, dict) and isinstance(doc.get('metadata'), dict) else {}
    summary = meta.get('summary') if isinstance(meta.get('summary'), dict) else {}

    def count(key):
        value = summary.get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0
    return {'blobs': count('blobs_scanned'), 'bytes': count('bytes_scanned')}


# ----------------------------------------------------------------------------- credentials and environment

def credential_env(kind, credential, provider=None):
    """``{env var: value}`` for the credential the server's secure read returned (``{field: value}``), mapped through ``CREDENTIAL_ENV``: a field the
    kind does not take is ignored, a value that is not a short printable string is refused. ``git_url`` uses its ``provider``'s mapping. The GCS service
    account is not in it (the client writes it to a private file)."""
    table = CREDENTIAL_ENV.get(provider if kind == 'git_url' else kind)
    if table is None:
        raise SourceError('this source takes no credential')
    if not isinstance(credential, dict):
        raise SourceError('the credential the server handed over is not an object')
    env = {}
    for field, name in table.items():
        value = credential.get(field)
        if value is None or value == '':
            continue
        if not isinstance(value, str) or len(value) > MAX_CREDENTIAL or any(c in value for c in '\x00\r\n'):
            raise SourceError('the credential the server handed over is not one this client passes on')
        env[name] = value
    storage = [k for k in ('KF_AZURE_STORAGE_SAS', 'KF_AZURE_STORAGE_KEY', 'KF_AZURE_STORAGE_TOKEN') if k in env]
    if len(storage) > 1:
        raise SourceError('an Azure Blob credential is one SAS, one account key or one token')
    if ('KF_AWS_KEY' in env) != ('KF_AWS_SECRET' in env):
        raise SourceError('an S3 credential needs both its access key and its secret key')
    return env


def run_env(base, work, kind, credential_env_=None, provider=None):
    """The environment of a source run: ``base`` without ``_DROPPED_ENV`` (no ambient cloud, registry or Git identity, no endpoint override, none of
    Kingfisher's own variables), a home and temporary directory inside the task's ``work`` directory (clones and exports land there and are removed
    with it; no credential file of the machine is read), every cloud metadata lookup pointed at a closed local port, Git never prompting, GitHub pacing,
    and the task's credential. The values live in this mapping and the child's environment only."""
    env = {k: v for k, v in dict(base).items() if not _DROPPED_ENV.match(k)}
    env.update({'HOME': f'{work}/home', 'TMPDIR': f'{work}/tmp', 'XDG_CONFIG_HOME': f'{work}/home/.config', 'XDG_CACHE_HOME': f'{work}/home/.cache',
                'AWS_EC2_METADATA_DISABLED': 'true', 'AWS_SHARED_CREDENTIALS_FILE': '/dev/null', 'AWS_CONFIG_FILE': '/dev/null',
                'GCE_METADATA_HOST': DEAD_METADATA, 'GCE_METADATA_IP': DEAD_METADATA, 'GCE_METADATA_ROOT': DEAD_METADATA,
                'IDENTITY_ENDPOINT': f'http://{DEAD_METADATA}', 'MSI_ENDPOINT': f'http://{DEAD_METADATA}', 'DOCKER_CONFIG': f'{work}/home/.docker',
                'GIT_TERMINAL_PROMPT': '0', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null'})
    if kind == 'github' or (kind == 'git_url' and provider == 'github'):
        env['KF_GITHUB_MAX_RETRY_WAIT_SECS'] = GITHUB_RETRY_WAIT
    env.update(credential_env_ or {})
    return env
