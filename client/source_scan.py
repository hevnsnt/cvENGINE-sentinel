"""The ``source_scan`` kind: one connected source (a code host organization or user, an image, a Jira or Confluence query, a bucket, one Git repository,
an uploaded archive) read and scanned by Kingfisher in one pass, with its validators and ``--blast-radius`` on. The command lines and the report reader
are ``cvengine_scanner.sources``; this module reads the credential, fetches an upload, runs Kingfisher and holds the caps.

* **The credential** is read once per task through the server's single-use secure read (``POST sentinel/tasks/<id>/secret``, answer
  ``{"source_credential": {...}}``) only when the task says ``credential: true``, and only by this function's caller. It lives in this process's
  memory and in the Kingfisher child's environment for the run (a GCS service account, which Kingfisher reads only from a file, in a 0600 file in a
  private 0700 directory on a memory file system, overwritten and removed when the run ends). It is never logged, never put in an error and never sent
  back: every string of the result except a finding's own value has each credential value replaced by ``***``. A task that says it needs a credential
  never runs without one.
* **Ambient identity is never used.** The run's environment drops every cloud, registry and Git variable of this machine, points the cloud metadata
  lookups at a closed local port and gives Kingfisher a home inside the task's directory (``sources.run_env``), so a source is read with its own
  credential or anonymously, never as this Sentinel.
* **Scope.** Every host the task names (a custom API URL, a Jira or Confluence site, a container URL, a repository URL) is judged by this Sentinel's
  scope floor (``client.scope``) before Kingfisher starts.
* **Caps.** The task's wall time (four hours at most), Kingfisher's own caps in the argv, the clone limit (by exclusion, from a ``--list-only`` pass, for
  a kind whose subcommand has no ``--repo-clone-limit``), and an object budget on the task's temporary directory (4 GB for storage): past it the run
  is stopped and the task fails with that reason, never with a partial result read as complete.
* **Incremental history.** A ``git_url`` task that names ``since_commit`` reads only the commits after it; when Kingfisher cannot find that commit (a
  rewritten history) the run is repeated over the full history and the result says so. The head that was read comes back in ``repositories``.

Everything the run wrote (clones, exports, downloaded objects, the report) is in one temporary directory that is removed when the task ends, however
it ends.
"""
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time

from cvengine_scanner import secrets as kf
from cvengine_scanner import sources as src
from cvengine_scanner.parsers import Cuts

from . import scope, signed_in, tools

logger = logging.getLogger('sentinel.sources')

BUDGET_TICK_SECONDS = 5.0
WORK_CEILING_MB = 16 * 1024  # a run that is not a storage read (clones, an image's layers) is still stopped past this much disk
MAX_LIST_BYTES = 4 * 1024 * 1024
SECRET_PATH = 'sentinel/tasks/{}/secret'
UPLOAD_PATH = 'sentinel/tasks/{}/upload'
UPLOAD_TIMEOUT = 600
_UPLOAD_NAME = re.compile(r'[^A-Za-z0-9._-]')
_SHA256 = re.compile(r'^[0-9a-f]{64}$')


class Stopped(tools.TargetError):
    """The run went past its object budget and was stopped."""


def read_credential(client, task_id):
    """The source's credential, read once from the server (``{field: value}``). An error never contains any of it."""
    from . import httpclient
    try:
        out = client.call('POST', SECRET_PATH.format(task_id))
    except httpclient.ApiError as exc:
        raise tools.TargetError(f'the server did not hand over the credential of this source (HTTP {exc.status})') from None
    credential = out.get('source_credential') if isinstance(out, dict) else None
    if not isinstance(credential, dict) or not credential:
        raise tools.TargetError('the server answered the credential read without a credential')
    return credential


def secret_values(credential):
    """Every credential value worth redacting, longest first: each field and, for a service account, each long string inside it."""
    values = set()
    for value in (credential or {}).values():
        if isinstance(value, str) and len(value) >= signed_in.MIN_REDACT:
            values.add(value)
            try:
                inner = json.loads(value) if value.lstrip().startswith('{') else None
            except ValueError:
                inner = None
            if isinstance(inner, dict):
                values.update(v for v in inner.values() if isinstance(v, str) and len(v) >= 16)
    return sorted(values, key=len, reverse=True)


def redact(result, secrets):
    """``result`` with every credential value replaced by ``***``, except a finding's own ``secret`` (a value found in the source is the finding,
    even when it is the very token the source was read with)."""
    if not secrets:
        return result
    out = signed_in.redact({k: v for k, v in result.items() if k != 'findings'}, secrets)
    if 'findings' in result:
        out['findings'] = [{**signed_in.redact({k: v for k, v in f.items() if k != 'secret'}, secrets), 'secret': f['secret']} for f in result['findings']]
    return out


def _du(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


class Budget:
    """Watches the disk a run uses in ``path`` and stops the run (through the handle ``register`` received) once it passes ``limit`` bytes."""

    def __init__(self, path, limit, outer=None, tick=BUDGET_TICK_SECONDS):
        self.path, self.limit, self.outer, self.tick = path, limit, outer, tick
        self.hit = False
        self._stop = threading.Event()

    def register(self, handle):
        if self.outer is not None:
            self.outer(handle)
        threading.Thread(target=self._watch, args=(handle,), name='sentinel-source-budget', daemon=True).start()

    def _watch(self, handle):
        while not self._stop.is_set() and handle.poll() is None:
            if _du(self.path) > self.limit:
                self.hit = True
                logger.warning('source scan: the run passed its disk budget (%d MB); stopping it', self.limit // (1024 * 1024))
                handle.kill()
                return
            self._stop.wait(self.tick)

    def close(self):
        self._stop.set()


def _version():
    try:
        return kf.version_of(tools._run([tools.KINGFISHER_BIN, '--version'], 10))
    except Exception:  # noqa: BLE001 - an unknown version only means no validation
        return ''


def _upload_name(upload):
    name = os.path.basename(str((upload or {}).get('name') or ''))
    name = _UPLOAD_NAME.sub('_', name).lstrip('.-')[:100]
    return name or 'upload.bin'


def _fetch_upload(download, upload, directory, budget):
    """The file the task names (``upload: {sha256, name}``), fetched once into ``directory`` and held to its sha256 and the object budget."""
    sha256 = (upload or {}).get('sha256')
    if not isinstance(sha256, str) or not _SHA256.match(sha256):
        raise tools.TargetError('the upload is not named by its sha256')
    if download is None:
        raise tools.TargetError('this run has no way to fetch the upload')
    path = os.path.join(directory, _upload_name(upload))
    with open(path, 'wb') as handle:
        try:
            digest, _size = download(handle, budget)
        except Exception as exc:  # noqa: BLE001 - any failure means nothing is scanned
            raise tools.TargetError(f'the upload could not be fetched: {type(exc).__name__}') from None
    if digest != sha256:
        raise tools.TargetError('the upload the server sent does not match the task; nothing was scanned')
    return path


def _service_account_file(text, holder):
    """Write a GCS service account to a private file on a memory file system (``holder`` keeps the path for the wipe) and return its path."""
    scratch = tempfile.mkdtemp(prefix='cvengine-source-', dir=signed_in._scratch_parent())
    os.chmod(scratch, 0o700)
    path = os.path.join(scratch, 'service-account.json')
    holder.extend([path, scratch])
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        handle.write(text)
    return path


def _head(clone_root, env):
    """The commit a ``git_url`` run read up to (``HEAD`` of the clone Kingfisher kept in the task's directory), or ``None``."""
    git = shutil.which('git')
    try:
        names = [n for n in sorted(os.listdir(clone_root)) if '.wiki' not in n]  # --repo-artifacts may clone the wiki beside the repository
    except OSError:
        return None
    if not git or len(names) != 1:
        return None
    try:
        out = tools._run([git, '--git-dir', os.path.join(clone_root, names[0]), 'rev-parse', 'HEAD'], 30, env=env).strip()
    except Exception:  # noqa: BLE001 - no head only means the next scan is a full one
        return None
    return out if src.COMMIT.match(out) else None


def _inputs(kind, source, upload):
    """What a preview of a kind without ``--list-only`` reads: the inputs the task names, nothing fetched."""
    if kind in ('s3', 'gcs'):
        return [f'{"s3" if kind == "s3" else "gs"}://{source.get("bucket")}/{source.get("prefix") or ""}']
    if kind == 'azure_blob':
        return [str(source.get('container_url'))]
    if kind in ('jira', 'confluence', 'git_url'):
        return [str(source.get('url'))]
    if kind == 'docker' and source.get('images'):
        return [str(i) for i in source['images']]
    return [f'upload:{_upload_name(upload)}']


def run(target, register=None, rules=None, credential_reader=None, download=None, resolver=None):
    """Run one ``source_scan`` task. ``credential_reader()`` returns the source's credential (``read_credential`` bound to the task) and is called only
    when the task says ``credential: true``; ``download(file, max_bytes)`` fetches the task's upload. Returns the contract's result (without
    ``outcome``: the daemon adds it)."""
    if not isinstance(target, dict) or not isinstance(target.get('source'), dict):
        raise tools.TargetError('a source scan names its source')
    source = target['source']
    kind = source.get('kind')
    if kind not in src.KINDS:
        raise tools.TargetError(f'unknown source kind {str(kind)[:40]!r}')
    mode = target.get('mode', 'scan')
    if mode not in ('scan', 'list'):
        raise tools.TargetError('a source scan either scans or lists')
    provider = source.get('provider') if kind == 'git_url' else None
    if kind == 'git_url' and provider is not None and provider not in src.GIT_PROVIDERS:
        raise tools.TargetError('the repository provider is not one this client knows')
    limits = src.limits_of(target)
    try:
        hosts = src.hosts_of(kind, source)
        for key in ('api_url', 'base_url', 'url', 'container_url'):
            if source.get(key) is not None:
                src.https_url(source.get(key), key.replace('_', ' '))
    except src.SourceError as exc:
        raise tools.TargetError(str(exc)) from None
    resolver = resolver or tools._resolver()
    for host in hosts:  # before anything connects: a custom endpoint is judged like any target
        try:
            scope.check_host(host, resolve=True, resolver=resolver)
        except scope.ScopeError as exc:
            raise tools.Refused(f'refused: {host[:100]} ({exc})') from None
    secrets, wipe, credential_env, env = [], [], {}, {}
    work = tempfile.mkdtemp(prefix='cvengine-source-')
    try:
        os.chmod(work, 0o700)
        for name in ('home', 'tmp', 'objects', 'clones', 'upload'):
            os.makedirs(os.path.join(work, name), exist_ok=True)
        service_account = None
        if target.get('credential') is True:
            if credential_reader is None:
                raise tools.TargetError('this source needs its credential and none can be read here')
            credential = credential_reader()
            secrets = secret_values(credential)
            try:
                credential_env = src.credential_env(kind, credential, provider)
            except src.SourceError as exc:
                raise tools.TargetError(str(exc)) from None
            if kind == 'gcs' and isinstance(credential.get(src.SERVICE_ACCOUNT_FIELD), str):
                service_account = _service_account_file(credential[src.SERVICE_ACCOUNT_FIELD], wipe)
            credential.clear()
            if not credential_env and service_account is None:
                raise tools.TargetError('the credential the server handed over has nothing this source uses')
        env = src.run_env(os.environ, work, kind, credential_env, provider)
        result = _run(target, kind, source, mode, limits, work, env, register, rules, download, service_account)
        return redact(result, secrets)
    except tools.TargetError as exc:
        raise type(exc)(signed_in.redact(str(exc), secrets)[:280]) from None
    except Exception as exc:  # noqa: BLE001 - nothing of a credential may reach a log or a result: only the type and a redacted message do
        raise tools.TargetError(signed_in.redact(f'{type(exc).__name__}: {exc}', secrets)[:280]) from None
    finally:
        credential_env.clear()
        env.clear()
        for path in wipe:
            if os.path.isfile(path):
                signed_in._wipe(path)
            else:
                shutil.rmtree(path, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)


def _run(target, kind, source, mode, limits, work, env, register, rules, download, service_account):
    cuts = Cuts()
    objects, clones = os.path.join(work, 'objects'), os.path.join(work, 'clones')
    wall = limits['wall_seconds']
    started = time.monotonic()

    def left():
        return max(30, int(wall - (time.monotonic() - started)))

    def kingfisher(argv, max_bytes=1024 * 1024):
        limit = (limits['object_budget_mb'] if kind in src.STORAGE or kind in src.UPLOADS else WORK_CEILING_MB) * 1024 * 1024
        budget = Budget(work, limit, register)
        try:
            return tools._run(argv, left(), budget.register, max_bytes=max_bytes, env=env, cwd=work, ok_codes=(*kf.SUCCESS_CODES, kf.NO_INPUT_CODE))
        except tools.ToolExitError:
            if budget.hit:
                raise Stopped(f'the source passed its {limit // (1024 * 1024)} MB budget and the run was stopped; narrow the source') from None
            raise
        finally:
            budget.close()

    def lister():
        argv = src.scan_argv(tools.KINGFISHER_BIN, kind, source, None, limits=limits, cache_dir=objects, list_only=True)
        return kingfisher(argv, max_bytes=MAX_LIST_BYTES)

    try:
        if mode == 'list':
            if kind in src.HAS_LIST_ONLY:
                listed, dropped = src.read_listed(lister())
                by = 'kingfisher'
            else:
                listed, dropped, by = _inputs(kind, source, target.get('upload')), 0, 'task'
            if dropped:
                cuts.items('listed', src.MAX_LISTED, dropped)
            result = {'summary': f'{len(listed) + dropped} to read', 'mode': 'list', 'listed': listed,
                      'stats': {'kind': kind, 'listed': len(listed) + dropped, 'listed_by': by}}
            if cuts:
                result['cuts'] = cuts.as_list()
            return result
        exclusions, excluded = [], 0
        if kind in src.REPO_HOSTS and kind not in src.HAS_CLONE_LIMIT:
            everything, _ = src.read_listed(lister(), most=src.MAX_REPOS + src.MAX_EXCLUSIONS + 1)
            exclusions, excluded = src.overflow_exclusions(kind, everything, limits['repo_clone_limit'])
            if excluded:
                cuts.items('repositories', limits['repo_clone_limit'], excluded)
        upload = None
        if kind == 'archive' or (kind == 'docker' and target.get('upload')):
            upload = _fetch_upload(download, target.get('upload'), os.path.join(work, 'upload'), limits['object_budget_mb'] * 1024 * 1024)
        rules_path = None
        if rules:
            rules_path = os.path.join(work, 'custom.yml')
            with open(rules_path, 'w', encoding='utf-8') as handle:
                handle.write(rules)
        version = _version()
        validating = target.get('validate') is not False and bool(version) and version in (target.get('validate_kingfisher'), kf.KINGFISHER_VERSION)
        if not validating:
            logger.warning('source scan: not validating, this Kingfisher is %s and the server named %s', version or 'unknown', target.get('validate_kingfisher'))
        since = (target.get('history') or {}).get('since_commit') if isinstance(target.get('history'), dict) else None
        out = os.path.join(work, 'report.json')
        common = dict(limits=limits, cache_dir=objects, upload_path=upload, service_account_path=service_account, rules_path=rules_path,
                      skip_words=target.get('skip_words') or (), skip_regex=target.get('skip_regex') or (), exclusions=exclusions, validate=validating,
                      clone_dir=clones if kind == 'git_url' else None)
        history = 'since_commit' if since else 'full'
        missing = changelog_off = False
        try:
            doc = _scan(kingfisher, kind, source, out, since, common)
        except tools.ToolExitError as exc:
            # A Jira that refuses the changelog read (Kingfisher: "Jira API returned HTTP 404" with --include-changelog; jira.atlassian.com answers so
            # for an anonymous read) is read again without the changelog, and the result says so: the issues and comments are still read.
            if not (kind == 'jira' and source.get('include_changelog', True) and 'Jira API returned HTTP 404' in (getattr(exc, 'stderr', '') or '')):
                raise
            logger.info('source scan: this Jira refused the changelog read; reading the issues and comments without it')
            source = {**source, 'include_changelog': False}
            changelog_off = True
            doc = _scan(kingfisher, kind, source, out, since, common)
        if since and src.since_commit_failed(doc):
            logger.info('source scan: the last scanned commit is gone from the repository; reading its full history')
            shutil.rmtree(clones, ignore_errors=True)
            os.makedirs(clones, exist_ok=True)
            history, missing = 'full', True
            doc = _scan(kingfisher, kind, source, out, None, common)
        with open(out, encoding='utf-8', errors='replace') as handle:
            text = handle.read(kf.MAX_REPORT_BYTES + 1)
        if len(text) > kf.MAX_REPORT_BYTES:
            raise tools.ToolOutputError('the Kingfisher report is larger than this Sentinel reads')
        findings, repositories, truncated = src.read_report(text, kind, keep_validation=validating, work=work, cuts=cuts)
        if kind == 'git_url':
            head = _head(clones, env)
            url = str(source.get('url'))
            row = next((r for r in repositories if r['url'].rstrip('/').removesuffix('.git') == url.rstrip('/').removesuffix('.git')), None)
            if row is None:
                row = {'url': url[:2000], 'status': 'completed'}
                repositories.insert(0, row)
            if head:
                row['head'] = head
        counts = src.stats_of(doc)
        stats = {'kind': kind, 'blobs': counts['blobs'], 'bytes': counts['bytes'], 'findings': len(findings), 'truncated': truncated,
                 'validated': validating, 'kingfisher_version': version, 'history': history}
        if missing:
            stats['since_commit_missing'] = True
        if changelog_off:
            stats['changelog_read'] = False
        if excluded:
            stats['excluded'] = excluded
        result = {'summary': f'Kingfisher read {counts["blobs"]} items ({counts["bytes"]} bytes) of this {kind} source: {len(findings)} findings',
                  'mode': 'scan', 'findings': findings, 'repositories': repositories, 'stats': stats}
        if cuts:
            result['cuts'] = cuts.as_list()
        return result
    except src.SourceError as exc:
        raise tools.TargetError(str(exc)) from None


def _scan(kingfisher, kind, source, out, since, common):
    argv = src.scan_argv(tools.KINGFISHER_BIN, kind, source, out, since_commit=since, **common)
    kingfisher(argv)
    try:
        with open(out, encoding='utf-8', errors='replace') as handle:
            return json.loads(handle.read(kf.MAX_REPORT_BYTES + 1))
    except FileNotFoundError:
        with open(out, 'w', encoding='utf-8') as handle:  # exit 3, nothing to read: an empty report
            handle.write('{"findings": []}')
        return {'findings': []}
    except ValueError:
        raise tools.ToolOutputError('the Kingfisher report is not JSON') from None
