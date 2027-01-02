#!/usr/bin/env python3
"""Check the template supplement: single upstream nuclei templates added between two nuclei-templates releases.

  python3 scripts/template_supplement.py [--upstream]

``cvengine_scanner/data/nuclei_supplement.json`` names each template with the upstream commit it was taken from, the sha256 a person reviewed and the
decision. An edited file also has ``edits`` (what changed) and ``upstream_sha256``. The file itself is kept under ``docker/nuclei-supplement/approved/`` (copied into the image over the pinned release and recorded in
the template index) or ``docker/nuclei-supplement/held/`` (in neither, so it never runs). docs/template-supplement.md has the procedure.

--upstream also downloads each file at its pinned commit and compares it: the bytes, or for an edited file the sha256 of the original, with a diff to read. Exits 1 when anything differs.
"""
import argparse
import difflib
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = Path('cvengine_scanner/data/nuclei_supplement.json')
FILES = Path('docker/nuclei-supplement')
APPROVED, HELD = 'approved', 'held'
PREPARED = 'PREPARED, NOT REVIEWED.'  # how the review of an entry starts that scripts/template_intake.py wrote: a person replaces it before approving
RUNS_UNDER = ('readonly', 'all')  # the narrowest template policy that runs it, credentials off
RAW = 'https://raw.githubusercontent.com/{}/{}/{}'
REPOSITORY = 'projectdiscovery/nuclei-templates'
# http only: a template for another protocol also needs the service-port allowlist, which is reviewed for a whole release
_PATH = re.compile(r'^http/(?:[A-Za-z0-9_-]+/)+[A-Za-z0-9_-][A-Za-z0-9_.-]*\.yaml$')
_COMMIT = re.compile(r'^[0-9a-f]{40}$')
_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_DAY = re.compile(r'^\d{4}-\d{2}-\d{2}$')


class SupplementError(ValueError):
    pass


def is_edited(entry):
    return bool(str(entry.get('edits') or '').strip())


def load(root=ROOT):
    """``[(entry, bytes)]`` of every template of the manifest, each checked against its file. Raises ``SupplementError`` when anything is off."""
    manifest = json.loads((Path(root) / MANIFEST).read_text(encoding='utf-8'))
    if manifest.get('repository') != REPOSITORY:
        raise SupplementError(f'the supplement may only take templates from {REPOSITORY}')
    out, paths = [], set()
    for entry in manifest['templates']:
        path = str(entry.get('path'))
        if not _PATH.match(path) or path in paths:
            raise SupplementError(f'{path}: not a path of an http template, or listed twice')
        if not _COMMIT.match(str(entry.get('commit'))):
            raise SupplementError(f'{path}: commit must be a full commit id, never a branch or a tag')
        if entry.get('decision') not in (APPROVED, HELD) or entry.get('runs_under') not in RUNS_UNDER:
            raise SupplementError(f'{path}: decision must be approved or held, and runs_under readonly or all')
        if not _DAY.match(str(entry.get('reviewed'))) or not str(entry.get('review') or '').strip():
            raise SupplementError(f'{path}: no dated review')
        if entry['decision'] == APPROVED and str(entry['review']).strip().startswith(PREPARED):
            raise SupplementError(f'{path}: approved, but no person has reviewed it')
        if ('edits' in entry or 'upstream_sha256' in entry) and not (is_edited(entry) and _SHA256.match(str(entry.get('upstream_sha256')))):
            raise SupplementError(f'{path}: an edited file needs both edits and upstream_sha256')
        file = Path(root) / FILES / entry['decision'] / path
        if file.is_symlink() or not file.is_file():
            raise SupplementError(f'{path}: not under {FILES}/{entry["decision"]}')
        raw = file.read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry.get('sha256'):
            raise SupplementError(f'{path}: the file is not the one that was reviewed (sha256 differs)')
        paths.add(path)
        out.append((entry, raw))
    listed = {Path(e['decision']) / e['path'] for e, _raw in out}
    for file in sorted((Path(root) / FILES).rglob('*')):
        relative = file.relative_to(Path(root) / FILES)
        if not file.is_dir() and file.name != '.gitkeep' and relative not in listed:
            raise SupplementError(f'{FILES / relative}: no manifest entry')
    return out


def approved(root=ROOT):
    """``[(entry, bytes)]`` of the approved templates: what the image and the template index get."""
    return [(entry, raw) for entry, raw in load(root) if entry['decision'] == APPROVED]


def upstream_problem(entry, raw):
    with urllib.request.urlopen(RAW.format(REPOSITORY, entry['commit'], entry['path']), timeout=30) as answer:  # noqa: S310 - a fixed https host
        original = answer.read()
    if hashlib.sha256(original).hexdigest() != entry.get('upstream_sha256', entry['sha256']):
        return f'{entry["path"]}: differs from upstream at {entry["commit"]}'
    if is_edited(entry):
        print(''.join(difflib.unified_diff(original.decode().splitlines(True), raw.decode().splitlines(True), 'upstream', 'ours')))
    return ''


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--upstream', action='store_true', help='compare each file with upstream at its pinned commit')
    args = parser.parse_args(argv)
    try:
        entries = load()
        problems = [p for p in (upstream_problem(e, raw) for e, raw in entries) if p] if args.upstream else []
    except (OSError, ValueError, KeyError) as exc:
        problems = [str(exc)]
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        for entry, _raw in entries:
            print(f'{entry["decision"]}: {entry["path"]} at {entry["commit"][:12]} (runs under: {entry["runs_under"]}{", edited" if is_edited(entry) else ""})')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
