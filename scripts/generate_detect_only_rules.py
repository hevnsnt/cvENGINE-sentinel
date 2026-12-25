#!/usr/bin/env python3
"""Make ``cvengine_scanner/data/kingfisher_detect_only.json``: the Kingfisher rules a Sentinel detects with but never validates.

  python3 scripts/generate_detect_only_rules.py KINGFISHER_SOURCE_DIR [--check]

KINGFISHER_SOURCE_DIR is the unpacked source of the release the Dockerfile pins. Each rule of ``secrets.DETECT_ONLY`` is copied as it is, without its
``validation`` and ``revocation``. Kingfisher lets a rule file replace a built-in rule of the same ID, so the key is still found and nothing is sent.
Make it again with every Kingfisher bump, and read the validators of the new release first. Needs PyYAML (a development tool). --check exits 1 when the
shipped file differs.
"""
import argparse
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cvengine_scanner import secrets  # noqa: E402


class Loader(yaml.SafeLoader):
    pass


Loader.add_constructor('tag:yaml.org,2002:value', lambda loader, node: node.value)  # a plain ``=`` is text here


def build(source):
    version = re.search(r'(?m)^version = "([0-9.]+)"', (source / 'Cargo.toml').read_text(encoding='utf-8'))
    if not version or version.group(1) != secrets.KINGFISHER_VERSION:
        raise SystemExit(f'the source is {version.group(1) if version else "unknown"}, the pin is {secrets.KINGFISHER_VERSION}')
    found = {}
    for path in sorted((source / 'crates/kingfisher-rules').rglob('*.yml')):
        document = yaml.load(path.read_text(encoding='utf-8'), Loader=Loader)  # noqa: S506 - a SafeLoader
        for rule in (document.get('rules') or []) if isinstance(document, dict) else []:
            if isinstance(rule, dict) and rule.get('id') in secrets.DETECT_ONLY:
                found[rule['id']] = {k: v for k, v in rule.items() if k not in ('validation', 'revocation')}
    missing = sorted(set(secrets.DETECT_ONLY) - set(found))
    if missing:
        raise SystemExit(f'not in this release: {", ".join(missing)}')
    return json.dumps({'rules': [found[i] for i in sorted(found)]}, indent=1, ensure_ascii=False) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('source', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    text = build(args.source)
    if args.check:
        return 0 if secrets.DETECT_ONLY_FILE.read_text(encoding='utf-8') == text else 1
    secrets.DETECT_ONLY_FILE.write_text(text, encoding='utf-8')
    return 0


if __name__ == '__main__':
    sys.exit(main())
