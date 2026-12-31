"""Whether an installed nuclei template can do more than read (contract 16, ``template_policy.reviewed``).

The template index says which templates are read-only under a strict rule. That rule also turns down many that only read (they try a list of paths, or wait for a
callback). ``writes`` answers the narrower question from the text alone: can this template send anything but GET and HEAD requests, DNS questions and TLS
handshakes? The server holds every template that can until a person judged it, and names the judged ones in the task; this rule is how the Sentinel knows that
a template is not on that list although it should be, a new one of a later release included. cvENGINE has the same rule in
``scripts/refresh_template_judgments.py``: a change here is a change there.
"""
import json
import re

READING_METHODS = {'GET', 'HEAD'}
# the parts of a template that only read: http blocks are looked at request by request, dns asks a question, ssl shakes hands, whois looks a name up
READING_KEYS = {'id', 'info', 'variables', 'constants', 'http', 'requests', 'dns', 'ssl', 'whois', 'self-contained', 'stop-at-first-match', 'flow', 'signature'}
# a method named in a header or a field, which some servers follow instead of the method of the request
_OVERRIDE = re.compile(r'(?i)x-(?:http-)?method(?:-override)?["\']?\s*:|__requestverb|[?&]_method=|[?&]x-http-method')
# a second request inside the text of the first one (request smuggling, a pipeline)
_INNER = re.compile(r'(?m)(?:^|\\r\\n|\\n)\s*([A-Z]{3,12})\s+\S+\s+HTTP/\d')


def _load(text):
    import yaml
    try:
        return yaml.load(text, Loader=getattr(yaml, 'CSafeLoader', yaml.SafeLoader))
    except (yaml.YAMLError, RecursionError, ValueError):
        return None


def writes(text):
    """Why the template ``text`` can do more than read, or '': a request with a method other than GET or HEAD, a method override, or a protocol that can send
    anything (code, javascript, headless, tcp and the rest). A text that cannot be read can do anything."""
    doc = _load(text)
    if not isinstance(doc, dict):
        return 'its text cannot be read'
    other = sorted(str(key) for key in doc if str(key) not in READING_KEYS)
    if other:
        return f'it uses {", ".join(other)}'
    blocks = []
    for key in ('http', 'requests'):
        value = doc.get(key) or []
        if not isinstance(value, list) or not all(isinstance(block, dict) for block in value):
            return 'its requests cannot be read'
        blocks += value
    if not blocks and not {'dns', 'ssl', 'whois'} & set(doc):
        return 'it names no request'
    for block in blocks:
        if block.get('fuzzing'):
            return 'it fuzzes'
        if _OVERRIDE.search(json.dumps(block, default=str)):
            return 'it names another method in a header or a field'
        raws = block.get('raw') or []
        raws = [raws] if isinstance(raws, str) else raws
        methods = [str(block.get('method', 'GET')).upper()] if not raws or block.get('path') else []
        for raw in raws:
            lines = [line for line in str(raw).strip().splitlines() if not line.strip().startswith('@')]
            methods.append((' '.join(lines[:1]).split(None, 1) or ['?'])[0].upper())
            methods += _INNER.findall('\n'.join(lines))
        bad = sorted(set(methods) - READING_METHODS)
        if bad:
            return f'it sends {", ".join(bad)}'
    return ''
