#!/bin/sh
# Record which Greenbone images this Sentinel runs: for every service of docker-compose.yml whose image comes from registry.community.greenbone.net,
# the image reference, the registry digest of the image on this machine, and the version, license, source revision and (for feed data) feed
# version that Greenbone stamps into the image's OCI labels. The record is the deploy audit note the Greenbone terms review asks for: which
# unmodified Greenbone image, at which version and under which license, ran here and since when.
#
#   greenbone-images.json  append-only: one dated JSON object per line (JSON Lines), one line appended per run. Earlier lines are never
#                          rewritten, trimmed or removed, so the file is the full history of which image ran here and since when. A file an
#                          older version wrote (one object on one line) is simply the first line of that history.
#
# Unmodified: the Sentinel never builds a Greenbone image (no `build:` for them in docker-compose.yml); each one is pulled as published, and the
# digest recorded is the registry's own (RepoDigests), so the record shows the exact image Greenbone published. A service whose image this
# machine does not hold yet is recorded with "missing": true.
#
# It never fails the caller: scripts/update.sh and scripts/refresh-feeds.sh run it after they pull, and a stack without the openvas profile
# simply records no image. Runs in the checkout (it reads the compose file there).
set -u
cd "$(dirname "$0")/.." || exit 0
REGISTRY=registry.community.greenbone.net
OUT=${GREENBONE_RECORD_FILE:-greenbone-images.json}

command -v docker >/dev/null 2>&1 || exit 0
# the images of the services this stack runs (the openvas profile adds the Greenbone ones); every Greenbone reference once
IMAGES=$(docker compose config --images 2>/dev/null) || exit 0
REFS=$(printf '%s\n' "$IMAGES" | grep -E "^($REGISTRY|ghcr\.io/greenbone)/" | sort -u)  # the version-pinned programs come from ghcr.io/greenbone

# a JSON string from any text: backslashes and double quotes escaped, control characters dropped
js() { printf '"%s"' "$(printf '%s' "$1" | tr -d '\000-\037' | sed 's/\\/\\\\/g; s/"/\\"/g')"; }

NOW=$(date -u +%FT%TZ)
ENTRIES=
for ref in $REFS; do
  label() { docker image inspect --format "{{index .Config.Labels \"$1\"}}" "$ref" 2>/dev/null | sed 's/^<no value>$//'; }
  if docker image inspect "$ref" >/dev/null 2>&1; then
    digest=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" 2>/dev/null | grep "^${ref%%:*}@" | head -n 1)
    entry="{\"image\": $(js "$ref"), \"digest\": $(js "${digest#*@}"), \"version\": $(js "$(label org.opencontainers.image.version)"),"
    entry="$entry \"license\": $(js "$(label org.opencontainers.image.licenses)"), \"revision\": $(js "$(label org.opencontainers.image.revision)"),"
    entry="$entry \"source\": $(js "$(label org.opencontainers.image.source)"), \"created\": $(js "$(label org.opencontainers.image.created)"),"
    entry="$entry \"feed_version\": $(js "$(label net.greenbone.feed.version)"), \"built_here\": false}"
  else
    entry="{\"image\": $(js "$ref"), \"missing\": true}"
  fi
  ENTRIES="${ENTRIES:+$ENTRIES, }$entry"
done

COMMIT=$(git rev-parse --short=12 HEAD 2>/dev/null || true)
RECORD="{\"recorded_at\": \"$NOW\", \"sentinel_commit\": $(js "$COMMIT"), \"registry\": \"$REGISTRY\", \"images\": [${ENTRIES}]}"
# One append (O_APPEND, a single write of one line): the old lines are never opened for writing. A last line an interrupted older run left
# without its newline gets one first, so the new record starts on a line of its own.
if [ -s "$OUT" ] && [ "$(tail -c 1 "$OUT" | od -An -c | tr -d ' ')" != '\n' ]; then printf '\n' >> "$OUT" 2>/dev/null || exit 0; fi
printf '%s\n' "$RECORD" >> "$OUT" 2>/dev/null || exit 0
exit 0
