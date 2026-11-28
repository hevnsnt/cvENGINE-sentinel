#!/bin/sh
# Record which Greenbone images this Sentinel runs: for every service of docker-compose.yml whose image comes from registry.community.greenbone.net,
# the image reference, the registry digest of the image on this machine, and the version, license, source revision and (for feed data) feed
# version that Greenbone stamps into the image's OCI labels. The record is the deploy audit note the Greenbone terms review asks for: which
# unmodified Greenbone image, at which version and under which license, ran here and since when.
#
#   greenbone-images.json  the current record (replaced on each run), one JSON object
#   greenbone-images.log   one line per run, appended (the newest RECORD_LOG_LINES lines are kept)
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
LOG=${GREENBONE_RECORD_LOG:-greenbone-images.log}
RECORD_LOG_LINES=${RECORD_LOG_LINES:-2000}

command -v docker >/dev/null 2>&1 || exit 0
# the images of the services this stack runs (the openvas profile adds the Greenbone ones); every Greenbone reference once
IMAGES=$(docker compose config --images 2>/dev/null) || exit 0
REFS=$(printf '%s\n' "$IMAGES" | grep "^$REGISTRY/" | sort -u)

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
printf '%s\n' "$RECORD" > "$OUT.tmp" && mv "$OUT.tmp" "$OUT" || { rm -f "$OUT.tmp"; exit 0; }
printf '%s\n' "$RECORD" >> "$LOG" 2>/dev/null || exit 0
if [ "$(wc -l < "$LOG")" -gt "$RECORD_LOG_LINES" ]; then
  tail -n "$RECORD_LOG_LINES" "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
fi
exit 0
