#!/bin/sh
# Check that every Greenbone image docker-compose.yml names exists on its registry:
#   ghcr.io/greenbone/<image>:<version>                         the program images, pinned by version (Greenbone keeps every release tag there)
#   registry.community.greenbone.net/community/<image>:<tag>    the feed data (`community`) and the two programs Greenbone gives no version
#                                                               tag (ospd-openvas, gpg-data: `stable`)
#   ok        the tag exists; the digest it points to now is printed for the record
#   MISSING   the registry has no such tag (an image renamed or withdrawn by Greenbone), so `docker compose pull` would fail
# Exits 1 when any tag is MISSING, when an image is pinned by digest (Greenbone deletes the old digests behind its moving tags), or when a
# ghcr.io/greenbone image names a moving tag (stable, latest, edge, main) instead of a version.
set -eu
cd "$(dirname "$0")/.."
COMMUNITY=registry.community.greenbone.net
GHCR=ghcr.io
ACCEPT="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

# A reference pinned by digest is refused: the tag alone is what a Sentinel runs.
if grep -Eq "($COMMUNITY/community|$GHCR/greenbone)/[a-z0-9-]*:[a-z0-9.-]*@sha256:" docker-compose.yml; then
  echo "a Greenbone image in docker-compose.yml is pinned by digest; Greenbone deletes old digests, so name the tag only" >&2
  exit 1
fi
# A program image on ghcr.io names its version, never a moving tag.
if grep -Eq "$GHCR/greenbone/[a-z0-9-]*:(stable|latest|edge|main[a-z0-9-]*|oldstable|testing)\"?\$" docker-compose.yml; then
  echo "a ghcr.io/greenbone image in docker-compose.yml names a moving tag; pin it by version" >&2
  exit 1
fi
# Every image reference once (openvas-scanner is named twice).
refs=$(grep -Eo "($COMMUNITY/community|$GHCR/greenbone)/[a-z0-9-]*:[a-z0-9.-]*" docker-compose.yml | sort -u)
[ -n "$refs" ] || { echo "no Greenbone images found in docker-compose.yml" >&2; exit 1; }

missing=0
for ref in $refs; do
  case "$ref" in
    "$GHCR"/*)
      registry=$GHCR
      repo=${ref#"$GHCR"/}; repo=${repo%%:*}
      token=$(curl -fsS "https://$GHCR/token?scope=repository:$repo:pull" | python3 -c 'import sys, json; print(json.load(sys.stdin)["token"])') ;;
    *)
      registry=$COMMUNITY
      repo=${ref#"$COMMUNITY"/}; repo=${repo%%:*}
      token=$(curl -fsS "https://$COMMUNITY/service/token?service=harbor-registry&scope=repository:$repo:pull" | python3 -c 'import sys, json; print(json.load(sys.stdin)["token"])') ;;
  esac
  image=${repo#*/}
  tag=${ref##*:}
  if head=$(curl -fsSI "https://$registry/v2/$repo/manifests/$tag" -H "Authorization: Bearer $token" -H "Accept: $ACCEPT"); then
    now=$(printf '%s\n' "$head" | tr -d '\r' | awk 'tolower($1) == "docker-content-digest:" {print $2}')
    echo "ok       $image:$tag ${now:-(no digest given)}"
  else
    echo "MISSING  $image:$tag"
    missing=1
  fi
done
exit "$missing"
