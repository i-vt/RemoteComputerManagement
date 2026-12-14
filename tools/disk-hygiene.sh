#!/usr/bin/env bash
# tools/disk-hygiene.sh - Docker disk hygiene for CI runners.
#
# WHAT IT DOES
#   1. Prints `docker df` (before and after any pruning).
#   2. Prunes build cache older than 24h:
#        docker builder prune -af --filter until=24h --keep-storage 15G
#      (--keep-storage is used only when the installed docker supports it;
#      otherwise it falls back to plain `docker builder prune -af`).
#   3. Removes dangling images (docker image prune -f).
#   4. Warns (never deletes) when /var/lib/docker is more than 80% full and
#      lists the top 5 biggest directories under /var/lib/docker/volumes.
#
# SAFETY
#   Dry-run by default: without --yes the script prints the prune commands it
#   WOULD run and changes nothing. Volumes and in-use images are never
#   pruned; the >80% warning is informational only.
#
# USAGE
#   tools/disk-hygiene.sh          # dry-run: report only
#   tools/disk-hygiene.sh --yes    # actually prune
#
# CRON (run post-build, e.g. nightly after the CI window):
#   30 3 * * *  /opt/rcm-ci/repo/tools/disk-hygiene.sh --yes >>/var/log/rcm-disk-hygiene.log 2>&1
#
# Exit codes:
#   0  ok (or dry-run)
#   2  docker not available
set -uo pipefail

YES=0
case "${1:-}" in
    --yes) YES=1 ;;
    "" ) ;;
    *) echo "Usage: $0 [--yes]" >&2; exit 2 ;;
esac

if ! command -v docker >/dev/null 2>&1; then
    echo "error: docker not found in PATH" >&2
    exit 2
fi

DOCKER_ROOT="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)"
DOCKER_ROOT="${DOCKER_ROOT:-/var/lib/docker}"

echo "=== docker df (before) ==="
docker df || true
echo ""

# --keep-storage needs a recent BuildKit prune; probe once.
KEEP_STORAGE=()
if docker builder prune --help 2>&1 | grep -q -- '--keep-storage'; then
    KEEP_STORAGE=(--keep-storage 15G)
fi

BUILDER_PRUNE=(docker builder prune -af --filter until=24h "${KEEP_STORAGE[@]}")
IMAGE_PRUNE=(docker image prune -f)

if [[ $YES -eq 1 ]]; then
    echo "=== Pruning build cache (>24h old${KEEP_STORAGE:+, keep-storage 15G}) ==="
    "${BUILDER_PRUNE[@]}" || echo "warn: builder prune failed (non-fatal)"
    echo ""
    echo "=== Removing dangling images ==="
    "${IMAGE_PRUNE[@]}" || echo "warn: image prune failed (non-fatal)"
    echo ""
    echo "=== docker df (after) ==="
    docker df || true
else
    echo "DRY-RUN (no --yes): would run:"
    printf '  %q' "${BUILDER_PRUNE[@]}"; echo
    printf '  %q' "${IMAGE_PRUNE[@]}"; echo
fi

echo ""
echo "=== ${DOCKER_ROOT} usage ==="
USAGE_PCT="$(df -P "$DOCKER_ROOT" 2>/dev/null | awk 'NR==2 {gsub(/%/,"",$5); print $5}')"
if [[ -n "$USAGE_PCT" ]]; then
    df -h "$DOCKER_ROOT" || true
    if [[ $USAGE_PCT -gt 80 ]]; then
        echo "WARNING: ${DOCKER_ROOT} is ${USAGE_PCT}% full (>80%)."
        echo "Top 5 biggest directories under ${DOCKER_ROOT}/volumes:"
        du -x -d1 -h "${DOCKER_ROOT}/volumes" 2>/dev/null | sort -rh | head -5 \
            || echo "  (du failed - run as root to inspect volumes)"
        echo "No data deleted: review and clean up manually."
    fi
else
    echo "warn: cannot stat ${DOCKER_ROOT} (df failed)"
fi
