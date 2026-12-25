#!/bin/sh
# publish-branch.sh MESSAGE FILE...
# Commits FILEs (basenames kept) to the branch "public-services" of
# $GITHUB_REPOSITORY with $GH_TOKEN, creating the branch if needed, then asks
# jsDelivr to drop its cached copies. Clients read the branch through raw
# addresses (core/publist).
set -eu
BRANCH=public-services
MSG="$1"
shift
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
for f in "$@"; do cp "$f" "$WORK/"; done
git init -q "$WORK/repo"
cd "$WORK/repo"
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git remote add origin "https://x-access-token:${GH_TOKEN}@github.com/${GITHUB_REPOSITORY}.git"
n=0
while :; do
  n=$((n + 1))
  if git fetch -q --depth 1 origin "$BRANCH" 2>/dev/null; then
    git checkout -q -B "$BRANCH" FETCH_HEAD
  else
    git checkout -q --orphan "$BRANCH"
    git rm -rq --cached . 2>/dev/null || true
  fi
  for f in "$@"; do cp "$WORK/$(basename "$f")" .; git add "$(basename "$f")"; done
  if git diff --cached --quiet; then
    echo "nothing to publish"
    break
  fi
  git commit -qm "$MSG"
  if git push -q origin "$BRANCH"; then
    echo "published to $BRANCH: $*"
    break
  fi
  [ "$n" -lt 4 ] || { echo "::error::cannot push to $BRANCH"; exit 1; }
  sleep $((n * 5))
done
for f in "$@"; do
  curl -fsS -m 30 "https://purge.jsdelivr.net/gh/${GITHUB_REPOSITORY}@${BRANCH}/$(basename "$f")" >/dev/null \
    && echo "purged $(basename "$f")" || echo "::warning::jsDelivr purge of $(basename "$f") failed"
done
