#!/usr/bin/env bash
# sync-skills.sh — keep the repo's skills/ directory and the running panel's skill
# store identical, in one direction at a time, with a diff first.
#
# The panel reads skills from a docker volume mounted read-only at /app/skills.
# The repo's skills/ directory is the source of truth: every change is committed
# there so it can be reviewed, diffed and rolled back; this script is the only
# supported way to make the running platform see it.
#
#   ./scripts/sync-skills.sh diff      show what differs (no changes)
#   ./scripts/sync-skills.sh push      repo -> live volume (default)
#   ./scripts/sync-skills.sh pull      live volume -> repo (capture drift)
#
# Env: ARTEX_SKILLS_VOLUME (default artex-raw_skills)
# A skill is a directory holding SKILL.md with `name:` and `description:` in its
# YAML frontmatter; everything else in the directory is reference material.
set -euo pipefail

VOL="${ARTEX_SKILLS_VOLUME:-artex-raw_skills}"
CMD="${1:-push}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_SKILLS="$ROOT/skills"

[ -d "$REPO_SKILLS" ] || { echo "no skills/ under $ROOT" >&2; exit 1; }

# Verify the volume exists before doing anything.
docker volume inspect "$VOL" >/dev/null 2>&1 || { echo "volume $VOL not found" >&2; exit 1; }

# A tiny helper run inside a throwaway alpine container: the live store at /s,
# the repo store at /repo.
run_live() {
  docker run --rm -v "$VOL":/s -v "$REPO_SKILLS":/repo:ro alpine sh -c "$1"
}

count_live() { run_live 'ls -1 /s | wc -l'; }
count_repo() { ls -1 "$REPO_SKILLS" | wc -l; }

case "$CMD" in
  diff)
    echo "volume: $VOL ($(count_live) skills)   repo: skills/ ($(count_repo) skills)"
    run_live '
      ls -1 /s    | sed "s/^/live-only-or-both  /" >/dev/null
      for d in $(ls -1 /s); do
        if [ -d "/repo/$d" ]; then
          if diff -rq "/s/$d" "/repo/$d" >/dev/null 2>&1; then echo "same      $d"; else echo "DIFF      $d"; fi
        else
          echo "LIVE-ONLY $d"
        fi
      done
      for d in $(ls -1 /repo); do [ -d "/s/$d" ] || echo "REPO-ONLY $d"; done
    ' | sort -k2
    ;;
  push)
    echo "pushing $ROOT/skills -> volume $VOL"
    run_live '
      set -e
      # remove live skills the repo no longer ships
      for d in $(ls -1 /s); do
        [ -d "/repo/$d" ] || { echo "  remove  $d"; rm -rf "/s/$d"; }
      done
      # copy every repo skill in full
      for d in $(ls -1 /repo); do
        [ -d "/repo/$d" ] || continue
        rm -rf "/s/$d"
        cp -a "/repo/$d" "/s/$d"
        grep -q "^name:" "/s/$d/SKILL.md" 2>/dev/null || echo "  WARN no name: in $d/SKILL.md"
      done
      echo "now $(ls -1 /s | wc -l) skills live"
    '
    ;;
  pull)
    echo "pulling volume $VOL -> $ROOT/skills"
    run_live '
      set -e
      for d in $(ls -1 /repo); do
        [ -d "/s/$d" ] || { echo "  remove  $d (not in store)"; rm -rf "/repo/$d"; }
      done
      for d in $(ls -1 /s); do
        [ -d "/s/$d" ] || continue
        rm -rf "/repo/$d"
        cp -a "/s/$d" "/repo/$d"
      done
    ' 2>/dev/null || {
      # /repo is mounted read-only for safety; a pull needs it writable
      docker run --rm -v "$VOL":/s -v "$REPO_SKILLS":/repo alpine sh -c '
        set -e
        for d in $(ls -1 /repo); do [ -d "/s/$d" ] || { echo "  remove  $d"; rm -rf "/repo/$d"; }; done
        for d in $(ls -1 /s); do rm -rf "/repo/$d"; cp -a "/s/$d" "/repo/$d"; done
      '
    }
    echo "repo now $(ls -1 "$REPO_SKILLS" | wc -l) skills — review and commit"
    ;;
  *)
    echo "usage: $0 [diff|push|pull]" >&2
    exit 2
    ;;
esac
