#!/usr/bin/env bash
# Keeps the bot running on GitHub Actions without relying on GitHub's cron,
# which delays or drops scheduled runs on busy free runners.
#
# One job runs for LOOP_MINUTES (default 340, under the 6 hour job limit).
# Every 15 minutes it:
#   - checks the alert feeds and posts anything new (python -m fireindex.alerts.main)
#   - commits data/alerts_seen.json if it changed
#   - during the gauge's posting window, if today hasn't been posted, starts
#     daily.yml as a scheduled-style run (its own window and once-a-day checks apply)
# When time's up it starts the next loop run with workflow_dispatch, then exits.
# The cron in alerts.yml restarts the chain if it ever breaks.
#
# Needs: GH_TOKEN (the workflow's GITHUB_TOKEN, with actions: write), GITHUB_REPOSITORY,
# GITHUB_RUN_ID, plus the Slack env vars for the alerts job.
set -uo pipefail

LOOP_MINUTES=${LOOP_MINUTES:-340}
INTERVAL=${INTERVAL_SECONDS:-900}
REPO=$GITHUB_REPOSITORY
RUN_ID=$GITHUB_RUN_ID
PREVIOUS_RUN=${PREVIOUS_RUN:-0}; [[ "$PREVIOUS_RUN" =~ ^[0-9]+$ ]] || PREVIOUS_RUN=0   # the loop run that started this one; it may still be finishing
rc=0

commit_state() {
  [ -f data/alerts_seen.json ] || return 0
  if git ls-files --error-unmatch data/alerts_seen.json >/dev/null 2>&1 \
     && git diff --quiet -- data/alerts_seen.json; then
    return 0
  fi
  git add data/alerts_seen.json
  git commit -q -m "Record posted alerts"
  for i in 1 2 3 4; do
    git pull -q --rebase && git push -q && return 0
    sleep $((i * 5))
  done
  echo "::error::Couldn't push data/alerts_seen.json"
  return 1
}

maybe_start_gauge() {
  # Is it the gauge's posting window in its time zone, and is today not yet posted?
  local today
  today=$(python - <<'PY'
from datetime import datetime
from zoneinfo import ZoneInfo
from fireindex.config import load_config
from fireindex.main import in_posting_window
cfg = load_config()
now = datetime.now(ZoneInfo(cfg["schedule"]["timezone"]))
print(now.date().isoformat() if in_posting_window(now, cfg) else "")
PY
)
  [ -n "$today" ] || return 0
  grep -q "^$today," data/history.csv && return 0
  local active
  active=$(gh api "repos/$REPO/actions/workflows/daily.yml/runs?per_page=10" \
    --jq '[.workflow_runs[] | select(.status != "completed")] | length') || return 0
  if [ "$active" = "0" ]; then
    echo "Starting the daily gauge for $today"
    gh workflow run daily.yml --repo "$REPO" --ref main -f dry_run=false -f as_schedule=true \
      || echo "::warning::Couldn't start daily.yml"
  fi
}

another_loop_running() {
  # Only one loop at a time: the oldest running alerts run wins.
  local n
  n=$(gh api "repos/$REPO/actions/workflows/alerts.yml/runs?status=in_progress&per_page=20" \
    --jq "[.workflow_runs[] | select(.id < $RUN_ID and .id != $PREVIOUS_RUN and .display_title == \"Breach alerts loop\")] | length") || n=0
  [ "$n" != "0" ]
}

if another_loop_running; then
  echo "Another alerts loop is already running. Nothing to do."
  exit 0
fi

deadline=$(( $(date +%s) + LOOP_MINUTES * 60 ))
while :; do
  started=$(date +%s)
  git pull -q --rebase || true
  python -m fireindex.alerts.main || rc=1
  commit_state || rc=1
  maybe_start_gauge
  next=$(( started + INTERVAL ))
  [ "$next" -ge "$deadline" ] && break
  sleep $(( next - $(date +%s) > 0 ? next - $(date +%s) : 0 ))
done

echo "Loop finished; starting the next one"
for i in 1 2 3; do
  gh workflow run alerts.yml --repo "$REPO" --ref main -f loop=true -f dry_run=false -f previous_run="$RUN_ID" && break
  sleep $((i * 10))
done
exit $rc
