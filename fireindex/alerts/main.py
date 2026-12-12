"""Alerts run: post each new item from the alert sources to Slack, once.

    python -m fireindex.alerts.main --dry-run          # print what would be posted
    python -m fireindex.alerts.main                    # post new items, record them as seen
    python -m fireindex.alerts.main --post-latest 1    # (testing) post the newest item per source again

Runs every 15 minutes on GitHub Actions (alerts.yml). Seen items are kept in
data/alerts_seen.json, which the workflow commits when it changes.

- The first time a source is seen (no entries in the state file for it), every
  item currently in its feed is recorded as seen without posting, so a new
  source doesn't flood the channel with its back catalogue.
- Items published more than alerts.max_age_days ago are recorded but not posted.
- At most alerts.max_posts_per_run are posted per run, oldest first; the rest
  wait for the next run.
- A source that fails is skipped. After alerts.fail_after consecutive failed
  runs the job exits non-zero so GitHub emails the repo owner (once per run
  until it recovers).

Exit codes: 0 = fine; 1 = a post failed or a source has been down too long.
"""
import argparse
import json
import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import slack
from ..config import ROOT, load_config
from .sources import build_sources

log = logging.getLogger("fireindex.alerts")
STATE = ROOT / "data" / "alerts_seen.json"


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dry-run", action="store_true", help="print what would be posted; don't post or save state")
    p.add_argument("--post-latest", type=int, default=0, metavar="N",
                   help="testing: also post the N newest items per source, even if already seen")
    p.add_argument("--state", type=Path, default=STATE)
    p.add_argument("--config", type=Path, default=None)
    return p.parse_args(argv)


def load_state(path):
    if path.exists():
        state = json.loads(path.read_text(encoding="utf-8"))
    else:
        state = {}
    state.setdefault("seen", {})       # "source:id" -> date first seen (YYYY-MM-DD)
    state.setdefault("failures", {})   # source -> consecutive failed runs
    return state


def save_state(state, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    state["seen"] = dict(sorted(state["seen"].items()))
    path.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def prune(state, keep_days, today):
    cutoff = (today - timedelta(days=keep_days)).isoformat()
    state["seen"] = {k: v for k, v in state["seen"].items() if v >= cutoff}


def plan(alerts, state, source_name, now, max_age_days):
    """-> (to_post, to_mark): new alerts to post, and alerts to record without posting."""
    seen = state["seen"]
    known_source = any(k.startswith(source_name + ":") for k in seen)
    new = [a for a in alerts if a.key not in seen]
    if not known_source:
        return [], new  # first run for this source: seed silently
    cutoff = now - timedelta(days=max_age_days)
    fresh = [a for a in new if a.published >= cutoff]
    stale = [a for a in new if a.published < cutoff]
    fresh.sort(key=lambda a: a.published)
    return fresh, stale


def run(cfg, args, env, now=None, post=None):
    """Returns (exit_code, state_changed)."""
    acfg = cfg["alerts"]
    now = now or datetime.now(timezone.utc)
    today = now.date()
    state = load_state(args.state)
    before = json.dumps(state, sort_keys=True)
    post = post or (lambda text: slack.post_text(text, env["SLACK_BOT_TOKEN"], channel))
    channel = env.get("SLACK_ALERTS_CHANNEL_ID") or env.get("SLACK_CHANNEL_ID")
    if not args.dry_run and (not env.get("SLACK_BOT_TOKEN") or not channel):
        log.error("SLACK_BOT_TOKEN and SLACK_ALERTS_CHANNEL_ID (or SLACK_CHANNEL_ID) must be set to post")
        return 1, False

    code, budget = 0, acfg.get("max_posts_per_run", 10)
    for src in build_sources(cfg):
        try:
            alerts = src.fetch()
        except Exception as e:  # one bad source mustn't stop the others
            n = state["failures"].get(src.name, 0) + 1
            state["failures"][src.name] = n
            log.error("%s unavailable (%d run(s) in a row): %s", src.name, n, e)
            if n >= acfg.get("fail_after", 8):
                code = 1
            continue
        state["failures"].pop(src.name, None)

        to_post, to_mark = plan(alerts, state, src.name, now, acfg.get("max_age_days", 7))
        if to_mark and not any(k.startswith(src.name + ":") for k in state["seen"]):
            log.info("%s: first run, recording %d existing items without posting", src.name, len(to_mark))
        for a in to_mark:
            state["seen"][a.key] = today.isoformat()

        if args.post_latest:
            again = sorted(alerts, key=lambda a: a.published, reverse=True)[:args.post_latest]
            to_post = [a for a in to_post if a not in again] + list(reversed(again))

        log.info("%s: %d items, %d to post", src.name, len(alerts), len(to_post))
        for a in to_post:
            if budget <= 0:
                log.info("Post limit reached; the rest go next run")
                break
            print(a.text + "\n")
            if not args.dry_run:
                try:
                    post(a.text)
                except RuntimeError as e:
                    log.error("%s", e)
                    code = 1
                    break  # leave it unseen so the next run retries
            state["seen"][a.key] = today.isoformat()
            budget -= 1

    prune(state, acfg.get("keep_days", 400), today)
    changed = json.dumps(state, sort_keys=True) != before
    if args.dry_run:
        log.info("Dry run: nothing posted, state not saved")
        return code, False
    if changed:
        save_state(state, args.state)
    return code, changed


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = parse_args(argv)
    code, _ = run(load_config(args.config), args, os.environ)
    return code


if __name__ == "__main__":
    sys.exit(main())
