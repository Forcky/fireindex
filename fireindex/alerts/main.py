"""Alerts run: post each new item from the alert sources to Slack, once.

    python -m fireindex.alerts.main --dry-run          # print what would be posted
    python -m fireindex.alerts.main                    # post new items, record them as seen
    python -m fireindex.alerts.main --post-latest 1    # (testing) post the newest item per source again
    python -m fireindex.alerts.main --only acsc        # just these sources (comma-separated)
    python -m fireindex.alerts.main --skip acsc        # all sources but these (also env ALERTS_SKIP)

Runs every 15 minutes on GitHub Actions (alerts.yml). Seen items are kept in
data/alerts_seen.json, which the workflow commits when it changes.

- Sources can filter items (include/exclude/min_severity) and, when more than
  `digest_over` new items arrive at once, post one digest message instead.
- The first time a source is seen (no entries in the state file for it), every
  item currently in its feed is recorded as seen without posting, so a new
  source doesn't flood the channel with its back catalogue.
- Items published more than alerts.max_age_days ago are recorded but not posted.
- At most alerts.max_posts_per_run are posted per run, oldest first; the rest
  wait for the next run.
- A source that fails is skipped. After alerts.fail_after consecutive failed
  runs the job exits non-zero so GitHub emails the repo owner (once per run
  until it recovers). Sources marked `optional` never fail the job.
- A source with `supplier_grouping` posts one alert per third-party supplier
  breach and rolls later victims of it into one daily summary (suppliers.py).
- Each source posts to its own channel if it names one (`channel_env`), else to
  SLACK_ALERTS_CHANNEL_ID, else SLACK_CHANNEL_ID. A source whose channel_env is
  unset is skipped: its channel is opt-in and hasn't been set up yet.

Exit codes: 0 = fine; 1 = a post failed or a source has been down too long.
"""
import argparse
import json
import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import breach_log, slack
from ..config import ROOT, load_config
from ..sources import breaches
from . import suppliers
from .sources import IronSightsBreaches, build_sources, slack_escape
from .suppliers import SupplierGrouper

log = logging.getLogger("fireindex.alerts")
STATE = ROOT / "data" / "alerts_seen.json"
SEEDED = "_seeded"  # marker id: the source's first run has happened


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dry-run", action="store_true", help="print what would be posted; don't post or save state")
    p.add_argument("--post-latest", type=int, default=0, metavar="N",
                   help="testing: also post the N newest items per source, even if already seen")
    p.add_argument("--only", default="", help="comma-separated source names to run (default: all)")
    p.add_argument("--skip", default=None,
                   help="comma-separated source names to leave out (default: env ALERTS_SKIP)")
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


def _names(value):
    return {n.strip() for n in (value or "").split(",") if n.strip()}


def select(sources, only, skip):
    """Filter sources by --only / --skip name lists."""
    only, skip = _names(only), _names(skip)
    unknown = (only | skip) - {s.name for s in sources}
    if unknown:
        log.warning("Unknown source name(s) ignored: %s", ", ".join(sorted(unknown)))
    return [s for s in sources if (not only or s.name in only) and s.name not in skip]


def channel_for(src, env):
    """Slack channel for a source, or None if its opt-in channel isn't set up.
    channel_env may be one env var name or a list (first one set wins)."""
    if src.channel_env:
        names = [src.channel_env] if isinstance(src.channel_env, str) else src.channel_env
        return next((env[n] for n in names if env.get(n)), None)
    return env.get("SLACK_ALERTS_CHANNEL_ID") or env.get("SLACK_CHANNEL_ID") or None


def run(cfg, args, env, now=None, post=None):
    """Returns (exit_code, state_changed). post(text, channel) sends one message."""
    acfg = cfg["alerts"]
    now = now or datetime.now(timezone.utc)
    today = now.date()
    state = load_state(args.state)
    before = json.dumps(state, sort_keys=True)
    post = post or (lambda text, channel: slack.post_text(text, env["SLACK_BOT_TOKEN"], channel))
    if not args.dry_run and not env.get("SLACK_BOT_TOKEN"):
        log.error("SLACK_BOT_TOKEN must be set to post")
        return 1, False

    code, budget = 0, acfg.get("max_posts_per_run", 10)

    def send(text, channel):
        """Print and post one message. False (and exit code 1) if the post failed."""
        nonlocal code
        print(text + "\n")
        if args.dry_run:
            return True
        try:
            post(text, channel)
            return True
        except RuntimeError as e:
            log.error("%s", e)
            code = 1
            return False

    skip = args.skip if getattr(args, "skip", None) is not None else env.get("ALERTS_SKIP", "")
    sources = select(build_sources(cfg, env), getattr(args, "only", ""), skip)
    for src in sources:
        channel = channel_for(src, env)
        if channel is None and src.channel_env:
            log.info("%s: %s isn't set, so this source is off", src.name,
                     src.channel_env if isinstance(src.channel_env, str) else " / ".join(src.channel_env))
            continue
        if channel is None and not args.dry_run:
            log.error("%s: set SLACK_ALERTS_CHANNEL_ID or SLACK_CHANNEL_ID to post", src.name)
            code = 1
            continue
        try:
            alerts = src.fetch()
        except Exception as e:  # one bad source mustn't stop the others
            if src.optional:
                # Expected to fail at times (ACSC blocks GitHub's runners): don't count it,
                # so the state file (and a commit) doesn't change every run.
                log.warning("%s unavailable (optional source): %s", src.name, e)
                continue
            n = state["failures"].get(src.name, 0) + 1
            state["failures"][src.name] = n
            log.error("%s unavailable (%d run(s) in a row): %s", src.name, n, e)
            if n >= acfg.get("fail_after", 8):
                code = 1
            continue
        state["failures"].pop(src.name, None)
        if isinstance(src, IronSightsBreaches) and src.raw:
            # Keep every entry for the gauge: the feed drops old ones within days
            try:
                state[breach_log.KEY] = breach_log.merge(
                    state.get(breach_log.KEY, {}), breaches.parse(src.raw), cfg["breaches"])
            except Exception as e:  # mustn't stop the alerts
                log.error("%s: couldn't update the breach record: %s", src.name, e)
        if hasattr(src, "select"):
            alerts = src.select(alerts)

        to_post, to_mark = plan(alerts, state, src.name, now, acfg.get("max_age_days", 7))
        if to_mark and not any(k.startswith(src.name + ":") for k in state["seen"]):
            log.info("%s: first run, recording %d existing items without posting", src.name, len(to_mark))
        for a in to_mark:
            state["seen"][a.key] = today.isoformat()

        gcfg = src.cfg.get("supplier_grouping") if isinstance(getattr(src, "cfg", None), dict) else None
        grouper = SupplierGrouper(src, gcfg, cfg, state, now, slack_escape) if gcfg else None
        if grouper:
            # Third-party supplier breaches: one alert per supplier, later victims in a daily roll-up
            to_post, units, held = grouper.split(to_post)
            for a in held:
                state["seen"][a.key] = today.isoformat()
            if held:
                log.info("%s: %d held for the supplier summary", src.name, len(held))
            for text, items, posted in units:
                if budget <= 0:
                    log.info("Post limit reached; the rest go next run")
                    break
                if not send(text, channel):
                    continue  # leave them unseen so the next run retries
                for a in items:
                    state["seen"][a.key] = today.isoformat()
                posted()
                budget -= 1
            if budget > 0 and grouper.summary_due():
                text, posted = grouper.summary()
                if send(text, channel):
                    posted()
                    budget -= 1

        if args.post_latest:
            again = sorted(alerts, key=lambda a: a.published, reverse=True)[:args.post_latest]
            to_post = [a for a in to_post if a not in again] + list(reversed(again))

        # Remember the source has been seeded even if its filters left nothing to record,
        # so its first matching item later is posted rather than seeded silently.
        state["seen"].setdefault(f"{src.name}:{SEEDED}", today.isoformat())

        log.info("%s: %d items, %d to post", src.name, len(alerts), len(to_post))
        over = getattr(src, "digest_over", None)
        if over is not None and len(to_post) > over and budget > 0:
            text = src.digest(to_post)
            print(text + "\n")
            if not args.dry_run:
                try:
                    post(text, channel)
                except RuntimeError as e:
                    log.error("%s", e)
                    code = 1
                    continue  # leave them unseen so the next run retries
            for a in to_post:
                state["seen"][a.key] = today.isoformat()
            budget -= 1
            continue
        for a in to_post:
            if budget <= 0:
                log.info("Post limit reached; the rest go next run")
                break
            print(a.text + "\n")
            if not args.dry_run:
                try:
                    post(a.text, channel)
                except RuntimeError as e:
                    log.error("%s", e)
                    code = 1
                    break  # leave it unseen so the next run retries
            state["seen"][a.key] = today.isoformat()
            budget -= 1

    prune(state, acfg.get("keep_days", 400), today)
    suppliers.prune(state, today, acfg.get("supplier_keep_days", 90))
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
