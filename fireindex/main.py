"""Daily run: fetch the four signals, score, draw the gauge, post to Slack.

    python -m fireindex.main --dry-run            # build PNG + caption, don't post
    python -m fireindex.main --date 2026-12-11    # pretend the run is 07:30 Hobart that day
    python -m fireindex.main --force              # skip the 7-9am weekday check (manual runs)

Exit codes: 0 = posted, skipped cleanly, or dry run done; 1 = two or more
sources failed or posting failed (GitHub emails the repo owner).
"""
import argparse
import csv
import json
import logging
import os
import sys
from datetime import date, datetime, time, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from . import caption as captions
from . import gauge, scoring, slack
from .config import ROOT, load_config
from .sources import SOURCES
from .sources.common import make_windows

log = logging.getLogger("fireindex")
HISTORY = ROOT / "data" / "history.csv"


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dry-run", action="store_true", help="build the PNG and caption but don't post or record history")
    p.add_argument("--date", type=date.fromisoformat, help="Hobart date to run as (07:30 local); implies --force")
    p.add_argument("--force", action="store_true", help="skip the weekday 7-9am Hobart check")
    p.add_argument("--repost", action="store_true",
                   help="post even if today is already in history.csv (testing); doesn't add a second row")
    p.add_argument("--out", type=Path, default=ROOT / "out", help="output folder for gauge.png and caption.txt")
    p.add_argument("--config", type=Path, default=None)
    return p.parse_args(argv)


def run_time(args, tz):
    if args.date:
        return datetime.combine(args.date, time(7, 30), tzinfo=tz)
    return datetime.now(tz)


def in_posting_window(local, cfg):
    s = cfg["schedule"]
    return local.weekday() < 5 and s["earliest_hour"] <= local.hour < s["latest_hour"]


def already_posted(day, path=HISTORY):
    if not path.exists():
        return False
    with open(path, newline="", encoding="utf-8") as f:
        return any(row.get("date") == day.isoformat() for row in csv.DictReader(f))


def append_history(day, final, results, scores, path=HISTORY):
    row = {"date": day.isoformat(), "score": f"{final.score:.1f}", "band": final.band}
    for n in scoring.SIGNALS:
        r, s = results.get(n), scores.get(n)
        row[f"{n}_raw"] = "" if r is None else f"{r.raw:g}"
        row[f"{n}_score"] = "" if s is None else f"{s:.2f}"
    row["unavailable"] = " ".join(final.unavailable)
    with open(path, newline="", encoding="utf-8") as f:
        fields = next(csv.reader(f))
    with open(path, "a", newline="", encoding="utf-8") as f:
        csv.DictWriter(f, fieldnames=fields).writerow(row)


def collect(current, baseline, cfg, env):
    """Fetch and score every signal. A failure leaves that signal as None."""
    results, scores, critical = {}, {}, False
    for name, mod in SOURCES.items():
        try:
            r = mod.fetch(current, baseline, cfg, env)
            if name == "acsc":
                s, critical = scoring.acsc_score(r.items, cfg["acsc"])
            else:
                s = scoring.normalise(r.raw, r.baseline, cfg["normalise"])
                if s is None:
                    raise RuntimeError("empty baseline")
                if name == "breaches" and r.extra.get("mega"):
                    s = float(cfg["normalise"]["top_score"])
            results[name], scores[name] = r, s
            log.info("%s: raw=%s score=%.2f", name, r.raw, s)
        except Exception as e:  # one bad source mustn't sink the run
            log.error("%s unavailable: %s", name, e)
            results[name], scores[name] = None, None
    return results, scores, critical


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = parse_args(argv)
    cfg = load_config(args.config)
    tz = ZoneInfo(cfg["schedule"]["timezone"])
    local = run_time(args, tz)
    today = local.date()

    if not (args.force or args.date) and not in_posting_window(local, cfg):
        log.info("Outside the posting window (%s Hobart). Nothing to do.", local.strftime("%a %H:%M"))
        return 0
    posted_before = already_posted(today)
    if not args.dry_run and posted_before and not args.repost:
        log.info("Already posted for %s. Nothing to do.", today)
        return 0

    hours = cfg["window"]["monday_hours"] if local.weekday() == 0 else cfg["window"]["weekday_hours"]
    run_utc = local.astimezone(timezone.utc)
    current, baseline = make_windows(run_utc, hours, cfg["normalise"]["baseline_days"])
    log.info("Window: %s to %s UTC (%dh)", current.start.isoformat(), current.end.isoformat(), hours)

    results, scores, critical = collect(current, baseline, cfg, os.environ)
    try:
        final = scoring.combine(scores, cfg, acsc_critical=critical)
    except scoring.TooManyFailures as e:
        log.error("Not posting: %s", e)
        return 1

    text = captions.build(final, results, scores, cfg)
    args.out.mkdir(parents=True, exist_ok=True)
    png = args.out / "gauge.png"
    gauge.render(final.score, f"{local:%a} {local.day} {local:%b %Y}", png,  # no %-d: Windows lacks it
                 footer="CISA KEV · ransomware.live · IronSights · ASD's ACSC · NVD")
    (args.out / "caption.txt").write_text(text + "\n", encoding="utf-8")
    (args.out / "summary.json").write_text(json.dumps({
        "date": today.isoformat(), "score": final.score, "band": final.band,
        "window_hours": hours, "weights_used": final.weights_used,
        "floor_applied": final.floor_applied, "unavailable": final.unavailable,
        "signals": {n: {"raw": None if results[n] is None else results[n].raw, "score": scores[n]}
                    for n in scoring.SIGNALS},
    }, indent=2) + "\n", encoding="utf-8")
    print(text)

    if args.dry_run:
        log.info("Dry run: not posting. Output in %s", args.out)
        return 0

    token, channel = os.environ.get("SLACK_BOT_TOKEN"), os.environ.get("SLACK_CHANNEL_ID")
    if not token or not channel:
        log.error("SLACK_BOT_TOKEN and SLACK_CHANNEL_ID must be set to post")
        return 1
    try:
        slack.post(png, text, token, channel)
    except RuntimeError as e:
        log.error("%s", e)
        return 1
    if posted_before:
        log.info("Reposted %.1f (%s); history.csv already has today", final.score, final.band)
    else:
        append_history(today, final, results, scores)
        log.info("Posted %.1f (%s) and recorded it in history.csv", final.score, final.band)
    return 0


if __name__ == "__main__":
    sys.exit(main())
