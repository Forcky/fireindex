"""Weekly roundup: one Slack post on Friday afternoon (Hobart) covering the last 7 days.

    python -m fireindex.roundup --dry-run --force          # print this week's roundup now
    python -m fireindex.roundup --dry-run --date 2026-12-18 # as if it were 3pm Hobart that day
    python -m fireindex.roundup --read-url https://...      # pick the notable read by hand

Sections:
1. Gauge trend: each day's score this week, the weekly average and the change on
   last week (data/history.csv).
2. Top breaches: the biggest IronSights breaches of the week, ranked by the gauge's
   own impact points (people affected, sensitive data, claimed or confirmed).
3. KEV additions: how many, how many ransomware-linked, and the first few named.
4. One notable read: a link from --read-url or data/notable_read.txt if there is
   one (the file is cleared after posting), else the best match from the feeds
   in config.yaml (roundup.reads), preferring stories that mention Australia or
   this week's breached organisations and KEV vendors.

Posts once per week (data/roundup_history.csv), between roundup.earliest_hour and
roundup.latest_hour on a Friday in Australia/Hobart.

Exit codes: 0 = posted, skipped cleanly, or dry run; 1 = every section failed or the post failed.
"""
import argparse
import csv
import json
import logging
import os
import re
import sys
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import feedparser

from . import breach_log, slack
from .caption import CVE_URL, esc
from .config import ROOT, load_config
from .sources import breaches, kev
from .sources.common import http_get

log = logging.getLogger("fireindex.roundup")
HISTORY = ROOT / "data" / "history.csv"
STATE = ROOT / "data" / "roundup_history.csv"
NOTABLE = ROOT / "data" / "notable_read.txt"
NOTABLE_HEADER = ("# Put one link here during the week to make it Friday's notable read:\n"
                  "#   https://example.com/story | optional one-line note\n"
                  "# The roundup clears this file after it posts.\n")
DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dry-run", action="store_true", help="print the roundup; don't post or record")
    p.add_argument("--force", action="store_true", help="skip the Friday-afternoon check")
    p.add_argument("--repost", action="store_true", help="post even if this week is already recorded (testing)")
    p.add_argument("--date", type=date.fromisoformat, help="Hobart date to run as (15:00 local); implies --force")
    p.add_argument("--read-url", default="", help="use this link as the notable read")
    p.add_argument("--config", type=Path, default=None)
    return p.parse_args(argv)


# --- 1. gauge trend -------------------------------------------------------------

def read_history(path=HISTORY):
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8") as f:
        rows = []
        for r in csv.DictReader(f):
            try:
                rows.append((date.fromisoformat(r["date"]), float(r["score"]), r.get("band", "")))
            except (KeyError, ValueError):
                continue
        return rows


def gauge_section(rows, today):
    week = [r for r in rows if today - timedelta(days=6) <= r[0] <= today]
    prev = [r for r in rows if today - timedelta(days=13) <= r[0] <= today - timedelta(days=7)]
    if not week:
        return None
    days = " · ".join(f"{DAYS[d.weekday()]} {s:.1f}" for d, s, _ in sorted(week))
    avg = sum(s for _, s, _ in week) / len(week)
    line = f"{days}. Week average *{avg:.1f}*"
    if prev:
        pavg = sum(s for _, s, _ in prev) / len(prev)
        delta = avg - pavg
        if abs(delta) < 0.05:
            line += ", level with last week"
        else:
            arrow = ":arrow_up_small:" if delta > 0 else ":arrow_down_small:"
            line += f", {arrow} {abs(delta):.1f} on last week ({pavg:.1f})"
    latest = sorted(week)[-1]
    line += f". Latest: {latest[1]:.1f}, {latest[2]}." if latest[2] else "."
    return line


# --- 2. top breaches ------------------------------------------------------------

def _people(n):
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M".replace(".0M", "M")
    if n >= 1_000:
        return f"{n // 1_000}K"
    return str(n)


def top_breaches(entries, today, cfg, n):
    bcfg = cfg["breaches"]
    week = [e for e in entries if today - timedelta(days=6) <= e["date"] <= today]
    week.sort(key=lambda e: (breaches.impact(e, bcfg), e["people"] or 0), reverse=True)
    return week, week[:n]


def breaches_section(entries, today, cfg, n):
    week, top = top_breaches(entries, today, cfg, n)
    if not week:
        return "No new breaches on the tracker this week."
    lines = [f"{len(week)} reported this week. Biggest:"]
    for e in top:
        bits = []
        if e["status"]:
            bits.append(e["status"])
        bits.append(f"{_people(e['people'])} people" if e["people"] else "size not disclosed")
        if breaches.sensitive(e, cfg["breaches"]):
            bits.append("sensitive data")
        name = esc(e["org"])
        if e.get("link"):
            name = f"<{e['link']}|{name}>"
        lines.append(f"• {name} ({', '.join(bits)})")
    return "\n".join(lines)


# --- 3. KEV additions -----------------------------------------------------------

def kev_week(entries, today):
    # dateAdded is a US Eastern date, a day behind Hobart; a 7-day lookback covers the week.
    return sorted((e for e in entries if today - timedelta(days=7) <= e["date"] <= today),
                  key=lambda e: (e["date"], e["cve"]), reverse=True)


def kev_section(entries, today, n):
    week = kev_week(entries, today)
    if not week:
        return "No KEV additions this week."
    linked = sum(e["ransomware"] for e in week)
    head = f"{len(week)} added" + (f", {linked} linked to ransomware" if linked else "") + ":"
    shown = []
    for e in week[:n]:
        flag = " :skull:" if e["ransomware"] else ""
        shown.append(f"• <{CVE_URL.format(e['cve'])}|{e['cve']}> {esc(e['vendor'])} {esc(e['product'])}{flag}")
    if len(week) > n:
        shown.append(f"• …and {len(week) - n} more in the <https://www.cisa.gov/known-exploited-vulnerabilities-catalog|catalogue>")
    return "\n".join([head] + shown)


# --- 4. notable read ------------------------------------------------------------

@dataclass
class Read:
    url: str
    title: str = ""
    note: str = ""
    source: str = ""


def read_from_file(path=NOTABLE):
    if not path.exists():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        url, _, note = line.partition("|")
        url = url.strip()
        if url.startswith("http"):
            return Read(url, note=note.strip())
    return None


def candidates(feeds_raw, since):
    """feeds_raw: [(feed name, raw bytes)] -> [(published, title, link, summary, source)]."""
    out = []
    for name, raw in feeds_raw:
        parsed = feedparser.parse(raw)
        for e in parsed.entries:
            t = e.get("published_parsed") or e.get("updated_parsed")
            if not t or not e.get("link"):
                continue
            ts = datetime(*t[:6], tzinfo=timezone.utc)
            if ts < since:
                continue
            summary = re.sub(r"<[^>]+>", " ", e.get("summary") or "")
            out.append((ts, (e.get("title") or "").strip(), e["link"], summary, name))
    return out


def pick_read(cands, keywords, home_terms):
    """Most keyword hits wins (home-country terms count double), newest breaks ties."""
    def score(c):
        text = f"{c[1]} {c[3]}".lower()
        s = sum(2 for k in home_terms if re.search(r"\b" + re.escape(k.lower()) + r"\b", text))
        s += sum(1 for k in keywords if k and re.search(r"\b" + re.escape(k.lower()) + r"\b", text))
        return s
    if not cands:
        return None
    best = max(cands, key=lambda c: (score(c), c[0]))
    return Read(best[2], best[1], source=best[4])


def read_section(read):
    title = esc(read.title or read.url)
    line = f"<{read.url}|{title}>"
    if read.source:
        line += f" ({esc(read.source)})"
    if read.note:
        line += f": {esc(read.note)}"
    return line


# --- run ------------------------------------------------------------------------

def already_posted(day, path=STATE):
    if not path.exists():
        return False
    with open(path, newline="", encoding="utf-8") as f:
        return any(r.get("week_ending") == day.isoformat() for r in csv.DictReader(f))


def record(day, path=STATE):
    new = not path.exists()
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["week_ending", "posted_at_utc"])
        w.writerow([day.isoformat(), datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")])


def in_window(local, rcfg):
    return local.weekday() == rcfg.get("weekday", 4) and rcfg["earliest_hour"] <= local.hour < rcfg["latest_hour"]


def build(local, cfg, env, read_url="", fetch=None, history=HISTORY, notable=NOTABLE,
          state=breach_log.STATE):
    """-> (text, sections_ok, used_file_read). `fetch(url, name)` returns bytes (for tests)."""
    rcfg = cfg["roundup"]
    fetch = fetch or (lambda url, name: http_get(url, http_cfg=cfg["http"], name=name).content)
    today = local.date()
    start = today - timedelta(days=6)
    head = f"*:newspaper: Week in review, {start.day} {start:%b} to {today.day} {today:%b %Y}*"
    parts, ok, failed = [head], 0, []

    gauge = gauge_section(read_history(history), today)
    parts.append("*How on fire was the world?*\n" + (gauge or "No gauge posts this week."))
    ok += gauge is not None

    breach_entries, kev_entries = [], []
    try:
        live = breaches.parse(fetch(breaches.URL, "breaches"))
        breach_entries = breach_log.entries_of(breach_log.merge(breach_log.load(state), live, cfg["breaches"]))
        parts.append("*Top breaches* (<https://ironsights.com.au/australian-data-breach-tracker|IronSights>)\n"
                     + breaches_section(breach_entries, today, cfg, rcfg.get("top_breaches", 3)))
        ok += 1
    except Exception as e:
        log.error("breaches unavailable: %s", e)
        parts.append("*Top breaches*\n_Breach tracker unavailable._")
        failed.append("breaches")
    try:
        kev_entries = kev.parse(json.loads(fetch(kev.URL, "KEV")))
        parts.append("*New on CISA KEV*\n" + kev_section(kev_entries, today, rcfg.get("kev_items", 5)))
        ok += 1
    except Exception as e:
        log.error("KEV unavailable: %s", e)
        parts.append("*New on CISA KEV*\n_KEV catalogue unavailable._")
        failed.append("kev")

    read, used_file = None, False
    if read_url:
        read = Read(read_url)
    if read is None:
        read = read_from_file(notable)
        used_file = read is not None
    if read is None:
        since = datetime.combine(start, time(0, 0), tzinfo=local.tzinfo).astimezone(timezone.utc)
        raw = []
        for f in rcfg["reads"]["feeds"]:
            try:
                raw.append((f["name"], fetch(f["url"], f["name"])))
            except Exception as e:
                log.warning("read feed %s unavailable: %s", f["name"], e)
        _, top = top_breaches(breach_entries, today, cfg, rcfg.get("top_breaches", 3))
        orgs = [re.sub(r"\s*\(.*?\)", "", e["org"]).strip() for e in top]
        vendors = sorted({e["vendor"] for e in kev_week(kev_entries, today) if e["vendor"]})
        read = pick_read(candidates(raw, since), orgs + vendors + rcfg["reads"].get("keywords", []),
                         rcfg["reads"].get("home_terms", ["Australia", "Australian"]))
    if read:
        parts.append("*One notable read*\n" + read_section(read))
        ok += 1
    else:
        parts.append("*One notable read*\n_Nothing found this week._")
    return "\n\n".join(parts), ok, used_file


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = parse_args(argv)
    cfg = load_config(args.config)
    rcfg = cfg["roundup"]
    tz = ZoneInfo(cfg["schedule"]["timezone"])
    local = datetime.combine(args.date, time(15, 0), tzinfo=tz) if args.date else datetime.now(tz)
    today = local.date()

    if not (args.force or args.date) and not in_window(local, rcfg):
        log.info("Not roundup time (%s Hobart). Nothing to do.", local.strftime("%a %H:%M"))
        return 0
    if not args.dry_run and already_posted(today) and not args.repost:
        log.info("Roundup for the week ending %s already posted.", today)
        return 0

    text, ok, used_file = build(local, cfg, os.environ, args.read_url)
    print(text)
    if ok == 0:
        log.error("Every section failed; not posting")
        return 1
    if args.dry_run:
        log.info("Dry run: not posting")
        return 0
    token = os.environ.get("SLACK_BOT_TOKEN")
    channel = os.environ.get("SLACK_ROUNDUP_CHANNEL_ID") or os.environ.get("SLACK_CHANNEL_ID")
    if not token or not channel:
        log.error("SLACK_BOT_TOKEN and SLACK_ROUNDUP_CHANNEL_ID (or SLACK_CHANNEL_ID) must be set to post")
        return 1
    try:
        slack.post_text(text, token, channel)
    except RuntimeError as e:
        log.error("%s", e)
        return 1
    if not already_posted(today):
        record(today)
    if used_file:
        NOTABLE.write_text(NOTABLE_HEADER, encoding="utf-8")
    log.info("Posted the roundup for the week ending %s", today)
    return 0


if __name__ == "__main__":
    sys.exit(main())
