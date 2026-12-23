"""Weekly roundup: each section and the whole message from saved samples. No live calls."""
import json
from datetime import date, datetime, time
from zoneinfo import ZoneInfo

from conftest import FIX, load_bytes

from fireindex import roundup
from fireindex.sources import breaches, kev

HOBART = ZoneInfo("Australia/Hobart")
FRIDAY = datetime.combine(date(2026, 12, 11), time(15, 7), tzinfo=HOBART)

FEED = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>News</title>
<item><title>Fortinet bug exploited</title><link>https://news.example/fortinet</link>
<pubDate>Wed, 09 Dec 2026 10:00:00 GMT</pubDate><description>Attackers hit FortiOS.</description></item>
<item><title>Australian hospital hit by ransomware</title><link>https://news.example/au</link>
<pubDate>Tue, 08 Dec 2026 10:00:00 GMT</pubDate><description>An Australian health service...</description></item>
<item><title>Old story about Australia</title><link>https://news.example/old</link>
<pubDate>Mon, 23 Nov 2026 10:00:00 GMT</pubDate><description>Australia.</description></item>
<item><title>Something else</title><link>https://news.example/else</link>
<pubDate>Thu, 10 Dec 2026 10:00:00 GMT</pubDate><description>Nothing local.</description></item>
</channel></rss>"""


def write_history(tmp_path, rows):
    p = tmp_path / "history.csv"
    p.write_text("date,score,band\n" + "".join(f"{d},{s},{b}\n" for d, s, b in rows))
    return p


def test_gauge_section(tmp_path):
    hist = write_history(tmp_path, [
        ("2026-11-30", "5.0", "Running hot"), ("2026-12-01", "5.0", "Running hot"),  # last week
        ("2026-12-07", "6.6", "Running hot"), ("2026-12-08", "6.2", "Running hot"),
        ("2026-12-11", "7.1", "On fire"),
    ])
    line = roundup.gauge_section(roundup.read_history(hist), date(2026, 12, 11))
    assert line == ("Mon 6.6 · Tue 6.2 · Fri 7.1. Week average *6.6*, :arrow_up_small: 1.6 on last week (5.0). "
                    "Latest: 7.1, On fire.")
    assert roundup.gauge_section([], date(2026, 12, 11)) is None


def test_breaches_section(cfg):
    entries = breaches.parse(load_bytes("breaches.xml"))
    text = roundup.breaches_section(entries, date(2026, 12, 11), cfg, 3)
    lines = text.split("\n")
    assert lines[0].endswith("reported this week. Biggest:")
    assert len(lines) <= 4 and all(l.startswith("• ") for l in lines[1:])
    # Ranked by impact points, biggest first
    week, top = roundup.top_breaches(entries, date(2026, 12, 11), cfg, 3)
    pts = [breaches.impact(e, cfg["breaches"]) for e in top]
    assert pts == sorted(pts, reverse=True)
    assert roundup.breaches_section([], date(2026, 12, 11), cfg, 3) == "No new breaches on the tracker this week."


def test_kev_section():
    entries = kev.parse(json.loads((FIX / "kev.json").read_text()))
    text = roundup.kev_section(entries, date(2026, 12, 11), 1)
    lines = text.split("\n")
    assert lines[0].endswith(":") and "added" in lines[0]
    assert lines[1].startswith("• <https://nvd.nist.gov/vuln/detail/CVE-")
    week = roundup.kev_week(entries, date(2026, 12, 11))
    if len(week) > 1:
        assert lines[-1].startswith(f"• …and {len(week) - 1} more")


def test_pick_read_prefers_home_terms_then_keywords():
    since = datetime(2026, 12, 5, tzinfo=ZoneInfo("UTC"))
    cands = roundup.candidates([("News", FEED)], since)
    assert {c[2] for c in cands} == {"https://news.example/fortinet", "https://news.example/au",
                                     "https://news.example/else"}
    read = roundup.pick_read(cands, ["Fortinet"], ["Australia", "Australian"])
    assert read.url == "https://news.example/au" and read.source == "News"
    read = roundup.pick_read(cands, ["Fortinet", "FortiOS"], [])
    assert read.url == "https://news.example/fortinet"
    read = roundup.pick_read(cands, [], [])
    assert read.url == "https://news.example/else"  # no hits anywhere: newest
    assert roundup.pick_read([], [], []) is None


def test_read_from_file(tmp_path):
    p = tmp_path / "notable.txt"
    p.write_text(roundup.NOTABLE_HEADER)
    assert roundup.read_from_file(p) is None
    p.write_text(roundup.NOTABLE_HEADER + "https://example.com/story | Worth your time\n")
    r = roundup.read_from_file(p)
    assert (r.url, r.note) == ("https://example.com/story", "Worth your time")
    assert roundup.read_section(r) == "<https://example.com/story|https://example.com/story>: Worth your time"


def test_build_whole_message(cfg, tmp_path):
    hist = write_history(tmp_path, [("2026-12-11", "6.6", "Running hot")])
    notable = tmp_path / "notable.txt"
    notable.write_text(roundup.NOTABLE_HEADER)

    def fetch(url, name):
        if name == "breaches":
            return load_bytes("breaches.xml")
        if name == "KEV":
            return (FIX / "kev.json").read_bytes()
        return FEED

    text, ok, used_file = roundup.build(FRIDAY, cfg, {}, fetch=fetch, history=hist, notable=notable, state=tmp_path / "seen.json")
    assert ok == 4 and not used_file
    assert text.startswith("*:newspaper: Week in review, 5 Dec to 11 Dec 2026*")
    for heading in ("*How on fire was the world?*", "*Top breaches*", "*New on CISA KEV*", "*One notable read*"):
        assert heading in text
    assert "https://news.example/au" in text

    def broken(url, name):
        raise RuntimeError("down")

    text, ok, _ = roundup.build(FRIDAY, cfg, {}, fetch=broken, history=tmp_path / "none.csv", notable=notable, state=tmp_path / "seen.json")
    assert ok == 0 and "Breach tracker unavailable" in text


def test_build_uses_file_and_url(cfg, tmp_path):
    notable = tmp_path / "notable.txt"
    notable.write_text("https://example.com/pick | Worth a read\n")
    fetch = lambda url, name: FEED if name not in ("breaches", "KEV") else (_ for _ in ()).throw(RuntimeError())
    text, _, used_file = roundup.build(FRIDAY, cfg, {}, fetch=fetch, history=tmp_path / "x.csv", notable=notable, state=tmp_path / "seen.json")
    assert used_file and "<https://example.com/pick|https://example.com/pick>: Worth a read" in text
    text, _, used_file = roundup.build(FRIDAY, cfg, {}, read_url="https://x.example/y", fetch=fetch,
                                       history=tmp_path / "x.csv", notable=notable, state=tmp_path / "seen.json")
    assert not used_file and "<https://x.example/y|" in text


def test_window_and_state(tmp_path, cfg):
    r = cfg["roundup"]
    assert roundup.in_window(FRIDAY, r)
    assert not roundup.in_window(FRIDAY.replace(hour=14), r)
    assert not roundup.in_window(FRIDAY.replace(day=10), r)
    state = tmp_path / "state.csv"
    assert not roundup.already_posted(date(2026, 12, 11), state)
    roundup.record(date(2026, 12, 11), state)
    assert roundup.already_posted(date(2026, 12, 11), state)
