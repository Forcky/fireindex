"""Third-party supplier breaches: one alert per supplier, then a daily summary."""
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest

from fireindex.alerts import main as alerts
from fireindex.alerts.sources import IronSightsBreaches
from fireindex.alerts.suppliers import supplier_of

HOBART = ZoneInfo("Australia/Hobart")


@pytest.mark.parametrize("title, supplier, org", [
    ("Bonds (underwear and apparel, Yotpo third-party breach)", "Yotpo", "Bonds (underwear and apparel)"),
    ("4WD Supacentre (Yotpo third-party breach, separate from its 9 Dec incident)", "Yotpo",
     "4WD Supacentre (separate from its 9 Dec incident)"),
    ("AMP Bank (Simpology home loan platform, third-party breach)", "Simpology", "AMP Bank"),
    ("The Future Collective Company (Nourished Life and Flora & Fauna, Yotpo third-party breach)", "Yotpo",
     "The Future Collective Company (Nourished Life and Flora & Fauna)"),
    ("Example Retail & Co", None, "Example Retail & Co"),
    ("Mocka (furniture and homewares)", None, "Mocka (furniture and homewares)"),
    ("Acme (third-party breach)", None, "Acme (third-party breach)"),
])
def test_supplier_of(title, supplier, org):
    assert supplier_of(title) == (supplier, org)


ITEM = """<item><title>{title} — Confirmed</title>
<link>https://ironsights.com.au/australian-data-breach-tracker</link>
<guid isPermaLink="false">breach:{guid}</guid><pubDate>{date} GMT</pubDate>
<description><![CDATA[{org} says data was exposed in the breach at Yotpo, a reviews platform.

Sector: Retail & consumer · Affected: {affected} · Source: ABC News]]></description></item>"""


def feed(*items):
    body = "".join(ITEM.format(**i) for i in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>{body}</channel></rss>'.encode()


def item(guid, title, date="Thu, 17 Dec 2026 00:00:00", affected="Not disclosed"):
    return {"guid": guid, "title": title, "org": title.split(" (")[0], "date": date, "affected": affected}


SEED = item("seed", "Seed Org")
BONDS = item("bonds", "Bonds (underwear and apparel, Yotpo third-party breach)", affected="About 9,000 customers")
MOCKA = item("mocka", "Mocka (furniture and homewares, Yotpo third-party breach)", "Fri, 18 Dec 2026 00:00:00")
PUSHYS = item("pushys", "Pushys (online bike retailer, Yotpo third-party breach)", "Fri, 18 Dec 2026 00:00:00")
AMP = item("amp", "AMP Bank (Simpology home loan platform, third-party breach)", "Fri, 18 Dec 2026 00:00:00")
PLAIN = item("plain", "Example Retail (online store)", "Fri, 18 Dec 2026 00:00:00")


class Harness:
    def __init__(self, cfg, tmp_path, monkeypatch):
        self.cfg, self.state = cfg, tmp_path / "seen.json"
        self.src = IronSightsBreaches("au_breaches", cfg["alerts"]["sources"]["au_breaches"], cfg["http"])
        self.items = []
        self.src.fetch = lambda: self.src.parse(feed(*self.items))
        monkeypatch.setattr(alerts, "build_sources", lambda c, env=None: [self.src])

    def run(self, *items, at, dry_run=False, fail=False):
        self.items += items
        posted = []

        def post(text, channel):
            if fail:
                raise RuntimeError("slack down")
            posted.append(text)

        args = SimpleNamespace(dry_run=dry_run, post_latest=0, state=self.state, only="", skip=None)
        now = datetime(2026, 12, *at, tzinfo=HOBART).astimezone(timezone.utc)
        code, _ = alerts.run(self.cfg, args, {"SLACK_BOT_TOKEN": "x", "SLACK_CHANNEL_ID": "C1"}, now=now, post=post)
        return code, posted

    def saved(self):
        return json.loads(self.state.read_text())


@pytest.fixture
def h(cfg, tmp_path, monkeypatch):
    h = Harness(cfg, tmp_path, monkeypatch)
    assert h.run(SEED, at=(17, 9))[1] == []  # first run seeds silently
    return h


def test_first_victim_posts_one_supplier_alert(h):
    code, posted = h.run(BONDS, at=(17, 10))
    assert code == 0 and len(posted) == 1
    text = posted[0]
    assert text.startswith(":link: *Third-party supplier breach: Yotpo*\n:rotating_light: *New Australian data breach: Bonds")
    assert "one daily summary (around 16:00)" in text
    s = h.saved()
    assert s["suppliers"]["yotpo"]["orgs"] == 1 and s["suppliers"]["yotpo"]["pending"] == []
    assert "au_breaches:breach:bonds" in s["seen"]


def test_later_victims_held_then_summarised_once_a_day(h):
    h.run(BONDS, at=(17, 10))
    code, posted = h.run(MOCKA, PUSHYS, AMP, PLAIN, at=(18, 9))
    # Mocka and Pushys are held; Simpology is a new supplier; the plain breach posts as usual
    assert code == 0 and len(posted) == 2
    assert posted[0].startswith(":link: *Third-party supplier breach: Simpology*")
    assert "AMP Bank" in posted[0]
    assert posted[1].startswith(":rotating_light: *New Australian data breach: Example Retail")
    pending = h.saved()["suppliers"]["yotpo"]["pending"]
    assert [p["org"] for p in pending] == ["Mocka (furniture and homewares)", "Pushys (online bike retailer)"]

    assert h.run(at=(18, 15, 45))[1] == []  # not yet summary time
    code, posted = h.run(at=(18, 16, 0))
    assert code == 0 and len(posted) == 1
    text = posted[0]
    assert text.startswith(":link: *Third-party supplier breaches: 2 more organisations named today*")
    assert "tracker|Yotpo>* (3 organisations so far)" in text
    assert "• Mocka (furniture and homewares) _(Confirmed)_" in text
    assert "Simpology" not in text  # nothing held for it
    assert h.saved()["suppliers"]["yotpo"]["pending"] == []
    assert h.run(at=(18, 16, 15))[1] == []  # once a day

    # A victim named after the summary waits for tomorrow's
    late = item("late", "Kidstuff (toy retailer, Yotpo third-party breach)", "Fri, 18 Dec 2026 00:00:00")
    assert h.run(late, at=(18, 17))[1] == []
    assert h.run(at=(19, 15))[1] == []
    posted = h.run(at=(19, 16, 15))[1]
    assert len(posted) == 1 and "1 more organisation named today" in posted[0] and "Kidstuff" in posted[0]


def test_several_victims_in_one_run_share_the_supplier_alert(h):
    code, posted = h.run(BONDS, MOCKA, PUSHYS, at=(18, 10))
    assert code == 0 and len(posted) == 1
    text = posted[0]
    assert text.startswith(":link: *Third-party supplier breach: Yotpo* (3 organisations so far)")
    assert "• Bonds (underwear and apparel) _(Confirmed · Affected: About 9,000 customers)_" in text
    assert "• Mocka (furniture and homewares) _(Confirmed)_" in text


def test_failed_supplier_alert_retries_next_run(h):
    code, posted = h.run(BONDS, at=(17, 10), fail=True)
    assert code == 1
    s = h.saved()
    assert "yotpo" not in s.get("suppliers", {}) and "au_breaches:breach:bonds" not in s["seen"]
    code, posted = h.run(at=(17, 10, 15))
    assert code == 0 and posted[0].startswith(":link: *Third-party supplier breach: Yotpo*")


def test_quiet_supplier_is_forgotten(h):
    h.run(BONDS, at=(17, 10))
    s = h.saved()
    s["suppliers"]["yotpo"]["last"] = "2026-11-01"  # long quiet
    h.state.write_text(json.dumps(s))
    posted = h.run(MOCKA, at=(18, 10))[1]
    assert posted[0].startswith(":link: *Third-party supplier breach: Yotpo*") and "Mocka" in posted[0]
