"""Alerts job: parsing, formatting and once-only posting. No live calls."""
import json
from datetime import datetime, timezone
from types import SimpleNamespace

from conftest import load_bytes

from fireindex.alerts import main as alerts
from fireindex.alerts.sources import IronSightsBreaches, build_sources

NOW = datetime(2026, 12, 12, 3, 0, tzinfo=timezone.utc)


def source(cfg):
    return IronSightsBreaches("au_breaches", cfg["alerts"]["sources"]["au_breaches"], cfg["http"])


def test_parse_ironsights(cfg):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    assert [a.id for a in items] == ["breach:aaaa-1111", "breach:bbbb-2222", "breach:cccc-3333"]
    a = items[0]
    assert a.key == "au_breaches:breach:aaaa-1111"
    assert a.title == "Example Retail & Co"
    assert a.meta == {"status": "confirmed", "sector": "Retail & consumer"}
    first, story, facts, link = a.text.split("\n")
    assert first == ":rotating_light: *New Australian data breach: Example Retail &amp; Co* (Confirmed)"
    assert "emails &amp; dates of birth" in story and "Sector" not in story
    assert facts == ("_Sector: Retail &amp; consumer · Affected: About 12,000 customers · "
                     "Reported by: iTnews; company notice_")
    assert link == "<https://ironsights.com.au/australian-data-breach-tracker|More on IronSights>"
    claimed = items[1].text
    assert claimed.startswith(":skull: *New Australian data breach: Sample Health* (Claimed)")
    assert "Threat actor: ExampleGroup" in claimed


def test_build_sources(cfg):
    assert [s.name for s in build_sources(cfg)] == ["au_breaches"]


class FakeSource:
    def __init__(self, items=None, error=None):
        self.name, self.items, self.error = "au_breaches", items, error

    def fetch(self):
        if self.error:
            raise self.error
        return self.items


def run(cfg, tmp_path, monkeypatch, items=None, error=None, **kw):
    monkeypatch.setattr(alerts, "build_sources", lambda c: [FakeSource(items, error)])
    args = SimpleNamespace(dry_run=kw.get("dry_run", False), post_latest=kw.get("post_latest", 0),
                           state=tmp_path / "seen.json")
    posted = []
    code, changed = alerts.run(cfg, args, {"SLACK_BOT_TOKEN": "x", "SLACK_CHANNEL_ID": "C1"},
                               now=NOW, post=kw.get("post", posted.append))
    return code, changed, posted, args.state


def test_first_run_seeds_without_posting(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    code, changed, posted, state = run(cfg, tmp_path, monkeypatch, items)
    assert (code, changed, posted) == (0, True, [])
    assert len(json.loads(state.read_text())["seen"]) == 3
    # Nothing new on the next run: no post, no state change (so no commit)
    code, changed, posted, _ = run(cfg, tmp_path, monkeypatch, items)
    assert (code, changed, posted) == (0, False, [])


def test_new_items_posted_once_oldest_first(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items[2:])            # seed with the old one only
    code, changed, posted, state = run(cfg, tmp_path, monkeypatch, items)
    assert code == 0 and changed
    assert "Sample Health" in posted[0] and "Example Retail" in posted[1] and len(posted) == 2
    _, _, again, _ = run(cfg, tmp_path, monkeypatch, items)
    assert again == []


def test_stale_items_recorded_not_posted(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items[:1])
    old = items[2]  # 2 Nov: older than max_age_days
    _, changed, posted, state = run(cfg, tmp_path, monkeypatch, items[:1] + [old])
    assert changed and posted == []
    assert "au_breaches:breach:cccc-3333" in json.loads(state.read_text())["seen"]


def test_failed_post_is_retried_next_run(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items[2:])

    def boom(text):
        raise RuntimeError("Slack post failed: channel_not_found")

    code, _, _, _ = run(cfg, tmp_path, monkeypatch, items, post=boom)
    assert code == 1
    _, _, posted, _ = run(cfg, tmp_path, monkeypatch, items)
    assert len(posted) == 2


def test_post_limit(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items[2:])
    cfg["alerts"]["max_posts_per_run"] = 1
    _, _, posted, _ = run(cfg, tmp_path, monkeypatch, items)
    assert len(posted) == 1 and "Sample Health" in posted[0]
    _, _, posted, _ = run(cfg, tmp_path, monkeypatch, items)
    assert len(posted) == 1 and "Example Retail" in posted[0]


def test_dry_run_saves_nothing(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    code, changed, posted, state = run(cfg, tmp_path, monkeypatch, items, dry_run=True)
    assert (code, changed, posted) == (0, False, []) and not state.exists()


def test_post_latest_reposts_for_testing(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items)
    _, _, posted, _ = run(cfg, tmp_path, monkeypatch, items, post_latest=1)
    assert len(posted) == 1 and "Example Retail" in posted[0]


def test_source_down_fails_only_after_threshold(cfg, tmp_path, monkeypatch):
    items = source(cfg).parse(load_bytes("alerts_breaches.xml"))
    run(cfg, tmp_path, monkeypatch, items)
    cfg["alerts"]["fail_after"] = 2
    code, changed, _, state = run(cfg, tmp_path, monkeypatch, error=RuntimeError("HTTP 503"))
    assert code == 0 and changed
    code, _, _, _ = run(cfg, tmp_path, monkeypatch, error=RuntimeError("HTTP 503"))
    assert code == 1
    code, changed, _, state = run(cfg, tmp_path, monkeypatch, items)
    assert code == 0 and changed and json.loads(state.read_text())["failures"] == {}
