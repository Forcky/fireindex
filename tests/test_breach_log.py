"""The bot's own record of tracker entries, which outlives the 60-entry feed."""
import json
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace

from conftest import load_bytes

from fireindex import breach_log
from fireindex.alerts import main as alerts
from fireindex.alerts.sources import IronSightsBreaches
from fireindex.sources import breaches
from fireindex.sources.common import make_windows

START = date(2026, 12, 1)


def entry(n, day, **kw):
    return {"id": f"b{n}", "date": day, "org": f"Org {n}", "status": "confirmed", "people": None,
            "description": "", "sector": "", "link": "", **kw}


def test_score_survives_a_feed_shorter_than_the_window(cfg):
    """Ten entries a day through a 60-entry feed: six days of feed, weeks of record."""
    everything = [entry(d * 10 + i, START + timedelta(days=d)) for d in range(40) for i in range(10)]
    log = {}
    for d in range(40):
        log = breach_log.merge(log, everything[:(d + 1) * 10][-60:], cfg["breaches"])
    assert len(log["entries"]) == 400 and log["covered_from"] == "2026-12-02"
    current, baseline = make_windows(datetime(2027, 1, 9, 20, 30, tzinfo=timezone.utc), 336, 90)
    r = breaches.compute(breach_log.entries_of(log), current, baseline, cfg, breach_log.covered_from(log))
    assert r.extra["baseline_windows"] >= cfg["breaches"]["min_baseline_windows"]
    assert set(r.baseline) == {15 * 10 * 1.5}  # 15 calendar days each, none undercounted


def test_a_gap_restarts_the_cover_but_overlap_does_not(cfg):
    b = cfg["breaches"]
    log = breach_log.merge({}, [entry(1, START), entry(2, START + timedelta(days=3))], b)
    log = breach_log.merge(log, [entry(2, START + timedelta(days=3)), entry(3, START + timedelta(days=5))], b)
    assert log["covered_from"] == "2026-12-02"
    log = breach_log.merge(log, [entry(8, START + timedelta(days=20))], b)
    assert log["covered_from"] == "2026-12-22" and set(log["entries"]) == {"b1", "b2", "b3", "b8"}


def test_entries_are_refreshed_pruned_and_keep_their_impact(cfg):
    b = cfg["breaches"]
    live = entry(1, START, status="claimed", people=20_000, description="Passport numbers were taken.")
    log = breach_log.merge({}, [live], b)
    assert breaches.impact(breach_log.entries_of(log)[0], b) == breaches.impact(live, b) == 2 * 2 * 0.75
    log = breach_log.merge(log, [{**live, "status": "confirmed"}], b)
    assert log["entries"]["b1"]["status"] == "confirmed"
    log = breach_log.merge(log, [live, entry(2, START + timedelta(days=b["keep_days"] + 1))], b)
    assert set(log["entries"]) == {"b2"} and log["covered_from"] == "2026-12-02"


def run_alerts(cfg, path, monkeypatch, raw, dry_run=False):
    src = IronSightsBreaches("au_breaches", cfg["alerts"]["sources"]["au_breaches"], cfg["http"])
    monkeypatch.setattr("fireindex.alerts.sources.http_get", lambda *a, **k: SimpleNamespace(content=raw))
    monkeypatch.setattr(alerts, "build_sources", lambda c, env=None: [src])
    args = SimpleNamespace(dry_run=dry_run, post_latest=0, state=path, only="", skip=None)
    return alerts.run(cfg, args, {"SLACK_BOT_TOKEN": "x", "SLACK_CHANNEL_ID": "C1"},
                      now=datetime(2026, 12, 12, 3, tzinfo=timezone.utc), post=lambda *a: None)


def test_alerts_job_keeps_the_record_and_only_saves_changes(cfg, tmp_path, monkeypatch):
    path, raw = tmp_path / "seen.json", load_bytes("alerts_breaches.xml")
    assert run_alerts(cfg, path, monkeypatch, raw, dry_run=True) == (0, False)
    assert not path.exists()
    assert run_alerts(cfg, path, monkeypatch, raw) == (0, True)
    assert len(breach_log.load(path)["entries"]) == 3
    assert run_alerts(cfg, path, monkeypatch, raw) == (0, False)  # nothing new, so no commit


def test_a_broken_record_does_not_stop_alerts(cfg, tmp_path, monkeypatch):
    path = tmp_path / "seen.json"
    path.write_text(json.dumps({"seen": {}, "breach_log": {"covered_from": "2026-12-01", "entries": {"x": {}}}}))
    code, _ = run_alerts(cfg, path, monkeypatch, load_bytes("alerts_breaches.xml"))
    assert code == 0 and "au_breaches:breach:aaaa-1111" in json.loads(path.read_text())["seen"]
