from datetime import datetime
from zoneinfo import ZoneInfo

from fireindex import caption, main, scoring
from fireindex.sources.common import Item, SourceResult

HOB = ZoneInfo("Australia/Hobart")


def test_posting_window(cfg):
    assert main.in_posting_window(datetime(2026, 12, 10, 7, 31, tzinfo=HOB), cfg)
    assert main.in_posting_window(datetime(2026, 12, 10, 8, 59, tzinfo=HOB), cfg)  # late start
    assert not main.in_posting_window(datetime(2026, 12, 10, 6, 30, tzinfo=HOB), cfg)
    assert not main.in_posting_window(datetime(2026, 12, 10, 9, 0, tzinfo=HOB), cfg)
    assert not main.in_posting_window(datetime(2026, 12, 12, 7, 30, tzinfo=HOB), cfg)  # Saturday


def test_history_roundtrip(tmp_path, cfg):
    p = tmp_path / "history.csv"
    p.write_text(main.HISTORY.read_text().splitlines()[0] + "\n")
    day = datetime(2026, 12, 10).date()
    assert not main.already_posted(day, p)
    results = {n: SourceResult(raw=3) for n in scoring.SIGNALS}
    results["nvd"] = None
    scores = {"kev": 5.0, "ransomware": 4.0, "breaches": 2.0, "acsc": 3.0, "nvd": None}
    final = scoring.combine(scores, cfg)
    main.append_history(day, final, results, scores, p)
    assert main.already_posted(day, p)
    row = p.read_text().splitlines()[1]
    assert row.startswith("2026-12-10,")
    assert row.endswith(",nvd")


def test_caption(cfg):
    results = {
        "kev": SourceResult(raw=5, items=[Item(f"CVE-2026-{i} Vendor Product") for i in range(4)],
                            extra={"adds": 4}),
        "ransomware": SourceResult(raw=43, extra={"posts": 41, "home": 2, "home_country": "AU"}),
        "acsc": SourceResult(raw=1, items=[Item("Patch <now>", "https://www.cyber.gov.au/x", "advisory")]),
        "breaches": SourceResult(raw=8, items=[Item("Australia Post"), Item("4WD Supacentre")],
                                 extra={"breaches": 2, "people": 5_335_000}),
        "nvd": None,
    }
    scores = {"kev": 8.2, "ransomware": 6.1, "breaches": 10.0, "acsc": 3.0, "nvd": None}
    final = scoring.combine(scores, cfg)
    text = caption.build(final, results, scores, cfg)
    lines = text.splitlines()
    assert lines[0] == f"*How on fire is the world? {final.score:.1f}/10: {final.band}* (NVD unavailable)"
    assert lines[1].startswith("• <https://www.cisa.gov/known-exploited-vulnerabilities-catalog|Exploited in the wild>"
                               " 8.2/10 · 4 KEV adds (<https://nvd.nist.gov/vuln/detail/CVE-2026-0|CVE-2026-0>"
                               " Vendor Product,")
    assert lines[1].endswith(", …)")
    assert lines[1].count("|CVE-") == 3
    assert lines[2] == "• <https://www.ransomware.live|Ransomware tempo> 6.1/10 · 41 victim posts (2 AU)"
    assert lines[3] == ("• <https://ironsights.com.au/australian-data-breach-tracker|Aussie breaches> 10.0/10 · "
                        "2 breaches reported, 5.3M people (Australia Post, 4WD Supacentre)")
    assert lines[4] == ("• <https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories|Local alarm>"
                        " 3.0/10 · 1 ACSC advisory: <https://www.cyber.gov.au/x|Patch &lt;now&gt;>")
    assert lines[5] == "• <https://nvd.nist.gov/vuln/search|Critical CVEs>: unavailable"


def test_render_size(tmp_path):
    from matplotlib import image
    from fireindex import gauge
    out = tmp_path / "g.png"
    gauge.render(6.8, "Thu 10 Dec 2026", out)
    h, w = image.imread(out).shape[:2]
    assert (w, h) == (1200, 900)


def test_inter_registered():
    from matplotlib import font_manager
    from fireindex import gauge  # noqa: F401  (registers the font)
    assert "Inter" in {f.name for f in font_manager.fontManager.ttflist}


def test_dry_run_end_to_end(tmp_path, monkeypatch):
    """Whole pipeline with fixtures standing in for the network."""
    from conftest import load_bytes, load_json
    from fireindex.sources import acsc, breaches, kev, nvd, ransomware

    monkeypatch.setattr(breaches, "fetch", lambda c, b, cfg, env: breaches.compute(
        breaches.parse(load_bytes("breaches.xml")), c, b, cfg))
    monkeypatch.setattr(kev, "fetch", lambda c, b, cfg, env: kev.compute(kev.parse(load_json("kev.json")), c, b, cfg))
    monkeypatch.setattr(ransomware, "fetch", lambda c, b, cfg, env: ransomware.compute(
        ransomware.parse(ransomware._records(load_json("ransomware_victims.json"))), c, b, cfg))
    monkeypatch.setattr(acsc, "fetch", lambda c, b, cfg, env: acsc.compute(
        acsc.parse({"alert": load_bytes("acsc_alerts.xml"), "advisory": load_bytes("acsc_advisories.xml")}), c))

    def nvd_down(*a):
        raise RuntimeError("NVD timeout")
    monkeypatch.setattr(nvd, "fetch", nvd_down)

    assert main.main(["--dry-run", "--date", "2026-12-10", "--out", str(tmp_path)]) == 0
    text = (tmp_path / "caption.txt").read_text()
    assert "(NVD unavailable)" in text
    assert "critical alert floor" in text or "Local alarm> 10.0/10" in text
    assert (tmp_path / "gauge.png").exists()


def test_two_failures_exit_nonzero(tmp_path, monkeypatch):
    from fireindex.sources import acsc, breaches, kev, nvd, ransomware

    def down(*a):
        raise RuntimeError("down")
    for m in (kev, ransomware, breaches, acsc, nvd):
        monkeypatch.setattr(m, "fetch", down)
    assert main.main(["--dry-run", "--date", "2026-12-10", "--out", str(tmp_path)]) == 1


def test_caption_hides_optional_acsc(cfg):
    results = {n: SourceResult(raw=1, extra={}) for n in scoring.SIGNALS}
    results["acsc"] = None
    scores = {n: 5.0 for n in scoring.SIGNALS}
    scores["acsc"] = None
    text = caption.build(scoring.combine(scores, cfg), results, scores, cfg)
    assert "ACSC" not in text.splitlines()[0] and "Local alarm" not in text
