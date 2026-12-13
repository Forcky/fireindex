"""/cve: parsing NVD, picking the score, the plain-English line and the reply. No live calls."""
from conftest import load_json

from fireindex.bot import app as botapp
from fireindex.bot import cve
from fireindex.bot.http import LookupFailed

KEV_ROW = {"cveID": "CVE-2026-1234", "vendorProject": "Fortinet", "product": "FortiOS",
           "vulnerabilityName": "Fortinet FortiOS Heap-Based Buffer Overflow", "dateAdded": "2026-12-09",
           "knownRansomwareCampaignUse": "Known"}


def info_from_fixture(kev=None):
    info = cve.parse_nvd(load_json("nvd_cve_lookup.json"), cve.CveInfo("CVE-2026-1234"))
    info.kev = kev
    return info


def test_normalise_id():
    assert cve.normalise_id("cve-2026-1234") == "CVE-2026-1234"
    assert cve.normalise_id("look at CVE-2025-123456 please") == "CVE-2025-123456"
    assert cve.normalise_id("CVE-26-1") is None and cve.normalise_id("") is None


def test_parse_nvd_prefers_nvd_primary_v31():
    info = info_from_fixture()
    assert info.found and info.published == "2026-12-08" and info.status == "Analyzed"
    assert (info.score.base, info.score.severity, info.score.version, info.score.by_nvd) == (9.8, "Critical", "3.1", True)
    assert info.cwes == ["CWE-122", "CWE-787"]
    assert info.product == "Fortinet Fortios"  # from the CPE; KEV's casing wins when present
    assert info.exploit_refs == 1
    assert info.description.startswith("A heap-based buffer overflow")


def test_pick_score_falls_back_to_vendor():
    metrics = {"cvssMetricV40": [{"type": "Secondary", "cvssData": {"baseScore": 8.7, "baseSeverity": "HIGH",
                                                                   "vectorString": "CVSS:4.0/AV:N"}}]}
    s = cve.pick_score(metrics)
    assert (s.base, s.severity, s.version, s.by_nvd) == (8.7, "High", "4.0", False)
    assert cve.pick_score({}) is None


def test_plain_english():
    info = info_from_fixture(KEV_ROW)
    assert cve.plain_english(info) == (
        "A heap-based buffer overflow flaw in Fortinet FortiOS. An attacker can exploit it over the network, "
        "without logging in and without anyone clicking anything, and could take full control of the "
        "affected system.")
    info.cwes, info.product, info.kev = ["CWE-79"], "", None
    info.score = cve.Score(6.1, "Medium", "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", True)
    assert cve.plain_english(info) == (
        "A cross-site scripting (XSS) flaw. An attacker can exploit it over the network, without logging in "
        "and if someone is tricked into opening a link or file, and would have limited impact.")
    info.cwes = ["CWE-20", "CWE-77"]
    assert cve.plain_english(info).startswith("A command injection flaw.")
    info.cwes = ["CWE-416"]
    info.score = cve.Score(7.8, "High", "4.0", "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:H", False)
    assert cve.plain_english(info).startswith("A use-after-free flaw.")
    assert cve.plain_english(info).endswith(
        "with local access to the machine, with an ordinary user account and without anyone clicking anything, "
        "and could read data it shouldn't and crash or disrupt it.")


def test_format_reply_in_kev():
    info = info_from_fixture(KEV_ROW)
    info.epss, info.percentile = 0.9431, 0.999
    text = cve.format_reply(info)
    lines = text.split("\n")
    assert lines[0] == "*<https://nvd.nist.gov/vuln/detail/CVE-2026-1234|CVE-2026-1234>*: Fortinet FortiOS Heap-Based Buffer Overflow"
    assert lines[1] == ":red_circle: *Score:* 9.8 Critical (CVSS 3.1, NVD)"
    assert "since 9 Dec 2026, used in ransomware campaigns." in lines[2]
    assert lines[3] == (":crystal_ball: *Exploit odds:* 94.3% chance of exploitation in the next 30 days "
                        "(EPSS; in the top 1% of CVEs).")
    assert lines[4] == ":hammer: *Public exploit:* NVD links 1 exploit reference."
    assert lines[5].startswith("*In plain English:* A heap-based buffer overflow flaw in Fortinet FortiOS.")
    assert lines[6].startswith("> A heap-based")
    assert lines[7] == "_Published 8 Dec 2026 · NVD status: Analyzed_"


def test_format_reply_not_in_kev_and_partial_failure():
    info = info_from_fixture()
    info.errors = ["EPSS"]
    text = cve.format_reply(info)
    assert ":large_green_circle: *Exploited in the wild:* not in CISA KEV." in text
    assert "EPSS unavailable" in text


def test_format_reply_not_found():
    assert "no record of *CVE-2026-9999*" in cve.format_reply(cve.CveInfo("CVE-2026-9999"))
    info = cve.CveInfo("CVE-2026-9999", errors=["NVD"])
    assert "Couldn't reach NVD" in cve.format_reply(info)


def test_lookup_and_handler(monkeypatch):
    calls = []

    def fake_get(url, params=None, headers=None, timeout=10, name="", **kw):
        calls.append((name, params, headers))
        if name == "NVD":
            return load_json("nvd_cve_lookup.json")
        if name == "EPSS":
            return {"data": [{"cve": "CVE-2026-1234", "epss": "0.5", "percentile": "0.97"}]}
        raise AssertionError(name)

    monkeypatch.setattr(cve, "get_json", fake_get)
    kev = cve.KevCache(fetch=lambda: {"CVE-2026-1234": KEV_ROW})
    reply, kind = botapp.handle_cve("cve-2026-1234", {"NVD_API_KEY": "k"}, kev, {"cve_response": "in_channel"})
    assert kind == "in_channel" and "CISA KEV" in reply and "50.0% chance" in reply
    assert "higher than 97% of CVEs" in reply
    assert calls[0] == ("NVD", {"cveId": "CVE-2026-1234"}, {"apiKey": "k"})
    reply, kind = botapp.handle_cve("nonsense", {}, kev, {})
    assert kind == "ephemeral" and reply.startswith("Usage")


def test_kev_cache_keeps_old_copy_on_failure():
    state = {"n": 0}

    def fetch():
        state["n"] += 1
        if state["n"] > 1:
            raise LookupFailed("KEV: HTTP 503")
        return {"CVE-1": {"x": 1}}

    cache = cve.KevCache(ttl_seconds=0, fetch=fetch)
    assert cache.get("CVE-1") == {"x": 1}
    assert cache.get("CVE-1") == {"x": 1}  # refresh failed, cached copy used
    assert state["n"] == 2


def test_command_through_bolt(cfg, monkeypatch):
    """A /cve slash command dispatched through Bolt: acked at once, reply via respond()."""
    from slack_bolt import App, BoltRequest
    from slack_bolt.authorization import AuthorizeResult
    from slack_bolt.context.respond import Respond

    monkeypatch.setattr(botapp, "handle_cve", lambda text, env, kev, bcfg: (f"reply for {text}", "in_channel"))
    sent = []
    monkeypatch.setattr(Respond, "__call__", lambda self, **kw: sent.append(kw))
    def authorize(**kw):  # no auth.test call to Slack
        return AuthorizeResult(enterprise_id=None, team_id="T1", bot_token="xoxb-test",
                               bot_user_id="U0", bot_id="B0")

    app = App(authorize=authorize, signing_secret="x", process_before_response=True)
    botapp.build_app(cfg, {}, app=app, kev_cache=object())

    def command(text):
        body = {"command": "/cve", "text": text, "response_url": "https://hooks.slack.com/commands/x",
                "team_id": "T1", "user_id": "U1", "channel_id": "C1", "trigger_id": "1"}
        return app.dispatch(BoltRequest(body=body, mode="socket_mode"))

    resp = command("CVE-2026-1234")
    assert resp.status == 200
    assert sent == [{"text": "reply for CVE-2026-1234", "response_type": "in_channel",
                     "unfurl_links": False, "unfurl_media": False}]
    sent.clear()
    resp = command("hello")
    assert resp.status == 200 and "Usage" in resp.body and sent == []
