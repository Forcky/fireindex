"""/ioc: classifying indicators, each source's summary, verdicts and limits. No live calls."""
import pytest

from fireindex.bot import app as botapp
from fireindex.bot import ioc
from fireindex.bot.http import LookupFailed

BCFG = {"timeout_seconds": 5, "ioc_response": "ephemeral"}
KEYS = {"ABUSEIPDB_API_KEY": "a", "VIRUSTOTAL_API_KEY": "v", "ABUSECH_AUTH_KEY": "u"}


@pytest.mark.parametrize("text,kind,value,label", [
    ("8.8.8.8", "ip", "8.8.8.8", "IPv4"),
    ("8.8.8[.]8", "ip", "8.8.8.8", "IPv4"),
    ("2606:4700:4700::1111", "ip", "2606:4700:4700::1111", "IPv6"),
    ("Evil-Example[.]com", "domain", "evil-example.com", "domain"),
    ("hxxps://evil.example[.]com/a?b=1", "url", "https://evil.example.com/a?b=1", "URL"),
    ("hxxp[:]//evil.example.com/x", "url", "http://evil.example.com/x", "URL"),
    ("44D88612FEA8A8F36DE82E1278ABB02F", "hash", "44d88612fea8a8f36de82e1278abb02f", "MD5"),
    ("3395856ce81f2b7382dee72602f798b642f14140", "hash", "3395856ce81f2b7382dee72602f798b642f14140", "SHA-1"),
    ("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "hash",
     "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "SHA-256"),
])
def test_classify(text, kind, value, label):
    ind = ioc.classify(text)
    assert (ind.kind, ind.value, ind.label) == (kind, value, label)


def test_empty_file_hashes_are_explained():
    for h in ("d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
              "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"):
        with pytest.raises(ioc.NotAnIndicator, match="empty"):
            ioc.classify(h)


@pytest.mark.parametrize("text", ["10.0.0.1", "127.0.0.1", "192.168.1.1", "::1", "hello", "a b", "",
                                  "1234", "not_a_domain", "ftp://x.example.com"])
def test_classify_rejects(text):
    with pytest.raises(ioc.NotAnIndicator):
        ioc.classify(text)


def test_defang():
    assert ioc.classify("8.8.8.8").defanged == "8[.]8[.]8[.]8"
    assert ioc.classify("https://evil.example.com/x").defanged == "hxxps://evil[.]example[.]com/x"
    assert ioc.classify("2606:4700::1111").defanged == "2606[:]4700[:][:]1111"


def fake_get_factory(responses, calls):
    def fake_get(url, params=None, headers=None, timeout=10, name="", method="GET", data=None):
        calls.append({"name": name, "url": url, "params": params, "headers": headers, "method": method, "data": data})
        r = responses[name]
        if isinstance(r, Exception):
            raise r
        return r
    return fake_get


ABUSE = {"data": {"ipAddress": "203.0.113.9", "abuseConfidenceScore": 100, "totalReports": 1520,
                  "numDistinctUsers": 310, "isp": "Example Hosting", "usageType": "Data Center/Web Hosting/Transit",
                  "countryCode": "NL", "isTor": False}}
VT = {"data": {"attributes": {"last_analysis_stats": {"malicious": 12, "suspicious": 2, "harmless": 60,
                                                      "undetected": 20}, "as_owner": "EXAMPLE-AS"}}}
URLHAUS_HOST = {"query_status": "ok", "url_count": "3", "urlhaus_reference": "https://urlhaus.abuse.ch/host/x/",
                "urls": [{"url_status": "online"}, {"url_status": "offline"}, {"url_status": "offline"}]}


def test_ip_lookup_all_sources(monkeypatch):
    calls = []
    monkeypatch.setattr(ioc, "get_json", fake_get_factory(
        {"AbuseIPDB": ABUSE, "VirusTotal": VT, "URLhaus": URLHAUS_HOST}, calls))
    ind = ioc.Indicator("ip", "203.0.113.9", "IPv4")  # documentation range: built directly
    report = ioc.lookup(ind, KEYS, BCFG)
    assert [c["name"] for c in calls] == ["AbuseIPDB", "VirusTotal", "URLhaus"]
    assert calls[0]["headers"] == {"Key": "a"} and calls[0]["params"]["ipAddress"] == "203.0.113.9"
    assert calls[1]["url"].endswith("/ip_addresses/203.0.113.9") and calls[1]["headers"] == {"x-apikey": "v"}
    assert calls[2]["method"] == "POST" and calls[2]["data"] == {"host": "203.0.113.9"}
    assert calls[2]["headers"] == {"Auth-Key": "u"}
    assert report.verdict == 2
    text = ioc.format_reply(report)
    lines = text.split("\n")
    assert lines[0] == "*IOC lookup:* `203[.]0[.]113[.]9` (IPv4)"
    assert lines[1].startswith(":red_circle: *Malicious*")
    assert lines[2] == ("• <https://www.abuseipdb.com/check/203.0.113.9|AbuseIPDB>: confidence of abuse 100%, "
                        "1520 reports from 310 users in 90 days, Example Hosting · Data Center/Web Hosting/Transit · NL")
    assert lines[3] == ("• <https://www.virustotal.com/gui/ip-address/203.0.113.9|VirusTotal>: 12/94 engines flag "
                        "it as malicious, 2 suspicious, EXAMPLE-AS")
    assert lines[4] == "• <https://urlhaus.abuse.ch/host/x/|URLhaus>: listed: 3 malware URLs on this host, 1 still online"


def test_domain_skips_abuseipdb_and_clean_verdict(monkeypatch):
    calls = []
    clean_vt = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70, "undetected": 20}}}}
    monkeypatch.setattr(ioc, "get_json", fake_get_factory(
        {"VirusTotal": clean_vt, "URLhaus": {"query_status": "no_results"}}, calls))
    report = ioc.lookup(ioc.classify("example.com"), KEYS, BCFG)
    assert [c["name"] for c in calls] == ["VirusTotal", "URLhaus"]
    assert report.verdict == 0
    assert ":large_green_circle: *No hits*" in ioc.format_reply(report)


def test_url_and_hash_paths(monkeypatch):
    calls = []
    monkeypatch.setattr(ioc, "get_json", fake_get_factory(
        {"VirusTotal": None, "URLhaus": {"query_status": "ok", "threat": "malware_download", "url_status": "online",
                                         "tags": ["elf", "mirai"], "urlhaus_reference": "https://urlhaus/x"}}, calls))
    report = ioc.lookup(ioc.classify("http://evil.example.com/x"), KEYS, BCFG)
    assert calls[0]["url"].endswith("/urls/aHR0cDovL2V2aWwuZXhhbXBsZS5jb20veA")
    assert calls[1]["data"] == {"url": "http://evil.example.com/x"}
    assert report.findings[0].summary == "not seen before"
    assert report.findings[1].summary == "listed as malware_download (online), tags elf, mirai"
    calls.clear()
    ioc.lookup(ioc.classify("44d88612fea8a8f36de82e1278abb02f"), KEYS, BCFG)
    assert calls[1]["data"] == {"md5_hash": "44d88612fea8a8f36de82e1278abb02f"}
    calls.clear()
    ioc.lookup(ioc.classify("3395856ce81f2b7382dee72602f798b642f14140"), KEYS, BCFG)
    assert [c["name"] for c in calls] == ["VirusTotal"]  # URLhaus has no SHA-1


def test_missing_keys_and_failures(monkeypatch):
    calls = []
    monkeypatch.setattr(ioc, "get_json", fake_get_factory({"VirusTotal": LookupFailed("VirusTotal: HTTP 500")}, calls))
    report = ioc.lookup(ioc.classify("example.com"), {"VIRUSTOTAL_API_KEY": "v"}, BCFG)
    assert report.verdict == -1
    assert "every source failed" in ioc.format_reply(report)
    empty = ioc.lookup(ioc.classify("example.com"), {}, BCFG)
    assert "No lookup sources are configured" in ioc.format_reply(empty)


def test_limiter():
    now = [0.0]
    lim = ioc.Limiter(per_minute=2, per_day=3, clock=lambda: now[0])
    lim.take(); lim.take()
    with pytest.raises(ioc.RateLimited):
        lim.take()
    now[0] = 61
    lim.take()
    now[0] = 200
    with pytest.raises(ioc.RateLimited, match="daily"):
        lim.take()


def test_rate_limited_vt_says_so(monkeypatch):
    calls = []
    monkeypatch.setattr(ioc, "get_json", fake_get_factory({"URLhaus": {"query_status": "no_results"}}, calls))
    lim = ioc.Limiter(per_minute=0, per_day=10)
    report = ioc.lookup(ioc.classify("example.com"), KEYS, BCFG, lim)
    assert "try again shortly" in report.findings[0].summary


def test_handle_ioc_share_cache_and_usage(monkeypatch):
    n = {"calls": 0}

    def fake_lookup(ind, env, bcfg, lim=None):
        n["calls"] += 1
        return ioc.Report(ind, [ioc.Finding("VirusTotal", 0, "0/90 engines flag it as malicious")])

    monkeypatch.setattr(ioc, "lookup", fake_lookup)
    cache = ioc.Cache(3600)
    reply, kind = botapp.handle_ioc("example[.]com", KEYS, BCFG, cache=cache)
    assert kind == "ephemeral" and "`example[.]com`" in reply
    reply, kind = botapp.handle_ioc("share example.com", KEYS, BCFG, cache=cache)
    assert kind == "in_channel" and n["calls"] == 1  # second answer came from the cache
    reply, kind = botapp.handle_ioc("10.1.2.3", KEYS, BCFG, cache=cache)
    assert kind == "ephemeral" and "private or reserved" in reply
    reply, kind = botapp.handle_ioc("share", KEYS, BCFG)
    assert reply.startswith("Usage")
