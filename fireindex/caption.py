"""Build the Slack caption (mrkdwn)."""
from datetime import date

SHORT = {"kev": "KEV", "ransomware": "ransomware.live", "breaches": "breach tracker", "acsc": "ACSC", "nvd": "NVD"}
SOURCE_URL = {
    "kev": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    "ransomware": "https://www.ransomware.live",
    "breaches": "https://ironsights.com.au/australian-data-breach-tracker",
    "acsc": "https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories",
    "nvd": "https://nvd.nist.gov/vuln/search",
}
CVE_URL = "https://nvd.nist.gov/vuln/detail/{}"
LABEL = {
    "kev": "Exploited in the wild",
    "ransomware": "Ransomware tempo",
    "breaches": "Aussie breaches",
    "acsc": "Local alarm",
    "nvd": "Critical CVEs",
}


def esc(text):
    """Escape Slack mrkdwn control characters."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _names(items, n, fmt=lambda it: esc(it.title)):
    shown = [fmt(it) for it in items[:n]]
    if len(items) > n:
        shown.append("…")
    return ", ".join(shown)


def _label(name):
    """Signal name linked to where its data comes from."""
    return f"<{SOURCE_URL[name]}|{LABEL[name]}>"


def _cve_link(item):
    """'CVE-2026-1234 Fortinet FortiOS' with the CVE ID linked to its NVD page."""
    cve, _, rest = item.title.partition(" ")
    if not cve.startswith("CVE-"):
        return esc(item.title)
    return f"<{CVE_URL.format(cve)}|{cve}>" + (f" {esc(rest)}" if rest else "")


def _people(n):
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M".replace(".0M", "M")
    if n >= 1_000:
        return f"{n // 1_000}K"
    return str(n)


def _plural(n, one, many=None):
    return f"{n} {one if n == 1 else (many or one + 's')}"


def build(final, results, scores, cfg):
    """final: FinalScore; results: {name: SourceResult|None}; scores: {name: float|None}."""
    n = cfg["caption"]["max_items"]
    head = f"*How on fire is the world? {final.score:.1f}/10: {final.band}*"
    hidden = set(cfg.get("failures", {}).get("optional", []))  # expected to fail often; don't nag
    shown = [u for u in final.unavailable if u not in hidden]
    if shown:
        head += " (" + ", ".join(f"{SHORT[u]} unavailable" for u in shown) + ")"
    lines = [head]

    for name in ("kev", "ransomware", "breaches", "acsc", "nvd"):
        r, s = results.get(name), scores.get(name)
        if r is None or s is None:
            if name not in hidden:
                lines.append(f"• {_label(name)}: unavailable")
            continue
        prefix = f"• {_label(name)} {s:.1f}/10 · "
        if name == "kev":
            adds = r.extra.get("adds", 0)
            body = _plural(adds, "KEV add")
            linked = r.extra.get("ransomware_linked", 0)
            if linked:
                body += f", {linked} ransomware-linked"
            if r.items:
                body += f" ({_names(r.items, n, _cve_link)})"
        elif name == "ransomware":
            body = _plural(r.extra.get("posts", 0), "victim post")
            body += f" ({r.extra.get('home', 0)} {r.extra.get('home_country', 'AU')})"
        elif name == "breaches":
            body = _plural(r.extra.get("breaches", 0), "breach", "breaches") + " reported"
            if r.extra.get("people"):
                body += f", {_people(r.extra['people'])} people"
            if r.items:
                body += f" ({_names(r.items, n)})"
        elif name == "acsc":
            if not r.items:
                body = "no ACSC alerts or advisories"
            else:
                kinds = {it.kind for it in r.items}
                if kinds == {"alert"}:
                    noun = _plural(len(r.items), "ACSC alert")
                elif kinds == {"advisory"}:
                    noun = _plural(len(r.items), "ACSC advisory", "ACSC advisories")
                else:
                    noun = f"{len(r.items)} ACSC alerts and advisories"
                link = lambda it: f"<{it.link}|{esc(it.title)}>" if it.link else esc(it.title)
                body = f"{noun}: {_names(r.items, n, link)}"
        else:
            body = f"{int(r.raw)} published"
            if r.extra.get("lag_days"):
                end = date.fromisoformat(r.extra["window_end"])
                body += f" in the window to {end.day} {end:%b} (NVD rating lag)"
        if final.floor_applied and name == "acsc":
            body += " (critical alert floor applied)"
        lines.append(prefix + body)
    return "\n".join(lines)
