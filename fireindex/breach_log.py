"""The bot's own record of tracker entries, so the breach score has history.

The IronSights feed only lists the newest ~60 entries. In a busy spell that's
under a week, but the score needs the current window plus a run of earlier ones
to compare it with. The alerts job reads the feed every 15 minutes, so it keeps
what it sees here; the gauge and the roundup read the record plus the live feed.

Lives under "breach_log" in data/alerts_seen.json, so it is saved and committed
together with the alerts state:

    {"covered_from": "2026-12-18", "entries": {"<guid>": {"date": ..., "org": ...}}}

covered_from is the first date we know we have every entry for. Windows that
start before it would be undercounted, so the score doesn't use them.
"""
import json
from datetime import date, timedelta

from .config import ROOT

STATE = ROOT / "data" / "alerts_seen.json"
KEY = "breach_log"


def load(path=STATE):
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8")).get(KEY, {})


def merge(log, entries, bcfg):
    """Record plus the feed's entries (parsed by sources.breaches) -> new record.

    Entries already recorded are refreshed, as their status and size get updated.
    """
    from .sources.breaches import sensitive
    known = dict(log.get("entries", {}))
    covered = log.get("covered_from")
    if entries:
        # If nothing in the feed is familiar, entries may have come and gone unseen.
        # The feed's oldest day may itself be cut off, so full cover starts the day after.
        if not covered or not any(e["id"] in known for e in entries):
            covered = (min(e["date"] for e in entries) + timedelta(days=1)).isoformat()
        for e in entries:
            known[e["id"]] = {"date": e["date"].isoformat(), "org": e["org"], "status": e["status"],
                              "people": e["people"], "sensitive": sensitive(e, bcfg), "link": e["link"]}
        newest = max(date.fromisoformat(e["date"]) for e in known.values())
        cutoff = (newest - timedelta(days=bcfg.get("keep_days", 120))).isoformat()
        known = {k: e for k, e in known.items() if e["date"] >= cutoff}
        covered = max(covered, cutoff)
    return {"covered_from": covered, "entries": known} if covered else {}


def entries_of(log):
    """Record -> entries in the shape sources.breaches.parse returns."""
    return [{**e, "id": k, "date": date.fromisoformat(e["date"]), "description": "", "sector": ""}
            for k, e in log.get("entries", {}).items()]


def covered_from(log):
    return date.fromisoformat(log["covered_from"]) if log.get("covered_from") else None
