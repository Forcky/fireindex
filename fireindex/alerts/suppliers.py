"""Third-party supplier breaches: one alert per supplier, then a daily roll-up.

When a supplier such as a reviews platform is breached, IronSights adds a
tracker entry for every customer organisation that discloses it, e.g.
"Bonds (underwear and apparel, Yotpo third-party breach)". Posting each one
floods the channel, so for a source with `supplier_grouping` in config.yaml:

- The first time a supplier shows up, one alert is posted for the supplier,
  naming the organisation(s) affected so far.
- Organisations named after that are held back and posted together in one
  summary message a day, at or after `summary_hour` in schedule.timezone.
- A supplier with no new organisations for `forget_after_days` is forgotten,
  so a later, unrelated breach at the same supplier gets its own alert again.

State lives in the alerts state file under "suppliers" (one entry per
supplier) and "supplier_summary" (source -> local date the last roll-up went out).
"""
import re
from datetime import timedelta
from zoneinfo import ZoneInfo

PAREN = re.compile(r"\s*\(([^()]*)\)\s*$")
THIRD_PARTY = re.compile(r"^(.*?)\s*\bthird[- ]party\s+(?:breach|incident|compromise|attack)\b", re.I)
LEADING_NAME = re.compile(r"^((?:[A-Z0-9][\w&.'’-]*)(?:\s+[A-Z0-9][\w&.'’-]*)*)")


def supplier_of(org):
    """'Bonds (underwear and apparel, Yotpo third-party breach)' -> ('Yotpo', 'Bonds (underwear and apparel)').

    Returns (None, org) when the title doesn't name a third-party breach. When the
    clause is just "third-party breach", the supplier is the leading proper noun of
    the clause before it: "(Simpology home loan platform, third-party breach)".
    """
    m = PAREN.search(org or "")
    if not m:
        return None, org
    clauses = [c.strip() for c in m.group(1).split(",")]
    for i, clause in enumerate(clauses):
        tp = THIRD_PARTY.match(clause)
        if not tp:
            continue
        name, used = tp.group(1).strip(), {i}
        if not name and i > 0:
            lead = LEADING_NAME.match(clauses[i - 1])
            name = lead.group(1).strip() if lead else ""
            used.add(i - 1)
        name = re.sub(r"(?:'s|’s)$", "", name).strip()
        if not name:
            return None, org
        rest = [c for j, c in enumerate(clauses) if j not in used and c]
        base = org[:m.start()].rstrip()
        return name, (f"{base} ({', '.join(rest)})" if rest else base)
    return None, org


def _key(name):
    return re.sub(r"\s+", " ", name).strip().lower()


def _line(a, escape):
    m = a.meta or {}
    bits = [m.get("status", "").capitalize()]
    affected = m.get("affected", "")
    if affected and not re.match(r"\s*(not disclosed|unknown|undisclosed)", affected, re.I):
        bits.append(f"Affected: {affected}")
    bits = [b for b in bits if b]
    return f"• {escape(m.get('org') or a.title)}" + (f" _({escape(' · '.join(bits))})_" if bits else "")


class SupplierGrouper:
    """Splits one source's new alerts into what posts now and what waits for the roll-up."""

    def __init__(self, src, gcfg, cfg, state, now, escape):
        self.src, self.gcfg, self.state, self.escape = src, gcfg, state, escape
        tz = ZoneInfo(cfg.get("schedule", {}).get("timezone", "Australia/Hobart"))
        self.local = now.astimezone(tz)
        self.today = self.local.date().isoformat()
        self.suppliers = state.setdefault("suppliers", {})
        self.home = getattr(src, "home", "") or ""

    def active(self, key):
        s = self.suppliers.get(key)
        if not s:
            return False
        forget = int(self.gcfg.get("forget_after_days", 30))
        cutoff = (self.local.date() - timedelta(days=forget)).isoformat()
        return s["last"] >= cutoff

    def split(self, alerts):
        """-> (plain, units, held). plain: post as usual. units: (text, alerts, on_posted)
        supplier alerts to post now. held: alerts added to the roll-up (record as seen)."""
        plain, groups = [], {}
        for a in alerts:
            name = (a.meta or {}).get("supplier")
            if name:
                groups.setdefault(_key(name), (name, []))[1].append(a)
            else:
                plain.append(a)
        units, held = [], []
        for key, (name, items) in groups.items():
            if self.active(key):
                s = self.suppliers[key]
                for a in items:
                    s["pending"].append(self._pending(a))
                    s["orgs"] += 1
                s["last"] = self.today
                held.extend(items)
            else:
                units.append((self.first_alert(name, items), items, self._registrar(key, name, items)))
        return plain, units, held

    def _pending(self, a):
        m = a.meta or {}
        return {"org": m.get("org") or a.title, "status": m.get("status", ""),
                "affected": m.get("affected", "")}

    def _registrar(self, key, name, items):
        def register():
            self.suppliers[key] = {"name": name, "source": self.src.name, "first": self.today,
                                   "last": self.today, "orgs": len(items), "pending": []}
        return register

    def first_alert(self, name, items):
        esc = self.escape
        when = f"{int(self.gcfg.get('summary_hour', 16)):02d}:00"
        if len(items) == 1:
            a = items[0]
            head = f":link: *Third-party supplier breach: {esc(name)}*"
            note = (f"_Any other organisations named in this breach will be grouped into "
                    f"one daily summary (around {when})._")
            return "\n".join([head, a.text, note])
        lines = [f":link: *Third-party supplier breach: {esc(name)}* ({len(items)} organisations so far)"]
        lines.append(f"Organisations that say their customers' data was exposed through {esc(name)}:")
        lines += [_line(a, esc) for a in items]
        story = items[0].text.split("\n")
        if len(story) > 1:
            lines.append(story[1])
        if self.home:
            lines.append(f"<{self.home}|More on IronSights>")
        lines.append(f"_More organisations named in this breach will be grouped into one daily summary "
                     f"(around {when})._")
        return "\n".join(lines)

    def summary_due(self):
        hour = int(self.gcfg.get("summary_hour", 16))
        done = self.state.setdefault("supplier_summary", {}).get(self.src.name)
        return (self.local.hour >= hour and done != self.local.date().isoformat()
                and any(s["pending"] for s in self._mine()))

    def _mine(self):
        return [s for s in self.suppliers.values() if s.get("source") == self.src.name]

    def summary(self):
        """-> (text, on_posted) for today's roll-up of held organisations."""
        esc = self.escape
        mine = sorted((s for s in self._mine() if s["pending"]), key=lambda s: -len(s["pending"]))
        total = sum(len(s["pending"]) for s in mine)
        noun = "organisation" if total == 1 else "organisations"
        lines = [f":link: *Third-party supplier breaches: {total} more {noun} named today*"]
        for s in mine:
            name = f"<{self.home}|{esc(s['name'])}>" if self.home else esc(s["name"])
            lines.append(f"*{name}* ({s['orgs']} organisations so far)")
            for p in sorted(s["pending"], key=lambda p: p["org"].lower()):
                lines.append(_line(_Held(p), esc))

        def posted():
            for s in mine:
                s["pending"] = []
            self.state["supplier_summary"][self.src.name] = self.local.date().isoformat()
        return "\n".join(lines), posted


class _Held:
    """Pending entry shaped like an Alert for _line()."""

    def __init__(self, p):
        self.title = p["org"]
        self.meta = p


def prune(state, today, keep_days):
    """Drop suppliers quiet for keep_days that have nothing waiting to post."""
    cutoff = (today - timedelta(days=keep_days)).isoformat()
    sup = state.get("suppliers")
    if sup:
        state["suppliers"] = {k: s for k, s in sup.items() if s["pending"] or s["last"] >= cutoff}
