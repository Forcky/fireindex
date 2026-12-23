# Fire Index (new name coming soon)

A Slack bot for a blue team. It watches public threat feeds and posts what matters to the
team's channels: a daily "how on fire is the world" gauge, breach and ransomware alerts,
new exploited vulnerabilities and government advisories, slash commands for looking up a
CVE or an indicator, and a Friday roundup.

> **Pending a new name.** This started as a single "how on fire is the world" gauge, which is
> where the Fire Index name and the repo name come from. It does a lot more now, so the team
> is picking a new name. Expect the bot, the Slack app and this repo to be renamed.

![Sample gauge](docs/sample.png)

## What it does

| Feature | What gets posted | When | Runs on |
|---|---|---|---|
| [Daily gauge](#daily-gauge) | A 0 to 10 cyber threat score with a gauge image and the top items behind it | 7:30am Hobart, weekdays | GitHub Actions |
| [Breach alerts](#breach-alerts) | Each new Australian data breach | Checked every 15 minutes | GitHub Actions |
| [Ransomware claims](#ransomware-claims-against-australian-organisations) | Each new leak-site claim against an Australian organisation | Checked every 15 minutes | GitHub Actions |
| [Advisories](#advisories-cisa-kev-and-acsc) | New CISA KEV entries and ASD's ACSC alerts and advisories | Checked every 15 minutes | GitHub Actions (ACSC from an Australian IP) |
| [`/cve`](#slash-commands-cve-and-ioc) | Score, exploit status, EPSS and a plain-English summary for a CVE | On demand | Always-on listener (Docker) |
| [`/ioc`](#slash-commands-cve-and-ioc) | A verdict on an IP, domain, URL or file hash | On demand | Always-on listener (Docker) |
| [Weekly roundup](#weekly-roundup) | The week's gauge trend, top breaches, KEV adds and one notable read | Fridays about 3pm Hobart | GitHub Actions |
| [Vendor advisories](#vendor-advisories-and-research) | Microsoft Patch Tuesday, Palo Alto, Fortinet, F5 and Citrix advisories, plus vendor research blogs | Checked every 15 minutes | GitHub Actions |

Everything uses free or community data sources. The scheduled jobs need no server; only the
slash commands need an always-on box, because Slack expects an answer within 3 seconds.

## Daily gauge

Posts a 0 to 10 cyber threat gauge to Slack at 7:30am Hobart time, Monday to Friday.

Five public signals, weighted (all numbers live in [`config.yaml`](config.yaml)):

| Signal | Source | Weight |
|---|---|---|
| Exploited in the wild: KEV entries added, +1 each if linked to ransomware | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | 30% |
| Ransomware tempo: leak-site victim posts, Australian victims count double | [ransomware.live](https://www.ransomware.live) PRO API | 20% |
| Aussie breaches: Australian data breaches, weighted by people affected and data sensitivity | [IronSights breach tracker](https://ironsights.com.au/australian-data-breach-tracker) RSS | 20% |
| Local alarm: alerts and advisories | [ASD's ACSC](https://www.cyber.gov.au) RSS | 15% |
| Critical CVE volume: CRITICAL CVEs (CVSS v3.x or v4.0) published | [NVD](https://nvd.nist.gov) CVE API 2.0 | 15% |

- **Window:** the 14 days before the run (`window` in `config.yaml`; set it back to 24/72 hours for a daily view).
- **Normalising:** KEV, ransomware and NVD are each scored against their own 90 days of
  same-length rolling windows, rebuilt from source history every run. 0 maps to 0, the
  median to 3.5, the 90th percentile to 7, and median + 2 × (p90 − median) or more to 10.
- **Aussie breaches:** each breach scores 1 to 6 points by people affected (parsed from the
  tracker's "Affected" text; "Not disclosed" scores 1.5), doubled if sensitive data is involved
  (ID documents, Medicare, health, card or bank details…), and cut by a quarter while it's
  only an attacker's claim. The fortnight's total is normalised like the others, against the
  baseline windows the bot's history covers. The feed only lists the newest 60 or so entries,
  so the alerts job keeps its own record of them (`breach_log` in `data/alerts_seen.json`);
  until that covers four weeks, the signal shows as unavailable. A single breach of 5 million people or more sets
  the signal to 10.
- **NVD:** NVD's own analysts now score only a few percent of new CVEs, and the API's severity
  filter only sees those. So the bot fetches every CVE in the range and rates each one itself:
  NVD's score where it exists, otherwise the vendor's (CNA) score. New CVEs take a few days to
  get any score, so the NVD windows are shifted back 7 days (`nvd.lag_days`).
- **ACSC:** 3 points per alert or advisory, capped at 6. A title starting "CRITICAL ALERT"
  sets the signal to 10 and puts a floor of 7.0 under the final score.
- **Bands:** Calm (0–3), Smouldering (3–5), Running hot (5–7), On fire (7–9), Dumpster fire (9–10).
- **Failures:** if one source fails, its weight is spread across the rest and the caption
  says so. If two or more fail, nothing is posted and the run fails (GitHub emails the owner).
- **ACSC is optional:** cyber.gov.au blocks GitHub Actions runners, so on GitHub the Local
  alarm signal is usually missing. It doesn't count towards the failure limit and isn't
  flagged in the caption; its weight goes to the other signals. It works when the job runs
  from an Australian IP (e.g. locally).
- **History:** after each post the workflow appends a row to [`data/history.csv`](data/history.csv) and commits it.

```bash
python -m fireindex.main --dry-run --force      # writes out/gauge.png, out/caption.txt, out/summary.json
python -m fireindex.main --dry-run --date 2026-12-14   # pretend it's 07:30 Hobart that day
```

## Alerts

One job, [`alerts.yml`](.github/workflows/alerts.yml), checks a set of feeds every 15 minutes
and posts each new item to Slack as its own message. Every source works the same way:

- **Once only:** posted items are recorded in [`data/alerts_seen.json`](data/alerts_seen.json),
  which the job commits when it changes. A later change to an item (say a breach going from
  claimed to confirmed) isn't posted again.
- **No flood on day one:** the first run of a new source records everything already in its
  feed without posting. Newly seen items older than 7 days aren't posted either.
- **Channels:** each source posts to the channel named by its `channel_env` in `config.yaml`,
  falling back to the gauge's `SLACK_CHANNEL_ID`.
- **Failures:** a feed that's down is skipped. After 8 failed runs in a row (about 2 hours)
  the job fails, so GitHub emails the owner. Sources marked `optional` never fail the job.
- **More sources:** add an entry under `alerts.sources` in `config.yaml`. Any RSS or Atom
  feed works with `type: rss`; a source that needs its own formatting gets a class in
  [`fireindex/alerts/sources.py`](fireindex/alerts/sources.py).
- **Testing:** run the workflow by hand with `loop` off. `dry_run` (on by default) shows what
  would be posted; `post_latest: 1` posts the newest item again.

```bash
python -m fireindex.alerts.main --dry-run
```

### Breach alerts

Each new Australian data breach on the [IronSights breach tracker](https://ironsights.com.au/australian-data-breach-tracker):
organisation, status (confirmed, investigating, claimed), a short summary, sector, people
affected and who reported it. Posts to `SLACK_ALERTS_CHANNEL_ID` if set.

Third-party supplier breaches are grouped. When the tracker files a victim as a supplier's
breach (for example "Bonds (…, Yotpo third-party breach)"), the first one posts a single
alert for the supplier. Organisations named after that are held and posted together in
one summary a day, at or after 16:00 Hobart. A supplier with no new victims for 30 days is
forgotten, so a later breach there alerts afresh. Settings: `supplier_grouping` under
`au_breaches` in `config.yaml`.

### Ransomware claims against Australian organisations

Each new [ransomware.live](https://www.ransomware.live) leak-site victim listed with country AU,
posted to the breach alerts channel. These claims often show up before a breach is public.
Each post names the victim, the gang, the sector and website where given, and when it was
listed, says the claim is unverified, and credits "Source: Ransomware.live" as their terms
require. It uses the same PRO API key as the gauge and only tracks claims from the last 30
days. Change `country` in `config.yaml` to follow another country.

### Advisories: CISA KEV and ACSC

An opt-in advisories channel:

- **CISA KEV:** each CVE added to the [Known Exploited Vulnerabilities catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
  with the product, CISA's description, a ransomware-use flag, the US federal fix-by date and
  a link to NVD. Only entries added in the last 30 days are tracked.
- **ASD's ACSC:** each new alert or advisory from cyber.gov.au (both RSS feeds, de-duplicated
  by link). Titles starting "CRITICAL ALERT" get a siren.
- **Opt-in:** both post to `SLACK_ADVISORIES_CHANNEL_ID` and stay off until that secret is set.
  Create the channel, `/invite` the bot, then add the secret.
- **ACSC and GitHub:** cyber.gov.au blocks GitHub Actions runners, so ACSC is `optional`. To
  post ACSC items, run the job from an Australian IP with `--only acsc` (and its own `--state`
  file), then set the repo variable `ALERTS_SKIP` to `acsc` so GitHub stops trying.

### Vendor advisories and research

Also in the advisories channel, from each vendor's free public source:

| Source | Feed | What posts |
|---|---|---|
| `microsoft` | MSRC CVRF API | One Patch Tuesday summary (counts, plus the exploited, publicly disclosed and critical CVEs), and a post for any exploited CVE Microsoft adds out of band later that month |
| `paloalto` | [security.paloaltonetworks.com](https://security.paloaltonetworks.com/) RSS | Advisories rated medium or above |
| `fortinet` | [FortiGuard PSIRT](https://fortiguard.fortinet.com/psirt) RSS | Advisories with CVSS 4.0 or above |
| `f5` | MyF5 security advisory RSS | Advisories naming F5 products (BIG-IP, NGINX, F5OS…); third-party library notices are skipped |
| `citrix` | NVD, CVEs filed by Citrix / Cloud Software Group | One post per CTX bulletin (Citrix's own RSS feed stopped working in 2024) |
| `ms_threat_intel`, `unit42`, `fortiguard_labs`, `f5_labs` | Vendor research blogs | Each new post |

- **Patch days:** when a vendor publishes more than a few advisories at once (`digest_over`),
  they arrive as one message listing them, most severe first.
- **Research blogs** go to `SLACK_RESEARCH_CHANNEL_ID` if that secret is set, otherwise the advisories channel.
- **Tuning:** `min_severity`, `include` / `exclude` (title regexes) and `digest_over` work on any source.

## Slash commands: `/cve` and `/ioc`

A small always-on listener answers slash commands. It uses
[Socket Mode](https://api.slack.com/apis/socket-mode): the bot opens an outbound connection
to Slack, so it needs no public URL, open port or certificate and can run on any always-on
box (a home server, a small VM).

- **`/cve CVE-2026-1234`** replies in the channel with the CVSS score (NVD's own rating, else
  the vendor's), whether it's in CISA KEV (and linked to ransomware), the
  [EPSS](https://www.first.org/epss/) chance of exploitation in the next 30 days, whether NVD
  links a public exploit, a plain-English line built from the CVSS vector and weakness type,
  and NVD's description. Set `bot.cve_response: ephemeral` to make replies private.
- **`/ioc <indicator>`** checks an IP, domain, URL or MD5/SHA-1/SHA-256 hash against
  [AbuseIPDB](https://www.abuseipdb.com) (IPs), [VirusTotal](https://www.virustotal.com) and
  [URLhaus](https://urlhaus.abuse.ch), and gives a verdict (malicious, suspicious, no hits)
  with each source's detail. Defanged input (`1.2.3[.]4`, `hxxps://`) is fine, and replies
  always show the indicator defanged. Replies go only to the person who asked, since they may
  be working an incident; `/ioc share <indicator>` posts to the channel. Private and reserved
  IPs are refused. Answers are cached for an hour, and VirusTotal's free limits (4 a minute,
  500 a day) are enforced locally.

### Running the listener

```bash
# Docker (recommended): secrets from the environment or a .env file next to compose.yaml
SLACK_BOT_TOKEN=xoxb-... SLACK_APP_TOKEN=xapp-... NVD_API_KEY=... docker compose up -d --build

# or straight from a checkout
pip install -r requirements-bot.txt
python -m fireindex.bot
```

| Variable | What it's for |
|---|---|
| `SLACK_BOT_TOKEN` | Same bot token as the scheduled jobs |
| `SLACK_APP_TOKEN` | App-level token (`xapp-…`) with `connections:write`, from **Basic Information → App-Level Tokens** |
| `NVD_API_KEY` | Optional, but raises NVD's rate limit |
| `ABUSEIPDB_API_KEY` | `/ioc`: free key from [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api) |
| `VIRUSTOTAL_API_KEY` | `/ioc`: free community key from your VirusTotal profile (not for commercial use) |
| `ABUSECH_AUTH_KEY` | `/ioc`: free key from [auth.abuse.ch](https://auth.abuse.ch/) (URLhaus) |

Each `/ioc` key is optional: a source without a key is left out of the reply.

## Weekly roundup

[`roundup.yml`](.github/workflows/roundup.yml) posts one message to the gauge channel every
Friday at about 3pm Hobart time, covering the last 7 days:

1. **Gauge trend:** each day's score, the weekly average and the change on last week.
2. **Top breaches:** the three biggest breaches on the IronSights tracker, ranked by the gauge's impact points.
3. **New on CISA KEV:** how many were added, how many are linked to ransomware, and the first five.
4. **One notable read:** put a link (and an optional note after `|`) in
   [`data/notable_read.txt`](data/notable_read.txt) during the week, or pass `read_url` when
   running it by hand. Otherwise the bot picks from the feeds under `roundup.reads` in
   `config.yaml`, preferring stories that mention Australia, then this week's breached
   organisations and KEV vendors.

It posts once per week (`data/roundup_history.csv`) and clears `notable_read.txt` after
posting. Set `SLACK_ROUNDUP_CHANNEL_ID` to send it somewhere else. A manual run is a dry run
by default.

```bash
python -m fireindex.roundup --dry-run --force
```

## Scheduling

GitHub's cron often delays or skips runs on free runners, so the alerts job keeps itself
going instead ([`scripts/alerts_loop.sh`](scripts/alerts_loop.sh)). One run checks every 15
minutes for about 5h40m, then starts the next run. While it runs, it also starts the daily
gauge if today hasn't been posted (as a normal scheduled-style run, so the 7 to 9am weekday
window and once-a-day checks still apply). The crons in the workflows only restart the chain
if it ever breaks. To start it by hand, run **Alerts** with `loop` ticked.

- [`daily.yml`](.github/workflows/daily.yml) also has its own crons at 20:30 and 21:30 UTC,
  Sunday to Thursday (Hobart is UTC+10 or UTC+11, so one of those is 7:30am local). The
  script only posts between 7:00 and 8:59 Hobart on a weekday, and only once a day.
- Run any job by hand from the **Actions** tab. Manual runs are dry runs by default, and the
  gauge run uploads its PNG and caption as a workflow artifact.
- [`tests.yml`](.github/workflows/tests.yml) runs the tests on every push.
- GitHub disables scheduled workflows in public repos after 60 days with no repository
  activity. The state commits normally keep it alive, but if posts stop, open the workflow
  in **Actions**, click **Enable workflow** on the banner, and do a manual run to check it.

## Setup

### Slack app

1. Create an app at [api.slack.com/apps](https://api.slack.com/apps) (from scratch).
2. Under **OAuth & Permissions**, add the `chat:write`, `files:write` and `commands` bot
   scopes, then install it to the workspace. On Business+ plans a workspace admin may need to
   approve it.
3. For the slash commands: turn on **Settings → Socket Mode** (this creates the app-level
   token), then under **Slash Commands** add `/cve` with the usage hint `CVE-2026-1234` and
   `/ioc` with the hint `1.2.3.4, domain, URL or hash`. No request URL is needed in Socket
   Mode. Reinstall the app after adding scopes.
4. In each channel the bot posts to, run `/invite @<app name>`.

### GitHub secrets

Add these under **Settings → Secrets and variables → Actions**:

| Name | Where to get it |
|---|---|
| `SLACK_BOT_TOKEN` | Slack app → OAuth & Permissions → Bot User OAuth Token (`xoxb-…`) |
| `SLACK_CHANNEL_ID` | Channel details in Slack (starts with `C`). The gauge's channel, and the default for everything else |
| `RANSOMWARE_LIVE_API_KEY` | [my.ransomware.live](https://my.ransomware.live) |
| `NVD_API_KEY` | [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key) |
| `SLACK_ALERTS_CHANNEL_ID` | Optional: channel for breach and ransomware alerts |
| `SLACK_ADVISORIES_CHANNEL_ID` | Optional: opt-in channel for CISA KEV, ACSC and vendor advisory posts (unset = off) |
| `SLACK_RESEARCH_CHANNEL_ID` | Optional: channel for vendor research blog posts (defaults to the advisories channel) |
| `SLACK_ROUNDUP_CHANNEL_ID` | Optional: channel for the weekly roundup |

The listener's own variables are under [Running the listener](#running-the-listener).

### Running it locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q

export RANSOMWARE_LIVE_API_KEY=... NVD_API_KEY=...
python -m fireindex.main --dry-run --force
python -m fireindex.alerts.main --dry-run
python -m fireindex.roundup --dry-run --force
```

## Layout

```
.github/workflows/      daily.yml (gauge), alerts.yml (alerts loop), roundup.yml (Friday), tests.yml (CI)
fireindex/sources/      kev, ransomware, breaches, acsc, nvd: raw value + baseline series + top items
fireindex/breach_log.py  the bot's own record of tracker entries
fireindex/scoring.py    normalisation, weights, floor, bands
fireindex/gauge.py      gauge renderer
fireindex/caption.py    Slack caption
fireindex/slack.py      files_upload_v2
fireindex/main.py       gauge CLI: --dry-run, --date, --force
fireindex/alerts/       alerts job and its sources (breaches, AU ransomware, KEV, ACSC, vendors.py)
fireindex/bot/          slash commands over Socket Mode (python -m fireindex.bot; Dockerfile, compose.yaml)
fireindex/roundup.py    weekly roundup
scripts/alerts_loop.sh  self-restarting alerts loop
config.yaml             every tunable number
data/                   history.csv, alerts_seen.json, roundup state, notable_read.txt
assets/fonts/           Inter (SIL Open Font License, see OFL.txt)
tests/                  unit tests and saved sample responses
```

Data sources: Ransomware.live, IronSights, NVD, CISA, ASD's ACSC, FIRST EPSS, AbuseIPDB,
VirusTotal, abuse.ch URLhaus, and Microsoft, Palo Alto Networks, Fortinet, F5 and Citrix's
public advisory feeds and blogs.
