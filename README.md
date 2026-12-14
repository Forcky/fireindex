# How on fire is the world?

A small Python job that posts a daily 0 to 10 cyber threat gauge to Slack at
7:30am Hobart time, Monday to Friday. It runs on GitHub Actions.

![Sample gauge](docs/sample.png)

## The score

Five public cyber threat signals, weighted (all numbers live in [`config.yaml`](config.yaml)):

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
  baseline windows the feed's history covers. A single breach of 5 million people or more sets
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

Source: Ransomware.live. Australian breach list from IronSights. CVE data from the NVD. KEV data from CISA. Alerts and advisories from ASD's ACSC.

## Breach alerts

A second job, [`alerts.yml`](.github/workflows/alerts.yml), checks every 15 minutes for new
Australian data breaches on the [IronSights breach tracker](https://ironsights.com.au/australian-data-breach-tracker)
and posts each new one to Slack as its own message: organisation, status (confirmed,
investigating, claimed), a short summary, sector, people affected and who reported it.

- **Once only:** posted items are recorded in [`data/alerts_seen.json`](data/alerts_seen.json),
  which the job commits when it changes. A later status change on the tracker (claimed to
  confirmed) isn't posted again.
- **First run:** everything already in the feed is recorded without posting, so the channel
  isn't flooded with old breaches. Newly seen items older than 7 days aren't posted either.
- **Channel:** `SLACK_ALERTS_CHANNEL_ID` if that secret is set, otherwise the gauge's `SLACK_CHANNEL_ID`.
- **Failures:** a feed that's down is skipped. After 8 failed runs in a row (about 2 hours)
  the job fails, so GitHub emails the owner.
- **Testing:** run the workflow by hand. `dry_run` (on by default) shows what would be posted;
  `post_latest: 1` posts the newest breach again.
- **More sources:** add an entry under `alerts.sources` in `config.yaml`. Any RSS or Atom
  feed works with `type: rss`; a source that needs its own formatting gets a class in
  [`fireindex/alerts/sources.py`](fireindex/alerts/sources.py).

```bash
python -m fireindex.alerts.main --dry-run
```

### Ransomware claims against Australian organisations

The `au_ransomware` source posts each new [ransomware.live](https://www.ransomware.live) leak-site victim
listed with country AU to the breach alerts channel. These claims often show up before a breach is
public. Each post names the victim, the gang, the sector and website where given, and when it was listed,
says the claim is unverified, and credits "Source: Ransomware.live" as their terms require. It uses the
same PRO API key as the gauge (`RANSOMWARE_LIVE_API_KEY`) and only tracks claims listed in the last
30 days. Change `country` in `config.yaml` to follow another country.

### Advisories channel: CISA KEV and ACSC

The same job can post to a separate, opt-in advisories channel:

- **CISA KEV** (`kev`): each CVE added to the [Known Exploited Vulnerabilities catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
  with the product, CISA's description, a ransomware-use flag, the US federal fix-by date and a link to NVD.
  Only entries added in the last 30 days are tracked (`recent_days`).
- **ASD's ACSC** (`acsc`): each new alert or advisory from cyber.gov.au (both RSS feeds, de-duplicated by link).
  Titles starting "CRITICAL ALERT" get a siren.
- **Opt-in:** both sources post to `SLACK_ADVISORIES_CHANNEL_ID`. Until that secret is set they're
  switched off. Create the channel, `/invite` the bot, then add the secret. The first run after that
  records what's already there without posting.
- **ACSC and GitHub:** cyber.gov.au blocks GitHub Actions runners, so ACSC is `optional`: a failure there
  never fails the job or changes the state file. To post ACSC items, run the job from an Australian IP
  with `--only acsc` (and its own `--state` file), then set the repo variable `ALERTS_SKIP` to `acsc`
  under **Settings → Secrets and variables → Actions → Variables** so GitHub stops trying.
- **Any source** can have its own channel with `channel_env: <SECRET_NAME>` in `config.yaml`.

## Weekly roundup

[`roundup.yml`](.github/workflows/roundup.yml) posts one message to the gauge channel every Friday at
about 3pm Hobart time, covering the last 7 days:

1. **Gauge trend:** each day's score, the weekly average and the change on last week (from `data/history.csv`).
2. **Top breaches:** the three biggest breaches on the IronSights tracker, ranked by the gauge's impact points.
3. **New on CISA KEV:** how many were added, how many are linked to ransomware, and the first five.
4. **One notable read:** put a link (and an optional note after `|`) in
   [`data/notable_read.txt`](data/notable_read.txt) during the week, or pass `read_url` when running it by
   hand. Otherwise the bot picks from the feeds under `roundup.reads` in `config.yaml`, preferring
   stories that mention Australia, then this week's breached organisations and KEV vendors.

It posts once per week (`data/roundup_history.csv`) and clears `notable_read.txt` after posting. Set
`SLACK_ROUNDUP_CHANNEL_ID` to send it somewhere other than the gauge's channel. A manual run is a dry run
by default.

```bash
python -m fireindex.roundup --dry-run --force
```

## Running it locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q

export RANSOMWARE_LIVE_API_KEY=... NVD_API_KEY=...
python -m fireindex.main --dry-run --force      # writes out/gauge.png, out/caption.txt, out/summary.json
python -m fireindex.main --dry-run --date 2026-12-14   # pretend it's 07:30 Hobart that day
```

## GitHub Actions

- [`daily.yml`](.github/workflows/daily.yml) runs at 20:30 and 21:30 UTC, Sunday to Thursday.
  Hobart is UTC+10 or UTC+11 depending on daylight saving, so one of those is 7:30am local.
  The script only posts between 7:00 and 8:59 Hobart on a weekday, and only once a day.
- Run it by hand from **Actions → Daily gauge → Run workflow**. `dry_run` is ticked by
  default, so a manual run builds the gauge without posting. Every run uploads the PNG and
  caption as a workflow artifact.
- After each post the workflow appends a row to [`data/history.csv`](data/history.csv) and commits it.
- [`tests.yml`](.github/workflows/tests.yml) runs the tests on every push.

### Secrets

Add these under **Settings → Secrets and variables → Actions**:

| Name | Where to get it |
|---|---|
| `SLACK_BOT_TOKEN` | Slack app → OAuth & Permissions → Bot User OAuth Token (`xoxb-…`) |
| `SLACK_CHANNEL_ID` | Channel details in Slack (starts with `C`) |
| `RANSOMWARE_LIVE_API_KEY` | [my.ransomware.live](https://my.ransomware.live) |
| `NVD_API_KEY` | [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key) |
| `SLACK_ALERTS_CHANNEL_ID` | Optional: channel for breach alerts (defaults to `SLACK_CHANNEL_ID`) |
| `SLACK_ADVISORIES_CHANNEL_ID` | Optional: opt-in channel for CISA KEV and ACSC posts (unset = off) |
| `SLACK_ROUNDUP_CHANNEL_ID` | Optional: channel for the weekly roundup (defaults to `SLACK_CHANNEL_ID`) |

### Slack app setup

1. Create an app at [api.slack.com/apps](https://api.slack.com/apps) (from scratch).
2. Under OAuth & Permissions, add the `files:write` and `chat:write` bot scopes, then install it
   to the workspace. On Business+ plans a workspace admin may need to approve it.
3. In the channel, run `/invite @<app name>`.

### If the schedule stops running

GitHub disables scheduled workflows in public repos after 60 days with no repository
activity. The daily history commit normally keeps it alive, but if posts stop (say after a
long run of failures), go to **Actions → Daily gauge**, click **Enable workflow** on the
banner, and then do a manual run to check it works.

## Layout

```
.github/workflows/      daily.yml (schedule) and tests.yml (CI)
fireindex/sources/      kev, ransomware, acsc, nvd: raw value + baseline series + top items
fireindex/scoring.py    normalisation, weights, floor, bands
fireindex/gauge.py      gauge renderer
fireindex/caption.py    Slack caption
fireindex/slack.py      files_upload_v2
fireindex/main.py       CLI: --dry-run, --date, --force
config.yaml             every tunable number
data/history.csv        one row per post
assets/fonts/           Inter (SIL Open Font License, see OFL.txt)
tests/                  unit tests and saved sample responses
```
