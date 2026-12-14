"""Slack app: slash commands over Socket Mode.

Socket Mode means the bot opens an outbound WebSocket to Slack with the app-level
token (SLACK_APP_TOKEN, xapp-..., scope connections:write). No public URL, open
port or certificate is needed, so it can run on a home server.

Slack wants every command acknowledged within 3 seconds, so each handler acks
first and replies through the command's response_url when the lookups finish.
"""
import logging

from . import cve

log = logging.getLogger("fireindex.bot")

CVE_USAGE = "Usage: `/cve CVE-2026-1234` gives the score, exploit status and a plain-English summary."


def handle_cve(text, env, kev_cache, bcfg):
    """-> (reply text, response_type). Pure function, so it's easy to test."""
    cve_id = cve.normalise_id(text)
    if not cve_id:
        return CVE_USAGE, "ephemeral"
    info = cve.lookup(cve_id, env, kev_cache, timeout=bcfg.get("timeout_seconds", 10))
    return cve.format_reply(info, bcfg.get("max_description_chars", 400)), bcfg.get("cve_response", "in_channel")


def build_app(cfg, env, app=None, kev_cache=None):
    """Register the commands on a Bolt App (a new one from SLACK_BOT_TOKEN unless given)."""
    if app is None:
        from slack_bolt import App  # imported here so the rest of the package doesn't need slack_bolt
        app = App(token=env["SLACK_BOT_TOKEN"])
    bcfg = cfg.get("bot", {})
    kev_cache = kev_cache or cve.KevCache(ttl_seconds=bcfg.get("kev_cache_hours", 6) * 3600)

    @app.command("/cve")
    def on_cve(ack, command, respond):
        text = command.get("text", "")
        if not cve.normalise_id(text):
            ack(text=CVE_USAGE)  # only the person who typed it sees this
            return
        ack()
        log.info("/cve %s", cve.normalise_id(text))
        try:
            reply, kind = handle_cve(text, env, kev_cache, bcfg)
        except Exception:  # never leave the person hanging
            log.exception("/cve failed")
            reply, kind = "Sorry, that lookup failed. Try again in a minute.", "ephemeral"
        respond(text=reply, response_type=kind, unfurl_links=False, unfurl_media=False)

    return app
