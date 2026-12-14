"""python -m fireindex.bot: run the slash-command listener (Socket Mode)."""
import logging
import os
import sys

from ..config import load_config
from .app import build_app


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    missing = [k for k in ("SLACK_BOT_TOKEN", "SLACK_APP_TOKEN") if not os.environ.get(k)]
    if missing:
        logging.error("Set %s to run the bot", " and ".join(missing))
        return 1
    from slack_bolt.adapter.socket_mode import SocketModeHandler

    app = build_app(load_config(), os.environ)
    SocketModeHandler(app, os.environ["SLACK_APP_TOKEN"]).start()  # blocks; reconnects by itself
    return 0


if __name__ == "__main__":
    sys.exit(main())
