"""Post the gauge to Slack with files_upload_v2.

files_upload_v2 wraps files.getUploadURLExternal, the upload POST and
files.completeUploadExternal. Don't use files.upload: it was sunset on 12 Nov 2025.
Bot scopes needed: files:write and chat:write. The bot must be in the channel.
"""
from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError


def post(png_path, caption, token, channel_id, title="How on fire is the world?"):
    client = WebClient(token=token, timeout=60)
    try:
        client.files_upload_v2(
            channel=channel_id,
            file=str(png_path),
            filename="how-on-fire.png",
            title=title,
            initial_comment=caption,
        )
    except SlackApiError as e:
        # Only the Slack error code, never the request (which carries the token).
        raise RuntimeError(f"Slack upload failed: {e.response.get('error', 'unknown_error')}") from None
