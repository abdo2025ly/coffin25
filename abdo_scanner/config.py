"""Local configuration persistence with restrictive file permissions."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from .models import TelegramConfig

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "abdo_scan" / "config.json"


def load_telegram_config(
    config_path: Path = DEFAULT_CONFIG_PATH,
    token_override: Optional[str] = None,
    chat_id_override: Optional[str] = None,
) -> Optional[TelegramConfig]:
    """Load Telegram credentials from explicit overrides, env vars, or local config.

    Priority: explicit argument > environment variable > saved config file.
    """
    saved_token = ""
    saved_chat_id = ""

    if config_path.is_file():
        try:
            data = json.loads(config_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                saved_token = str(data.get("bot_token") or "")
                saved_chat_id = str(data.get("chat_id") or "")
        except (OSError, json.JSONDecodeError):
            pass

    token = (
        token_override
        or os.environ.get("ABDO_BOT_TOKEN")
        or saved_token
    ).strip()
    chat_id = (
        chat_id_override
        or os.environ.get("ABDO_CHAT_ID")
        or saved_chat_id
    ).strip()

    if token and chat_id:
        return TelegramConfig(bot_token=token, chat_id=chat_id)
    return None


def save_telegram_config(
    config: TelegramConfig,
    config_path: Path = DEFAULT_CONFIG_PATH,
) -> Path:
    """Save Telegram credentials locally with owner-only permissions (0600)."""
    config_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "bot_token": config.bot_token.strip(),
        "chat_id": config.chat_id.strip(),
    }
    config_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(config_path, 0o600)
    except OSError:
        # Some filesystems (e.g. Android shared storage) ignore POSIX chmod.
        pass
    return config_path


def clear_telegram_config(config_path: Path = DEFAULT_CONFIG_PATH) -> bool:
    """Delete the saved Telegram configuration file if it exists."""
    if config_path.is_file():
        config_path.unlink()
        return True
    return False
