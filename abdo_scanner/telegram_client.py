"""Telegram Bot API client for credential validation and report delivery."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Iterable, Optional, Tuple

import requests

from .models import ScanSummary, TelegramConfig

TELEGRAM_API_BASE = "https://api.telegram.org"


def validate_bot(
    config: TelegramConfig,
    timeout: float = 10.0,
    session: Optional[requests.Session] = None,
) -> Tuple[bool, str]:
    """Verify bot token and chat access via Telegram's ``getChat`` endpoint."""
    if not config.is_configured:
        return False, "Bot token and chat ID are required."

    url = f"{TELEGRAM_API_BASE}/bot{config.bot_token}/getChat"
    http = session or requests
    try:
        response = http.get(url, params={"chat_id": config.chat_id}, timeout=timeout)
        data = response.json() if response.headers.get("Content-Type", "").startswith("application/json") else {}
        if response.status_code == 200 and data.get("ok", True):
            return True, "OK"
        description = data.get("description") if isinstance(data, dict) else None
        return False, description or f"HTTP {response.status_code}"
    except requests.RequestException as exc:
        return False, str(exc)
    except ValueError:
        return False, "Invalid JSON response from Telegram API."


def format_summary_message(summary: ScanSummary) -> str:
    """Build a concise HTML-formatted Telegram summary message."""
    domain = html.escape(summary.domain)
    status_label = "Interrupted (partial)" if summary.interrupted else "Completed"
    lines = [
        f"<b>ABDO Subdomain Scanner Report</b>",
        f"Target: <code>{domain}</code>",
        f"Status: {status_label}",
        f"Discovered: <b>{summary.total_discovered}</b>",
        f"Scanned: <b>{summary.total_scanned}</b>",
        f"Live: <b>{summary.live_count}</b> | Dead: <b>{summary.dead_count}</b>",
        f"Duration: <b>{summary.duration_seconds:.1f}s</b>",
    ]
    if summary.live_hosts:
        lines.append("")
        lines.append("<b>Top live hosts:</b>")
        for host in summary.live_hosts[:15]:
            code = host.status_code if host.status_code is not None else "?"
            target = html.escape(host.url or host.host)
            lines.append(f"• [{code}] <code>{target}</code>")
        if len(summary.live_hosts) > 15:
            lines.append(f"… and {len(summary.live_hosts) - 15} more in the attached report.")
    return "\n".join(lines)


def send_message(
    config: TelegramConfig,
    text: str,
    timeout: float = 15.0,
    session: Optional[requests.Session] = None,
) -> Tuple[bool, str]:
    """Send an HTML-formatted message to the configured Telegram chat."""
    url = f"{TELEGRAM_API_BASE}/bot{config.bot_token}/sendMessage"
    http = session or requests
    try:
        response = http.post(
            url,
            data={
                "chat_id": config.chat_id,
                "text": text[:4096],
                "parse_mode": "HTML",
                "disable_web_page_preview": "true",
            },
            timeout=timeout,
        )
        if response.status_code == 200:
            return True, "OK"
        return False, f"HTTP {response.status_code}"
    except requests.RequestException as exc:
        return False, str(exc)


def send_document(
    config: TelegramConfig,
    file_path: Path,
    caption: str = "",
    timeout: float = 30.0,
    session: Optional[requests.Session] = None,
) -> Tuple[bool, str]:
    """Upload a report file to the configured Telegram chat."""
    if not file_path.is_file():
        return False, f"File not found: {file_path}"

    url = f"{TELEGRAM_API_BASE}/bot{config.bot_token}/sendDocument"
    http = session or requests
    try:
        with file_path.open("rb") as handle:
            response = http.post(
                url,
                data={
                    "chat_id": config.chat_id,
                    "caption": caption[:1024],
                },
                files={"document": (file_path.name, handle)},
                timeout=timeout,
            )
        if response.status_code == 200:
            return True, "OK"
        return False, f"HTTP {response.status_code}"
    except requests.RequestException as exc:
        return False, str(exc)


def deliver_scan_report(
    config: TelegramConfig,
    summary: ScanSummary,
    files: Iterable[Path],
    session: Optional[requests.Session] = None,
) -> Tuple[bool, str]:
    """Send the scan summary message followed by report attachments."""
    ok, err = send_message(config, format_summary_message(summary), session=session)
    if not ok:
        return False, f"Failed to send summary message: {err}"

    for file_path in files:
        if not file_path.is_file() or file_path.stat().st_size == 0:
            continue
        doc_ok, doc_err = send_document(
            config,
            file_path,
            caption=f"ABDO Scan • {summary.domain} • {file_path.name}",
            session=session,
        )
        if not doc_ok:
            return False, f"Failed to send {file_path.name}: {doc_err}"

    return True, "OK"
