"""Utility helpers for domain validation, parsing, and platform actions."""

from __future__ import annotations

import html
import re
import shutil
import subprocess
from typing import Iterable, Optional, Set
from urllib.parse import urlparse

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_WHITESPACE_RE = re.compile(r"\s+")


def normalize_domain(raw: str) -> str:
    """Normalize user input into a bare lowercase domain name.

    Accepts values like ``https://Example.COM/path``, ``*.example.com``,
    or ``example.com:443`` and returns ``example.com``.
    """
    value = raw.strip()
    if not value:
        return ""

    if "://" in value:
        parsed = urlparse(value)
        value = parsed.netloc or parsed.path
    else:
        value = value.split("/", 1)[0]

    # Strip optional userinfo and port
    if "@" in value:
        value = value.rsplit("@", 1)[1]
    if ":" in value and not value.startswith("["):
        value = value.split(":", 1)[0]

    value = value.strip().lower().rstrip(".")
    while value.startswith("*."):
        value = value[2:]
    return value


def is_valid_domain(domain: str) -> bool:
    """Return True if ``domain`` is a syntactically valid DNS domain name."""
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    if not all(_DOMAIN_LABEL_RE.match(label) for label in labels):
        return False
    # TLD must contain at least one alphabetic character (reject pure IPs)
    if not any(ch.isalpha() for ch in labels[-1]) or len(labels[-1]) < 2:
        return False
    return True


def is_subdomain_of(candidate: str, root_domain: str) -> bool:
    """Strictly check whether ``candidate`` equals or is a subdomain of ``root_domain``.

    Prevents false positives such as ``evil-example.com`` matching ``example.com``.
    """
    if not candidate or not root_domain:
        return False
    return candidate == root_domain or candidate.endswith(f".{root_domain}")


def clean_subdomains(candidates: Iterable[str], root_domain: str) -> list[str]:
    """Normalize, strictly scope-filter, validate, deduplicate, and sort subdomains."""
    cleaned: Set[str] = set()
    root = normalize_domain(root_domain)
    if not root:
        return []

    for item in candidates:
        if not item:
            continue
        for line in str(item).splitlines():
            host = normalize_domain(line)
            if not host or "*" in host:
                continue
            if is_subdomain_of(host, root) and is_valid_domain(host):
                cleaned.add(host)

    return sorted(cleaned)


def parse_status_filter(raw: str) -> Optional[Set[int]]:
    """Parse a comma-separated list of HTTP status codes like ``200,301,403``."""
    value = raw.strip()
    if not value:
        return None
    codes: Set[int] = set()
    for part in value.split(","):
        token = part.strip()
        if not token:
            continue
        if not token.isdigit():
            raise ValueError(f"Invalid HTTP status code: {token!r}")
        code = int(token)
        if not 100 <= code <= 599:
            raise ValueError(f"HTTP status code out of range (100-599): {code}")
        codes.add(code)
    return codes or None


def extract_title(html_snippet: str, max_length: int = 80) -> str:
    """Extract and sanitize the HTML ``<title>`` value from a response snippet."""
    if not html_snippet:
        return ""
    match = _TITLE_RE.search(html_snippet)
    if not match:
        return ""
    raw_title = html.unescape(match.group(1))
    collapsed = _WHITESPACE_RE.sub(" ", raw_title).strip()
    if len(collapsed) > max_length:
        return collapsed[: max_length - 1].rstrip() + "…"
    return collapsed


def mask_secret(secret: str) -> str:
    """Return a safe masked representation of a secret token for display."""
    cleaned = secret.strip()
    if not cleaned:
        return ""
    if len(cleaned) <= 8:
        return "*" * len(cleaned)
    return f"{cleaned[:4]}…{cleaned[-4:]}"


def termux_vibrate(duration_ms: int = 350) -> bool:
    """Trigger haptic feedback on Termux when ``termux-vibrate`` is available."""
    executable = shutil.which("termux-vibrate")
    if not executable:
        return False
    try:
        subprocess.run(
            [executable, "-d", str(int(duration_ms))],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False
