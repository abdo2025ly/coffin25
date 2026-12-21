"""Concurrent DNS resolution and HTTP/HTTPS host probing."""

from __future__ import annotations

import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, List, Optional, Sequence, Tuple

import requests
from requests.adapters import HTTPAdapter
import urllib3

from .models import HostResult, ScanConfig
from .utils import extract_title

MAX_HTML_BYTES = 65_536
ProgressCallback = Callable[[HostResult, int, int], None]

_thread_local = threading.local()


def _get_session(user_agent: str, pool_size: int) -> requests.Session:
    session: Optional[requests.Session] = getattr(_thread_local, "session", None)
    if session is None:
        session = requests.Session()
        adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        _thread_local.session = session
    session.headers.update({"User-Agent": user_agent, "Connection": "keep-alive"})
    return session


def resolve_ip(host: str) -> Optional[str]:
    """Resolve a hostname to an IPv4 address, returning None if unresolvable."""
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def _read_snippet(response: requests.Response, max_bytes: int = MAX_HTML_BYTES) -> str:
    content_type = (response.headers.get("Content-Type") or "").lower()
    if "html" not in content_type and "xml" not in content_type and content_type:
        return ""
    chunks: List[bytes] = []
    total = 0
    for chunk in response.iter_content(chunk_size=8192):
        if not chunk:
            continue
        remaining = max_bytes - total
        chunks.append(chunk[:remaining])
        total += min(len(chunk), remaining)
        if total >= max_bytes:
            break
    encoding = response.encoding or "utf-8"
    return b"".join(chunks).decode(encoding, errors="replace")


def probe_host(
    host: str,
    config: ScanConfig,
    session: Optional[requests.Session] = None,
) -> HostResult:
    """Resolve DNS (optional) and probe HTTP/HTTPS schemes for a single host."""
    ip: Optional[str] = None
    if config.resolve_dns:
        ip = resolve_ip(host)
        if ip is None:
            return HostResult(host=host, alive=False, error="DNS resolution failed")

    active_session = session or _get_session(config.user_agent, pool_size=max(4, config.threads))
    last_error: Optional[str] = None

    for scheme in config.schemes:
        url = f"{scheme}://{host}"
        start = time.monotonic()
        try:
            with active_session.get(
                url,
                timeout=config.timeout,
                allow_redirects=True,
                stream=True,
                verify=config.verify_ssl,
            ) as response:
                elapsed_ms = (time.monotonic() - start) * 1000.0
                status = response.status_code

                if config.status_filter is not None and status not in config.status_filter:
                    last_error = f"Filtered status {status}"
                    continue

                snippet = _read_snippet(response)
                title = extract_title(snippet)
                server = (response.headers.get("Server") or "").strip()[:60]
                raw_len = response.headers.get("Content-Length")
                content_length = int(raw_len) if raw_len and raw_len.isdigit() else None
                final_url = response.url or url
                redirect_url = final_url if final_url.rstrip("/") != url.rstrip("/") else None

                return HostResult(
                    host=host,
                    alive=True,
                    url=final_url,
                    scheme=scheme,
                    status_code=status,
                    ip=ip,
                    title=title,
                    server=server,
                    content_length=content_length,
                    response_time_ms=round(elapsed_ms, 1),
                    redirect_url=redirect_url,
                )
        except requests.RequestException as exc:
            last_error = exc.__class__.__name__
            continue

    return HostResult(host=host, alive=False, ip=ip, error=last_error or "Unreachable")


def scan_subdomains(
    hosts: Sequence[str],
    config: ScanConfig,
    on_result: Optional[ProgressCallback] = None,
) -> Tuple[List[HostResult], int, bool]:
    """Scan ``hosts`` concurrently and return ``(live_hosts, scanned_count, interrupted)``.

    Gracefully stops submitting new work on ``KeyboardInterrupt`` and preserves
    all live results discovered before interruption.
    """
    if not config.verify_ssl:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    total = len(hosts)
    if total == 0:
        return [], 0, False

    live: List[HostResult] = []
    scanned = 0
    interrupted = False
    workers = max(1, min(config.threads, 100))

    executor = ThreadPoolExecutor(max_workers=workers)
    futures = {executor.submit(probe_host, host, config): host for host in hosts}
    try:
        for future in as_completed(futures):
            result = future.result()
            scanned += 1
            if result.alive:
                live.append(result)
            if on_result:
                on_result(result, scanned, total)
    except KeyboardInterrupt:
        interrupted = True
        for pending in futures:
            pending.cancel()
    finally:
        executor.shutdown(wait=not interrupted, cancel_futures=interrupted)

    live.sort(key=lambda h: (h.status_code or 999, h.host))
    return live, scanned, interrupted
