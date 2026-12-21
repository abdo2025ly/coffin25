"""Multi-source passive subdomain discovery with retries and fallback."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote

import requests

from .models import SourceResult
from .utils import clean_subdomains

DEFAULT_USER_AGENT = "ABDO-Subdomain-Scanner/2.0"

AVAILABLE_SOURCES: tuple[str, ...] = ("crtsh", "hackertarget", "otx", "anubis")

SourceCallback = Callable[[SourceResult], None]


def _request_with_retry(
    session: requests.Session,
    url: str,
    timeout: float,
    retries: int,
    user_agent: str,
) -> requests.Response:
    last_error: Optional[Exception] = None
    attempts = max(1, retries + 1)
    headers = {"User-Agent": user_agent, "Accept": "application/json, text/plain, */*"}

    for attempt in range(attempts):
        try:
            response = session.get(url, timeout=timeout, headers=headers)
            if response.status_code in {429, 502, 503, 504} and attempt < attempts - 1:
                time.sleep(1.0 * (attempt + 1))
                continue
            response.raise_for_status()
            return response
        except requests.RequestException as exc:
            last_error = exc
            if attempt < attempts - 1:
                time.sleep(0.8 * (attempt + 1))
                continue
            raise
    if last_error:
        raise last_error
    raise RuntimeError("Unexpected retry loop exit")


def _fetch_crtsh(
    domain: str,
    session: requests.Session,
    timeout: float,
    retries: int,
    user_agent: str,
) -> List[str]:
    encoded = quote(f"%.{domain}", safe="")
    url = f"https://crt.sh/?q={encoded}&output=json"
    response = _request_with_retry(session, url, timeout, retries, user_agent)
    payload = response.json()
    if not isinstance(payload, list):
        raise ValueError("Unexpected crt.sh response format")

    candidates: List[str] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        name_value = entry.get("name_value")
        if name_value:
            candidates.append(str(name_value))
        common_name = entry.get("common_name")
        if common_name:
            candidates.append(str(common_name))
    return clean_subdomains(candidates, domain)


def _fetch_hackertarget(
    domain: str,
    session: requests.Session,
    timeout: float,
    retries: int,
    user_agent: str,
) -> List[str]:
    url = f"https://api.hackertarget.com/hostsearch/?q={quote(domain, safe='')}"
    response = _request_with_retry(session, url, timeout, retries, user_agent)
    body = response.text.strip()
    lower = body.lower()
    if "error" in lower and "," not in body:
        raise RuntimeError(body[:120])
    if "api count exceeded" in lower:
        raise RuntimeError("HackerTarget rate limit exceeded")

    candidates: List[str] = []
    for line in body.splitlines():
        host = line.split(",", 1)[0].strip()
        if host:
            candidates.append(host)
    return clean_subdomains(candidates, domain)


def _fetch_otx(
    domain: str,
    session: requests.Session,
    timeout: float,
    retries: int,
    user_agent: str,
) -> List[str]:
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{quote(domain, safe='')}/passive_dns"
    response = _request_with_retry(session, url, timeout, retries, user_agent)
    payload = response.json()
    records = payload.get("passive_dns") if isinstance(payload, dict) else None
    if not isinstance(records, list):
        return []

    candidates = [
        str(record["hostname"])
        for record in records
        if isinstance(record, dict) and record.get("hostname")
    ]
    return clean_subdomains(candidates, domain)


def _fetch_anubis(
    domain: str,
    session: requests.Session,
    timeout: float,
    retries: int,
    user_agent: str,
) -> List[str]:
    url = f"https://jldc.me/anubis/subdomains/{quote(domain, safe='')}"
    response = _request_with_retry(session, url, timeout, retries, user_agent)
    payload = response.json()
    if not isinstance(payload, list):
        return []
    return clean_subdomains((str(item) for item in payload), domain)


_SOURCE_FETCHERS = {
    "crtsh": _fetch_crtsh,
    "hackertarget": _fetch_hackertarget,
    "otx": _fetch_otx,
    "anubis": _fetch_anubis,
}


def query_source(
    source_name: str,
    domain: str,
    timeout: float = 15.0,
    retries: int = 2,
    user_agent: str = DEFAULT_USER_AGENT,
    session: Optional[requests.Session] = None,
) -> SourceResult:
    """Query one named passive source and return a structured :class:`SourceResult`."""
    fetcher = _SOURCE_FETCHERS.get(source_name)
    if fetcher is None:
        return SourceResult(source=source_name, error=f"Unknown source: {source_name}")

    start = time.monotonic()
    owns_session = session is None
    active_session = session or requests.Session()
    try:
        subdomains = fetcher(domain, active_session, timeout, retries, user_agent)
        return SourceResult(
            source=source_name,
            subdomains=subdomains,
            elapsed_seconds=time.monotonic() - start,
        )
    except Exception as exc:
        return SourceResult(
            source=source_name,
            error=str(exc),
            elapsed_seconds=time.monotonic() - start,
        )
    finally:
        if owns_session:
            active_session.close()


def discover_subdomains(
    domain: str,
    sources: Iterable[str] = AVAILABLE_SOURCES,
    timeout: float = 15.0,
    retries: int = 2,
    user_agent: str = DEFAULT_USER_AGENT,
    on_source_done: Optional[SourceCallback] = None,
) -> Tuple[List[str], Dict[str, int], Dict[str, str]]:
    """Query multiple passive sources concurrently and merge unique subdomains.

    Returns ``(sorted_subdomains, source_counts, source_errors)``.
    """
    selected = [s.strip().lower() for s in sources if s.strip()]
    if not selected:
        selected = list(AVAILABLE_SOURCES)

    merged: set[str] = set()
    counts: Dict[str, int] = {}
    errors: Dict[str, str] = {}

    with ThreadPoolExecutor(max_workers=min(len(selected), 6)) as executor:
        futures = {
            executor.submit(
                query_source,
                source,
                domain,
                timeout,
                retries,
                user_agent,
            ): source
            for source in selected
        }
        for future in as_completed(futures):
            result = future.result()
            if result.ok:
                counts[result.source] = len(result.subdomains)
                merged.update(result.subdomains)
            else:
                counts[result.source] = 0
                errors[result.source] = result.error or "Unknown error"
            if on_source_done:
                on_source_done(result)

    return sorted(merged), counts, errors
