"""Data models for ABDO Subdomain Scanner."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set


@dataclass(frozen=True)
class TelegramConfig:
    """Telegram Bot delivery configuration."""

    bot_token: str
    chat_id: str

    @property
    def is_configured(self) -> bool:
        return bool(self.bot_token.strip() and self.chat_id.strip())


@dataclass
class ScanConfig:
    """Runtime configuration for a subdomain discovery and probing scan."""

    domain: str
    threads: int = 25
    timeout: float = 6.0
    discovery_timeout: float = 15.0
    retries: int = 2
    verify_ssl: bool = True
    schemes: tuple[str, ...] = ("https", "http")
    status_filter: Optional[Set[int]] = None
    resolve_dns: bool = True
    output_dir: Optional[str] = None
    sources: tuple[str, ...] = ("crtsh", "hackertarget", "otx", "anubis")
    user_agent: str = "ABDO-Subdomain-Scanner/2.0"

    def to_dict(self) -> Dict[str, object]:
        return {
            "domain": self.domain,
            "threads": self.threads,
            "timeout": self.timeout,
            "discovery_timeout": self.discovery_timeout,
            "retries": self.retries,
            "verify_ssl": self.verify_ssl,
            "schemes": list(self.schemes),
            "status_filter": sorted(self.status_filter) if self.status_filter else None,
            "resolve_dns": self.resolve_dns,
            "sources": list(self.sources),
        }


@dataclass
class SourceResult:
    """Outcome of querying a single passive subdomain source."""

    source: str
    subdomains: List[str] = field(default_factory=list)
    error: Optional[str] = None
    elapsed_seconds: float = 0.0

    @property
    def ok(self) -> bool:
        return self.error is None


@dataclass
class HostResult:
    """Probe result for a single subdomain."""

    host: str
    alive: bool
    url: Optional[str] = None
    scheme: Optional[str] = None
    status_code: Optional[int] = None
    ip: Optional[str] = None
    title: str = ""
    server: str = ""
    content_length: Optional[int] = None
    response_time_ms: Optional[float] = None
    redirect_url: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class ScanSummary:
    """Aggregated summary of a completed or interrupted scan."""

    domain: str
    started_at: str
    finished_at: str
    duration_seconds: float
    total_discovered: int
    total_scanned: int
    live_hosts: List[HostResult] = field(default_factory=list)
    all_subdomains: List[str] = field(default_factory=list)
    source_stats: Dict[str, int] = field(default_factory=dict)
    source_errors: Dict[str, str] = field(default_factory=dict)
    interrupted: bool = False

    @staticmethod
    def utc_now_iso() -> str:
        return datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    @property
    def live_count(self) -> int:
        return len(self.live_hosts)

    @property
    def dead_count(self) -> int:
        return max(0, self.total_scanned - self.live_count)

    def to_dict(self) -> Dict[str, object]:
        return {
            "domain": self.domain,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 2),
            "interrupted": self.interrupted,
            "totals": {
                "discovered": self.total_discovered,
                "scanned": self.total_scanned,
                "live": self.live_count,
                "dead": self.dead_count,
            },
            "sources": {
                "counts": self.source_stats,
                "errors": self.source_errors,
            },
            "live_hosts": [h.to_dict() for h in self.live_hosts],
            "all_subdomains": self.all_subdomains,
        }
