"""Export scan results to TXT, CSV, and JSON reports."""

from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, Set

from .models import ScanSummary

_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")
DEFAULT_FORMATS: tuple[str, ...] = ("txt", "csv", "json")


def build_output_dir(domain: str, base_dir: str | Path | None = None) -> Path:
    """Build a timestamped directory path for storing scan reports."""
    if base_dir is not None:
        return Path(base_dir).expanduser()
    safe_domain = _SAFE_NAME_RE.sub("_", domain.strip().lower()).strip("._") or "scan"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return Path("results") / f"{safe_domain}_{timestamp}"


def export_results(
    summary: ScanSummary,
    output_dir: Path,
    formats: Iterable[str] = DEFAULT_FORMATS,
) -> Dict[str, Path]:
    """Write scan artifacts to ``output_dir`` and return a map of artifact paths."""
    selected: Set[str] = {fmt.strip().lower() for fmt in formats if fmt.strip()}
    output_dir.mkdir(parents=True, exist_ok=True)
    written: Dict[str, Path] = {}

    if "txt" in selected:
        subdomains_path = output_dir / "subdomains.txt"
        subdomains_path.write_text(
            "\n".join(summary.all_subdomains) + ("\n" if summary.all_subdomains else ""),
            encoding="utf-8",
        )
        written["subdomains_txt"] = subdomains_path

        live_hosts_path = output_dir / "live_hosts.txt"
        live_lines = [h.url or h.host for h in summary.live_hosts]
        live_hosts_path.write_text(
            "\n".join(live_lines) + ("\n" if live_lines else ""),
            encoding="utf-8",
        )
        written["live_txt"] = live_hosts_path

    if "csv" in selected:
        csv_path = output_dir / "report.csv"
        fieldnames = [
            "host",
            "url",
            "status_code",
            "ip",
            "title",
            "server",
            "response_time_ms",
            "redirect_url",
        ]
        with csv_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            for host in summary.live_hosts:
                writer.writerow(
                    {
                        "host": host.host,
                        "url": host.url or "",
                        "status_code": host.status_code if host.status_code is not None else "",
                        "ip": host.ip or "",
                        "title": host.title,
                        "server": host.server,
                        "response_time_ms": (
                            f"{host.response_time_ms:.1f}"
                            if host.response_time_ms is not None
                            else ""
                        ),
                        "redirect_url": host.redirect_url or "",
                    }
                )
        written["csv"] = csv_path

    if "json" in selected:
        json_path = output_dir / "report.json"
        json_path.write_text(
            json.dumps(summary.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        written["json"] = json_path

    return written
