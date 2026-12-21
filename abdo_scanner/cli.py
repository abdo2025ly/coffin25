"""CLI entry point and interactive menu orchestrator."""

from __future__ import annotations

import argparse
import sys
import time
from typing import List, Optional, Sequence, Tuple

from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.prompt import Confirm, Prompt

from . import APP_NAME, __version__
from .config import clear_telegram_config, load_telegram_config, save_telegram_config
from .discovery import AVAILABLE_SOURCES, discover_subdomains
from .exporter import DEFAULT_FORMATS, build_output_dir, export_results
from .models import ScanConfig, ScanSummary, TelegramConfig
from .scanner import scan_subdomains
from .telegram_client import deliver_scan_report, validate_bot
from .ui import (
    format_source_line,
    render_banner,
    render_menu,
    render_results_table,
    render_summary_panel,
    status_style,
)
from .utils import (
    is_valid_domain,
    mask_secret,
    normalize_domain,
    parse_status_filter,
    termux_vibrate,
)

console = Console()


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="abdo_scan.py",
        description=f"{APP_NAME} v{__version__} — Multi-source passive subdomain discovery & HTTP prober.",
    )
    parser.add_argument("-d", "--domain", help="Target domain to scan (e.g. example.com).")
    parser.add_argument(
        "-t",
        "--threads",
        type=int,
        default=25,
        help="Concurrent worker threads for host probing (default: 25, max: 100).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=6.0,
        help="Per-host HTTP timeout in seconds (default: 6.0).",
    )
    parser.add_argument(
        "--discovery-timeout",
        type=float,
        default=15.0,
        help="Per-source discovery timeout in seconds (default: 15.0).",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=2,
        help="Retry attempts for flaky passive sources (default: 2).",
    )
    parser.add_argument(
        "--sources",
        default=",".join(AVAILABLE_SOURCES),
        help=f"Comma-separated passive sources (available: {', '.join(AVAILABLE_SOURCES)}).",
    )
    parser.add_argument(
        "--status",
        default="",
        help="Filter live hosts by HTTP status codes (e.g. 200,301,302,403). Empty keeps all.",
    )
    parser.add_argument(
        "--http-only",
        action="store_true",
        help="Probe only HTTP instead of HTTPS then HTTP.",
    )
    parser.add_argument(
        "--https-only",
        action="store_true",
        help="Probe only HTTPS.",
    )
    parser.add_argument(
        "--no-dns",
        action="store_true",
        help="Skip preliminary DNS resolution before HTTP probing.",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification while probing.",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Output directory for reports (default: results/<domain>_<timestamp>).",
    )
    parser.add_argument(
        "--formats",
        default=",".join(DEFAULT_FORMATS),
        help="Comma-separated export formats: txt, csv, json (default: txt,csv,json).",
    )
    parser.add_argument(
        "--telegram",
        action="store_true",
        help="Send scan summary and reports to Telegram (uses env vars or saved config).",
    )
    parser.add_argument("--bot-token", help="Telegram bot token (prefer ABDO_BOT_TOKEN env var).")
    parser.add_argument("--chat-id", help="Telegram chat ID (prefer ABDO_CHAT_ID env var).")
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Suppress the ASCII banner.",
    )
    parser.add_argument(
        "--silent",
        action="store_true",
        help="Hide per-host live output during scanning (table summary is still printed).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _parse_sources(raw: str) -> tuple[str, ...]:
    requested = [item.strip().lower() for item in raw.split(",") if item.strip()]
    valid = [item for item in requested if item in AVAILABLE_SOURCES]
    invalid = [item for item in requested if item not in AVAILABLE_SOURCES]
    if invalid:
        raise ValueError(
            f"Unknown source(s): {', '.join(invalid)}. Available: {', '.join(AVAILABLE_SOURCES)}"
        )
    return tuple(valid) if valid else AVAILABLE_SOURCES


def _parse_formats(raw: str) -> tuple[str, ...]:
    allowed = {"txt", "csv", "json"}
    selected = [item.strip().lower() for item in raw.split(",") if item.strip()]
    invalid = [item for item in selected if item not in allowed]
    if invalid:
        raise ValueError(f"Unsupported format(s): {', '.join(invalid)}. Choose from: txt, csv, json")
    return tuple(selected) if selected else DEFAULT_FORMATS


def run_scan(
    config: ScanConfig,
    formats: Sequence[str] = DEFAULT_FORMATS,
    telegram_config: Optional[TelegramConfig] = None,
    silent: bool = False,
) -> ScanSummary:
    """Execute discovery, concurrent probing, report export, and optional Telegram delivery."""
    started_iso = ScanSummary.utc_now_iso()
    start_time = time.monotonic()

    console.print(f"\n[bold cyan]Target:[/bold cyan] [white]{config.domain}[/white]")
    console.print("[bold yellow]Phase 1/2: Discovering subdomains from passive sources...[/bold yellow]\n")

    subdomains, source_stats, source_errors = discover_subdomains(
        domain=config.domain,
        sources=config.sources,
        timeout=config.discovery_timeout,
        retries=config.retries,
        user_agent=config.user_agent,
        on_source_done=lambda res: console.print("  " + format_source_line(res)),
    )

    if not subdomains:
        elapsed = time.monotonic() - start_time
        console.print("\n[bold red]No subdomains discovered from the selected sources.[/bold red]")
        return ScanSummary(
            domain=config.domain,
            started_at=started_iso,
            finished_at=ScanSummary.utc_now_iso(),
            duration_seconds=elapsed,
            total_discovered=0,
            total_scanned=0,
            source_stats=source_stats,
            source_errors=source_errors,
        )

    console.print(
        f"\n[bold green]Discovered {len(subdomains)} unique subdomain(s).[/bold green]"
    )
    console.print(
        f"[bold yellow]Phase 2/2: Probing hosts ({config.threads} threads, "
        f"schemes: {' → '.join(config.schemes)})...[/bold yellow]\n"
    )

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
    )

    live_count = 0
    with progress:
        task_id = progress.add_task("Scanning", total=len(subdomains))

        def _on_result(result, _scanned: int, _total: int) -> None:
            nonlocal live_count
            progress.advance(task_id)
            if result.alive:
                live_count += 1
                progress.update(task_id, description=f"Scanning ([green]{live_count} live[/green])")
                if not silent:
                    code = result.status_code if result.status_code is not None else "-"
                    style = status_style(result.status_code)
                    title_suffix = f" [dim]— {result.title}[/dim]" if result.title else ""
                    progress.console.print(
                        f"  [{style}][{code}][/{style}] {result.url or result.host}{title_suffix}"
                    )

        live_hosts, scanned_count, interrupted = scan_subdomains(
            subdomains,
            config,
            on_result=_on_result,
        )

    elapsed = time.monotonic() - start_time
    summary = ScanSummary(
        domain=config.domain,
        started_at=started_iso,
        finished_at=ScanSummary.utc_now_iso(),
        duration_seconds=elapsed,
        total_discovered=len(subdomains),
        total_scanned=scanned_count,
        live_hosts=live_hosts,
        all_subdomains=subdomains,
        source_stats=source_stats,
        source_errors=source_errors,
        interrupted=interrupted,
    )

    console.print()
    if interrupted:
        console.print("[bold yellow]Scan interrupted by user — saving partial results...[/bold yellow]\n")

    output_dir = build_output_dir(config.domain, config.output_dir)
    artifacts = export_results(summary, output_dir, formats=formats)

    render_results_table(console, live_hosts)
    console.print()
    render_summary_panel(console, summary, artifacts)

    if telegram_config and telegram_config.is_configured:
        console.print("\n[bold cyan]Sending report to Telegram...[/bold cyan]")
        attachments = [
            artifacts[key]
            for key in ("json", "csv", "live_txt")
            if key in artifacts
        ]
        ok, message = deliver_scan_report(telegram_config, summary, attachments)
        if ok:
            console.print("[bold green]Telegram delivery successful.[/bold green]")
        else:
            console.print(f"[bold red]Telegram delivery failed:[/bold red] {message}")

    termux_vibrate(350)
    return summary


def _prompt_telegram_setup() -> Optional[TelegramConfig]:
    """Interactively collect, validate, and optionally persist Telegram credentials."""
    token = Prompt.ask("[bold yellow]Telegram Bot Token[/bold yellow]", password=True).strip()
    chat_id = Prompt.ask("[bold yellow]Telegram Chat ID[/bold yellow]").strip()
    tg = TelegramConfig(bot_token=token, chat_id=chat_id)
    if not tg.is_configured:
        console.print("[red]Both bot token and chat ID are required.[/red]")
        return None

    console.print("[magenta]Validating credentials with Telegram API...[/magenta]")
    ok, detail = validate_bot(tg)
    if not ok:
        console.print(f"[bold red]Validation failed:[/bold red] {detail}")
        return None

    console.print(f"[bold green]Connected![/bold green] Token: {mask_secret(tg.bot_token)}")
    if Confirm.ask("Save credentials locally (~/.config/abdo_scan/config.json, chmod 600)?", default=True):
        path = save_telegram_config(tg)
        console.print(f"[green]Saved to {path}[/green]")
    return tg


def _prompt_domain() -> Optional[str]:
    raw = Prompt.ask("[bold cyan]Target domain[/bold cyan] (e.g. example.com)")
    domain = normalize_domain(raw)
    if not is_valid_domain(domain):
        console.print(f"[bold red]Invalid domain:[/bold red] {raw!r}")
        return None
    return domain


def interactive_loop() -> int:
    """Run the interactive Rich menu loop."""
    while True:
        console.clear()
        render_banner(console)
        tg_config = load_telegram_config()
        render_menu(console, telegram_configured=tg_config is not None)
        choice = Prompt.ask("\n[bold cyan]Choose an option[/bold cyan]", choices=["1", "2", "3", "4"], default="1")

        if choice == "1":
            domain = _prompt_domain()
            if not domain:
                Prompt.ask("\n[dim]Press Enter to continue[/dim]", default="")
                continue

            threads_raw = Prompt.ask("[bold cyan]Threads[/bold cyan]", default="25")
            threads = max(1, min(int(threads_raw), 100)) if threads_raw.isdigit() else 25

            status_raw = Prompt.ask(
                "[bold cyan]Filter HTTP status codes[/bold cyan] (comma-separated, leave blank for all)",
                default="",
            )
            try:
                status_filter = parse_status_filter(status_raw)
            except ValueError as exc:
                console.print(f"[bold red]{exc}[/bold red]")
                Prompt.ask("\n[dim]Press Enter to continue[/dim]", default="")
                continue

            active_tg: Optional[TelegramConfig] = None
            if tg_config is not None and Confirm.ask("Send results to your configured Telegram bot?", default=True):
                active_tg = tg_config
            elif tg_config is None and Confirm.ask("Configure Telegram delivery for this scan?", default=False):
                active_tg = _prompt_telegram_setup()

            scan_cfg = ScanConfig(
                domain=domain,
                threads=threads,
                status_filter=status_filter,
            )
            run_scan(scan_cfg, telegram_config=active_tg)
            Prompt.ask("\n[bold blue]Press Enter to return to the main menu[/bold blue]", default="")

        elif choice == "2":
            _prompt_telegram_setup()
            Prompt.ask("\n[dim]Press Enter to return to the main menu[/dim]", default="")

        elif choice == "3":
            if clear_telegram_config():
                console.print("[green]Saved Telegram configuration removed.[/green]")
            else:
                console.print("[yellow]No saved Telegram configuration found.[/yellow]")
            Prompt.ask("\n[dim]Press Enter to return to the main menu[/dim]", default="")

        elif choice == "4":
            console.print("\n[bold green]☠️  The coffin has been sealed. Goodbye![/bold green]\n")
            return 0


def _resolve_schemes(args: argparse.Namespace) -> Tuple[str, ...]:
    if args.http_only and args.https_only:
        raise ValueError("Cannot use --http-only and --https-only together.")
    if args.http_only:
        return ("http",)
    if args.https_only:
        return ("https",)
    return ("https", "http")


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Parse CLI arguments and dispatch to CLI or interactive mode."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.domain:
        try:
            return interactive_loop()
        except KeyboardInterrupt:
            console.print("\n[yellow]Interrupted. Exiting.[/yellow]")
            return 130

    domain = normalize_domain(args.domain)
    if not is_valid_domain(domain):
        console.print(f"[bold red]Invalid domain:[/bold red] {args.domain!r}")
        return 2

    try:
        schemes = _resolve_schemes(args)
        sources = _parse_sources(args.sources)
        formats = _parse_formats(args.formats)
        status_filter = parse_status_filter(args.status)
    except ValueError as exc:
        console.print(f"[bold red]Argument error:[/bold red] {exc}")
        return 2

    tg_config: Optional[TelegramConfig] = None
    if args.telegram or args.bot_token or args.chat_id:
        tg_config = load_telegram_config(
            token_override=args.bot_token,
            chat_id_override=args.chat_id,
        )
        if tg_config is None:
            console.print(
                "[bold red]Telegram enabled, but bot token or chat ID is missing.[/bold red] "
                "Set ABDO_BOT_TOKEN and ABDO_CHAT_ID or pass --bot-token / --chat-id."
            )
            return 2
        ok, detail = validate_bot(tg_config)
        if not ok:
            console.print(f"[bold red]Telegram validation failed:[/bold red] {detail}")
            return 1

    if not args.no_banner:
        render_banner(console)

    scan_cfg = ScanConfig(
        domain=domain,
        threads=max(1, min(args.threads, 100)),
        timeout=max(1.0, args.timeout),
        discovery_timeout=max(2.0, args.discovery_timeout),
        retries=max(0, min(args.retries, 5)),
        verify_ssl=not args.insecure,
        schemes=schemes,
        status_filter=status_filter,
        resolve_dns=not args.no_dns,
        output_dir=args.output,
        sources=sources,
    )

    summary = run_scan(
        scan_cfg,
        formats=formats,
        telegram_config=tg_config,
        silent=args.silent,
    )
    return 130 if summary.interrupted else 0


if __name__ == "__main__":
    sys.exit(main())
