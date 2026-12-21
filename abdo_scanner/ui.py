"""Rich terminal UI components for ABDO Subdomain Scanner."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List

from rich import box
from rich.align import Align
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import APP_NAME, __version__
from .models import HostResult, ScanSummary, SourceResult

BANNER_ART = r"""
          ___           ___
         (   )         (   )
  .---.   | |.-.     .-.| |    .--.
 / .-, \  | /   \   /   \ |   /    \
(__) ; |  |  .-. | |  .-. |  |  .-. ;
  .'`  |  | |  | | | |  | |  | |  | |
 / .'| |  | |  | | | |  | |  | |  | |
| /  | |  | |  | | | |  | |  | |  | |
; |  ; |  | '  | | | '  | |  | '  | |
' `-'  |  ' `-' ;  ' `-' /  '  `-' /
`.__.'_.   `.__.    `.__,'    `.__.'
"""


def status_style(status_code: int | None) -> str:
    """Choose a Rich style color for an HTTP status code."""
    if status_code is None:
        return "dim"
    if 200 <= status_code < 300:
        return "bold green"
    if 300 <= status_code < 400:
        return "bold cyan"
    if status_code in (401, 403):
        return "bold yellow"
    if 400 <= status_code < 500:
        return "magenta"
    if status_code >= 500:
        return "bold red"
    return "white"


def render_banner(console: Console) -> None:
    """Display the styled ABDO Coffin Edition banner."""
    console.print(Align.center(BANNER_ART.strip("\n")), style="bold red")
    subtitle = Text(f"{APP_NAME} v{__version__}", style="bold white")
    tagline = Text("⚰️  Scanning from within the coffin  ⚰️", style="red")
    console.print(Align.center(subtitle))
    console.print(Align.center(tagline))
    console.print(
        Align.center(
            Text("Use only on domains you own or have explicit permission to test.", style="dim")
        )
    )
    console.print()


def render_menu(console: Console, telegram_configured: bool) -> None:
    """Render the interactive main menu."""
    tg_status = "[green]configured[/green]" if telegram_configured else "[dim]not set[/dim]"
    menu_text = (
        "[bold red]1.[/bold red] Start Scan [dim](local or with Telegram delivery)[/dim]\n"
        f"[bold red]2.[/bold red] Configure Telegram Bot ({tg_status})\n"
        "[bold red]3.[/bold red] Clear Saved Telegram Config\n"
        "[bold red]4.[/bold red] Exit"
    )
    console.print(
        Panel(
            menu_text,
            title="[bold cyan]Main Menu[/bold cyan]",
            border_style="red",
            box=box.ROUNDED,
            padding=(1, 2),
        )
    )


def format_source_line(result: SourceResult) -> str:
    """Format a single passive discovery source outcome."""
    if result.ok:
        return (
            f"[green]✓[/green] [bold]{result.source:<13}[/bold] "
            f"[white]{len(result.subdomains):>4}[/white] hosts "
            f"[dim]({result.elapsed_seconds:.1f}s)[/dim]"
        )
    return (
        f"[yellow]![/yellow] [bold]{result.source:<13}[/bold] "
        f"[red]failed[/red] [dim]({result.error})[/dim]"
    )


def render_results_table(console: Console, live_hosts: List[HostResult], limit: int = 50) -> None:
    """Display discovered live hosts in a formatted Rich table."""
    if not live_hosts:
        console.print(Panel("[yellow]No live hosts matched your criteria.[/yellow]", border_style="yellow"))
        return

    table = Table(
        title=f"Live Hosts ({len(live_hosts)} found)",
        box=box.SIMPLE_HEAVY,
        header_style="bold cyan",
        show_lines=False,
    )
    table.add_column("Code", justify="center", width=6)
    table.add_column("URL", style="white", overflow="fold")
    table.add_column("IP", style="dim", width=16)
    table.add_column("Time", justify="right", width=9)
    table.add_column("Title / Server", style="white", overflow="fold")

    for host in live_hosts[:limit]:
        code_text = str(host.status_code) if host.status_code is not None else "-"
        latency = f"{host.response_time_ms:.0f} ms" if host.response_time_ms is not None else "-"
        meta = host.title or (f"[{host.server}]" if host.server else "-")
        table.add_row(
            Text(code_text, style=status_style(host.status_code)),
            host.url or host.host,
            host.ip or "-",
            latency,
            meta,
        )

    console.print(table)
    if len(live_hosts) > limit:
        console.print(
            f"[dim]Showing first {limit} of {len(live_hosts)} live hosts. "
            "See the saved report files for the complete list.[/dim]"
        )


def render_summary_panel(
    console: Console,
    summary: ScanSummary,
    artifacts: Dict[str, Path],
) -> None:
    """Display scan metrics and saved report paths."""
    state = "[yellow]Interrupted (partial)[/yellow]" if summary.interrupted else "[green]Completed[/green]"
    lines = [
        f"[bold]Target:[/bold] {summary.domain}",
        f"[bold]Status:[/bold] {state}",
        f"[bold]Subdomains discovered:[/bold] {summary.total_discovered}",
        f"[bold]Scanned:[/bold] {summary.total_scanned}",
        f"[bold]Live:[/bold] [green]{summary.live_count}[/green]   "
        f"[bold]Dead / filtered:[/bold] [red]{summary.dead_count}[/red]",
        f"[bold]Duration:[/bold] {summary.duration_seconds:.1f}s",
    ]
    if artifacts:
        lines.append("")
        lines.append("[bold cyan]Saved reports:[/bold cyan]")
        for path in artifacts.values():
            lines.append(f"  • {path}")

    console.print(
        Panel(
            "\n".join(lines),
            title="[bold red]Scan Summary[/bold red]",
            border_style="green" if not summary.interrupted else "yellow",
            box=box.ROUNDED,
            padding=(1, 2),
        )
    )
