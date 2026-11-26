"""CLI entry point — Click-based command interface for fwscan."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from fwscan import __version__
from fwscan.utils.logging import get_logger, setup_logging

console = Console()


@click.group()
@click.version_option(__version__, prog_name="fwscan")
def main():
    """fwscan — AI-powered firmware security analyzer."""


@main.command()
@click.argument("firmware", type=click.Path(exists=True, path_type=Path))
@click.option("-o", "--output", type=click.Path(path_type=Path), default=None, help="Output directory for reports.")
@click.option("--skip-ai", is_flag=True, help="Skip AI modules (faster, no model download).")
@click.option("--skip-cve", is_flag=True, help="Skip NVD API queries (offline mode).")
@click.option("-v", "--verbose", is_flag=True, help="Verbose logging output.")
def scan(
    firmware: Path,
    output: Path | None,
    skip_ai: bool,
    skip_cve: bool,
    verbose: bool,
):
    """Scan a firmware image for security vulnerabilities."""
    setup_logging(verbose=verbose)
    log = get_logger("cli")

    # Default output directory: next to the firmware file
    if output is None:
        output = firmware.parent / f"{firmware.stem}_fwscan_report"

    console.print(f"\n[bold cyan]fwscan v{__version__}[/bold cyan]")
    console.print(f"Target: [white]{firmware}[/white]")
    console.print(f"Output: [white]{output}[/white]\n")

    # Import here to avoid slow imports on --help
    from fwscan.orchestrator import scan_firmware

    try:
        result = asyncio.run(
            scan_firmware(
                firmware_path=firmware,
                output_dir=output,
                skip_ai=skip_ai,
                skip_cve=skip_cve,
            )
        )
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user.[/yellow]")
        sys.exit(1)
    except Exception as exc:
        log.error("scan_failed", error=str(exc))
        console.print(f"\n[red]Scan failed: {exc}[/red]")
        sys.exit(1)

    # --- Display summary ---
    _print_summary(result.summary, result.duration, result.cached)

    # --- Display report paths ---
    if result.report_paths:
        console.print("\n[bold]Reports:[/bold]")
        for fmt, path in result.report_paths.items():
            console.print(f"  {fmt.upper():>5}: [cyan]{path}[/cyan]")

    # Exit code: 1 if critical or high findings exist
    critical_or_high = result.summary.get("CRITICAL", 0) + result.summary.get("HIGH", 0)
    if critical_or_high > 0:
        console.print(f"\n[red]⚠ {critical_or_high} critical/high findings — exit code 1[/red]")
        sys.exit(1)
    else:
        console.print("\n[green]✓ No critical or high findings.[/green]")


def _print_summary(summary: dict, duration: float, cached: bool):
    """Print a rich summary table."""
    table = Table(title="Scan Summary", show_header=True, header_style="bold cyan")
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")

    colors = {
        "CRITICAL": "red",
        "HIGH": "bright_red",
        "MEDIUM": "yellow",
        "LOW": "blue",
        "INFO": "dim",
    }

    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        count = summary.get(level, 0)
        if count > 0:
            table.add_row(
                f"[{colors[level]}]{level}[/{colors[level]}]",
                str(count),
            )

    table.add_row("[bold]TOTAL[/bold]", f"[bold]{summary.get('total', 0)}[/bold]")

    console.print(table)
    console.print(f"Duration: [cyan]{duration:.1f}s[/cyan]", end="")
    if cached:
        console.print(" [dim](cached)[/dim]")
    else:
        console.print()
