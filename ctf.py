#!/usr/bin/env python3
"""
CTF Master Launcher
Central entry point for all CTF tools and utilities.
"""

import sys
from pathlib import Path

# Add paths
sys.path.insert(0, str(Path(__file__).parent / "src"))
sys.path.insert(0, str(Path(__file__).parent / "tools"))

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

BANNER = """
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ████████╗██╗███╗   ██╗███████╗ ██████╗ ██╗██╗               ║
║   ╚══██╔══╝██║████╗  ██║██╔════╝██╔═══██╗██║██║               ║
║      ██║   ██║██╔██╗ ██║█████╗  ██║   ██║██║██║               ║
║      ██║   ██║██║╚██╗██║██╔══╝  ██║   ██║██║██║               ║
║      ██║   ██║██║ ╚████║██║     ╚██████╔╝██║███████╗          ║
║      ╚═╝   ╚═╝╚═╝  ╚═══╝╚═╝      ╚═════╝ ╚═╝╚══════╝          ║
║                                                               ║
║              Tinfoil Hats - CTF Toolkit                       ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
"""

CTF_INFO = {
    "null": {
        "id": "null_ctf_2025",
        "name": "Null CTF 2025",
        "dates": "Dec 5-7, 2025 (15:00 UTC)",
        "hackmd": "https://its.hcw.ac.at/hackmd/uEmy-yQUQVyqlJPzI5IiAA#",
    },
    "p3rf3ct": {
        "id": "p3rf3ctr00t_2025",
        "name": "P3rf3ctr00t CTF 2025",
        "dates": "Dec 5-7, 2025 (15:00 UTC)",
        "hackmd": "https://its.hcw.ac.at/hackmd/PGOvh0yZShOjLYfM9Uer-Q#",
    },
    "wannagame": {
        "id": "wannagame_2025",
        "name": "WannaGame Championship 2025",
        "dates": "Dec 6-8, 2025 (01:00 UTC)",
        "hackmd": "https://its.hcw.ac.at/hackmd/jCboDgiwTh-01xJV4xdpOg#",
        "flag_format": "W1{...}",
    },
}


@click.group(invoke_without_command=True)
@click.pass_context
def cli(ctx):
    """Tinfoil Hats CTF Toolkit - December 2025"""
    if ctx.invoked_subcommand is None:
        console.print(BANNER, style="cyan")
        show_ctf_info()
        show_help()


def show_ctf_info():
    """Display current CTF competitions"""
    table = Table(title="Active CTF Competitions", border_style="cyan")
    table.add_column("CTF", style="bold")
    table.add_column("Dates")
    table.add_column("Writeups")

    for key, info in CTF_INFO.items():
        table.add_row(
            info["name"],
            info["dates"],
            info["hackmd"]
        )

    console.print(table)


def show_help():
    """Display available commands"""
    console.print("\n[bold]Available Commands:[/bold]\n")

    commands = [
        ("helper", "Interactive CTF helper with AI"),
        ("track <ctf>", "Challenge tracker (null, p3rf3ct, wannagame)"),
        ("writeup", "Create challenge writeup"),
        ("whitepaper", "Generate technical white paper"),
        ("solve <cmd>", "Quick solver tools (decode, caesar, sqli, xss...)"),
        ("info", "Show project info"),
    ]

    for cmd, desc in commands:
        console.print(f"  [cyan]ctf {cmd}[/cyan]")
        console.print(f"      {desc}\n")

    console.print("[bold]Examples:[/bold]")
    console.print("  ctf helper")
    console.print("  ctf track null")
    console.print("  ctf solve decode SGVsbG8=")
    console.print("  ctf writeup")
    console.print("\n[dim]Use 'ctf <command> --help' for more info[/dim]")


@cli.command()
def helper():
    """Launch interactive CTF helper"""
    from ctf_helper import CTFHelper
    import asyncio

    # Fix nested event loop issue with prompt_toolkit
    try:
        import nest_asyncio
        nest_asyncio.apply()
    except ImportError:
        pass

    helper = CTFHelper()
    asyncio.run(helper.run())


@cli.command()
@click.argument('ctf', required=False)
def track(ctf):
    """Challenge tracker for a CTF"""
    from challenge_tracker import ChallengeTracker, cli as tracker_cli

    if ctf:
        ctf_id = CTF_INFO.get(ctf, {}).get("id", ctf)
        tracker = ChallengeTracker()
        tracker.display_dashboard(ctf_id)
    else:
        # Show available CTFs
        console.print("\n[bold]Available CTFs:[/bold]")
        for key, info in CTF_INFO.items():
            console.print(f"  [cyan]{key}[/cyan] - {info['name']}")
        console.print("\n[dim]Usage: ctf track <ctf>[/dim]")


@cli.command()
def writeup():
    """Create a challenge writeup"""
    from writeup_generator import interactive_writeup
    interactive_writeup()


@cli.command()
def whitepaper():
    """Generate a technical white paper"""
    from whitepaper_generator import interactive_whitepaper
    interactive_whitepaper()


@cli.group()
def solve():
    """Quick solver tools"""
    pass


@solve.command()
@click.argument('data')
def decode(data):
    """Decode data with all encodings"""
    from quick_solvers import decode_all, detect_encoding

    console.print(f"\n[bold]Input:[/bold] {data[:100]}")
    console.print(f"[bold]Detected:[/bold] {detect_encoding(data)}\n")

    results = decode_all(data)

    if results:
        table = Table(title="Decoded Results")
        table.add_column("Encoding", style="cyan")
        table.add_column("Result")

        for encoding, result in results.items():
            table.add_row(encoding, result[:100])

        console.print(table)
    else:
        console.print("[yellow]No successful decodings[/yellow]")


@solve.command()
@click.argument('text')
def caesar(text):
    """Caesar cipher all shifts"""
    from quick_solvers import caesar_all

    table = Table(title="Caesar Shifts")
    table.add_column("Shift", style="cyan")
    table.add_column("Result")

    for shift, result in caesar_all(text):
        table.add_row(str(shift), result)

    console.print(table)


@solve.command()
@click.argument('hash_value')
def hashid(hash_value):
    """Identify hash type"""
    from quick_solvers import identify_hash

    result = identify_hash(hash_value)
    console.print(f"\n[bold]Hash:[/bold] {hash_value}")
    console.print(f"[bold]Type:[/bold] {result}")


@solve.command()
@click.argument('text')
def flags(text):
    """Find flag patterns"""
    from quick_solvers import find_flags

    found = find_flags(text)

    if found:
        console.print("\n[green]Flags found:[/green]")
        for flag in found:
            console.print(f"  {flag}")
    else:
        console.print("[yellow]No flags found[/yellow]")


@solve.command()
@click.option('--columns', '-c', default=5, type=int)
def sqli(columns):
    """SQL injection payloads"""
    from quick_solvers import SQLI_PAYLOADS, generate_sqli_union

    console.print("\n[bold]Basic Payloads:[/bold]")
    for p in SQLI_PAYLOADS:
        console.print(f"  {p}")

    console.print(f"\n[bold]UNION SELECT ({columns} cols):[/bold]")
    for p in generate_sqli_union(columns):
        console.print(f"  {p}")


@solve.command()
def xss():
    """XSS payloads"""
    from quick_solvers import XSS_PAYLOADS

    console.print("\n[bold]XSS Payloads:[/bold]")
    for p in XSS_PAYLOADS:
        console.print(f"  {p}")


@solve.command()
def ssti():
    """SSTI payloads"""
    from quick_solvers import SSTI_PAYLOADS

    table = Table(title="SSTI Payloads")
    table.add_column("Engine", style="cyan")
    table.add_column("Payload")

    for engine, payload in SSTI_PAYLOADS.items():
        table.add_row(engine, payload)

    console.print(table)


@solve.command()
def lfi():
    """LFI payloads"""
    from quick_solvers import LFI_PAYLOADS

    console.print("\n[bold]LFI Payloads:[/bold]")
    for p in LFI_PAYLOADS:
        console.print(f"  {p}")


@cli.command()
@click.argument('subcommand', required=False)
def distributed(subcommand):
    """Distributed cracking system"""
    console.print(Panel.fit(
        "[bold]Distributed CTF Cracker[/bold]\n\n"
        "Commands:\n"
        "  coordinator - Start coordinator node\n"
        "  worker      - Start worker node\n"
        "  factor      - Submit factorization task\n"
        "  crack-hash  - Submit hash cracking task\n"
        "  status      - View cluster status",
        title="Distributed System"
    ))

    console.print("\n[dim]Run: python distributed/cli.py <command>[/dim]")


@cli.command()
def info():
    """Show project information"""
    console.print(Panel.fit(
        "[bold cyan]Tinfoil Hats CTF Toolkit[/bold cyan]\n\n"
        "Multi-AI Powered CTF Challenge Solver\n"
        "FH Campus Wien - IT Security Team\n\n"
        "[bold]Meeting:[/bold] Saturday Dec 6, 14:00\n"
        "[bold]Location:[/bold] Netzwerklabor B.1.24\n"
        "[bold]Contact:[/bold] itsec-ctf@fh-campuswien.ac.at",
        title="About"
    ))


if __name__ == "__main__":
    cli()
