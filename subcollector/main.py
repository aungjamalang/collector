#!/usr/bin/env python3
"""
SubCollector - The Ultimate Subdomain Collector
==============================================

A comprehensive subdomain enumeration tool that combines 15+ passive and active
sources to discover all subdomains for a given target domain.

Sources include:
  - Certificate Transparency (crt.sh, CertSpotter)
  - Threat Intelligence (VirusTotal, ThreatMiner, AlienVault OTX)
  - DNS Databases (SecurityTrails, RapidDNS, DNSDumpster, BufferOver)
  - Search Engines & Archives (Wayback Machine, URLScan.io, GitHub)
  - Internet Scanners (Shodan, Censys, BinaryEdge, FullHunt, Netlas)
  - Active Methods (DNS Brute Force, Zone Transfer, Permutation Scanning)

Usage:
  subcollector -d example.com
  subcollector -d example.com --active --brute-force
  subcollector -d example.com -o results/ --format all
  subcollector -d example.com --resolve --permutations
"""

import argparse
import asyncio
import sys
import time
from pathlib import Path
from typing import Set

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskID
from rich.columns import Columns
from rich.text import Text
from rich import box

from .config import Config
from .sources.passive import PassiveCollector
from .sources.active import ActiveCollector
from .resolver import SubdomainResolver
from .output import OutputHandler


console = Console()

BANNER = """
[bold cyan]
  ____        _      ____      _ _           _             
 / ___| _   _| |__  / ___|___ | | | ___  ___| |_ ___  _ __ 
 \\___ \\| | | | '_ \\| |   / _ \\| | |/ _ \\/ __| __/ _ \\| '__|
  ___) | |_| | |_) | |__| (_) | | |  __/ (__| || (_) | |   
 |____/ \\__,_|_.__/ \\____\\___/|_|_|\\___|\\___|\\__\\___/|_|   
[/bold cyan]
[dim]The Ultimate Subdomain Collector - v1.0.0[/dim]
[dim]15+ Sources | Passive & Active | Async & Fast[/dim]
"""


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="SubCollector - The Ultimate Subdomain Collector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -d example.com                        # Basic passive scan
  %(prog)s -d example.com --active               # Include active enumeration
  %(prog)s -d example.com --brute-force          # DNS brute force
  %(prog)s -d example.com -w wordlist.txt        # Custom wordlist
  %(prog)s -d example.com --permutations         # Permutation scanning
  %(prog)s -d example.com --recursive            # Recursive enumeration
  %(prog)s -d example.com --resolve              # Resolve all subdomains
  %(prog)s -d example.com -o output/ --format all # All output formats
  %(prog)s -d example.com --silent               # Only output subdomains
  %(prog)s -dL domains.txt                       # Multiple domains from file
        """,
    )

    # Target
    target = parser.add_argument_group("Target")
    target.add_argument("-d", "--domain", help="Target domain to enumerate")
    target.add_argument("-dL", "--domain-list", help="File containing list of domains")

    # Scan modes
    modes = parser.add_argument_group("Scan Modes")
    modes.add_argument("--passive", action="store_true", default=True, help="Passive enumeration only (default)")
    modes.add_argument("--active", action="store_true", help="Include active enumeration (DNS brute force)")
    modes.add_argument("--brute-force", action="store_true", help="Enable DNS brute force")
    modes.add_argument("--permutations", action="store_true", help="Enable permutation scanning")
    modes.add_argument("--recursive", action="store_true", help="Recursive subdomain enumeration")
    modes.add_argument("--zone-transfer", action="store_true", help="Attempt DNS zone transfer")
    modes.add_argument("--all", action="store_true", help="Enable all enumeration methods")

    # Wordlist
    wordlist = parser.add_argument_group("Wordlist")
    wordlist.add_argument("-w", "--wordlist", help="Custom wordlist file for brute force")

    # Resolution
    resolution = parser.add_argument_group("Resolution")
    resolution.add_argument("--resolve", action="store_true", help="Resolve all discovered subdomains")
    resolution.add_argument("--alive-only", action="store_true", help="Only show alive subdomains")
    resolution.add_argument("--filter-wildcards", action="store_true", default=True, help="Filter wildcard subdomains")

    # Output
    output = parser.add_argument_group("Output")
    output.add_argument("-o", "--output", default=".", help="Output directory (default: current)")
    output.add_argument("--format", choices=["txt", "json", "csv", "html", "all"], default="txt", help="Output format")
    output.add_argument("--silent", action="store_true", help="Only print subdomains (no banner/progress)")
    output.add_argument("--no-color", action="store_true", help="Disable colored output")

    # Performance
    performance = parser.add_argument_group("Performance")
    performance.add_argument("-t", "--threads", type=int, default=100, help="Concurrent threads (default: 100)")
    performance.add_argument("--timeout", type=int, default=30, help="Request timeout in seconds (default: 30)")
    performance.add_argument("--retries", type=int, default=3, help="Number of retries for failed requests")

    # Configuration
    config_group = parser.add_argument_group("Configuration")
    config_group.add_argument("--show-sources", action="store_true", help="Show available sources and exit")
    config_group.add_argument("--show-config", action="store_true", help="Show current configuration")

    return parser.parse_args()


async def run_scan(args, config: Config):
    """Execute the subdomain collection scan."""
    domains = []

    if args.domain:
        domains = [args.domain.lower().strip()]
    elif args.domain_list:
        with open(args.domain_list) as f:
            domains = [line.strip().lower() for line in f if line.strip() and not line.startswith("#")]

    if not domains:
        console.print("[red]Error: No target domain specified. Use -d or -dL[/red]")
        sys.exit(1)

    all_results = {}

    for domain in domains:
        if not args.silent:
            console.print(f"\n[bold cyan]Target:[/bold cyan] {domain}")
            console.print(f"[dim]{'=' * 60}[/dim]")

        all_subdomains: Set[str] = set()
        source_stats = {}
        errors = {}

        # === PASSIVE ENUMERATION ===
        if not args.silent:
            console.print("\n[bold green][+] Starting Passive Enumeration...[/bold green]")

        import aiohttp
        timeout = aiohttp.ClientTimeout(total=config.timeout)
        connector = aiohttp.TCPConnector(ssl=False, limit=config.max_concurrent)

        async with aiohttp.ClientSession(
            timeout=timeout,
            connector=connector,
            headers={"User-Agent": config.user_agent}
        ) as session:
            collector = PassiveCollector(domain, config, session)
            async with collector:
                pass  # Session is provided externally
            collector.session = session

            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                console=console,
                disable=args.silent,
            ) as progress:
                task = progress.add_task("[cyan]Querying passive sources...", total=100)
                passive_results = await collector.collect_all()
                progress.update(task, completed=100)

            all_subdomains.update(passive_results)
            source_stats = {name: len(subs) for name, subs in collector.results.items()}
            errors = collector.errors

        if not args.silent:
            # Show source results
            table = Table(title="Passive Source Results", box=box.ROUNDED)
            table.add_column("Source", style="cyan")
            table.add_column("Found", justify="right", style="green")
            table.add_column("Status", style="yellow")

            for source, count in sorted(source_stats.items(), key=lambda x: x[1], reverse=True):
                status = "[green]OK[/green]" if source not in errors else f"[red]{errors[source]}[/red]"
                table.add_row(source, str(count), status)

            console.print(table)
            console.print(f"\n[bold]Passive results:[/bold] [green]{len(all_subdomains)}[/green] unique subdomains")

        # === ACTIVE ENUMERATION ===
        if args.active or args.all:
            if not args.silent:
                console.print("\n[bold green][+] Starting Active Enumeration...[/bold green]")

            active = ActiveCollector(domain, config)

            # Zone Transfer
            if args.zone_transfer or args.all:
                if not args.silent:
                    console.print("  [dim]Attempting zone transfer...[/dim]")
                zt_results = await active.zone_transfer()
                if zt_results:
                    all_subdomains.update(zt_results)
                    source_stats["Zone Transfer"] = len(zt_results)
                    if not args.silent:
                        console.print(f"  [green]Zone transfer: {len(zt_results)} subdomains[/green]")
                else:
                    if not args.silent:
                        console.print("  [dim]Zone transfer not allowed[/dim]")

            # DNS Brute Force
            if args.brute_force or args.active or args.all:
                if not args.silent:
                    console.print("  [dim]Running DNS brute force...[/dim]")

                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    console=console,
                    disable=args.silent,
                ) as progress:
                    task = progress.add_task("[cyan]Brute forcing subdomains...", total=None)
                    bf_results = await active.brute_force(
                        wordlist_file=args.wordlist,
                        concurrency=args.threads,
                    )
                    progress.update(task, completed=100, total=100)

                new_from_bf = bf_results - all_subdomains
                all_subdomains.update(bf_results)
                source_stats["DNS Brute Force"] = len(new_from_bf)
                if not args.silent:
                    console.print(f"  [green]Brute force: {len(new_from_bf)} new subdomains[/green]")

            # Permutation Scanning
            if args.permutations or args.all:
                if not args.silent:
                    console.print("  [dim]Running permutation scan...[/dim]")

                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    console=console,
                    disable=args.silent,
                ) as progress:
                    task = progress.add_task("[cyan]Scanning permutations...", total=None)
                    perm_results = await active.permutation_scan(
                        all_subdomains, concurrency=args.threads
                    )
                    progress.update(task, completed=100, total=100)

                all_subdomains.update(perm_results)
                source_stats["Permutations"] = len(perm_results)
                if not args.silent:
                    console.print(f"  [green]Permutations: {len(perm_results)} new subdomains[/green]")

            # Recursive Enumeration
            if args.recursive or args.all:
                if not args.silent:
                    console.print("  [dim]Running recursive enumeration...[/dim]")

                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    console=console,
                    disable=args.silent,
                ) as progress:
                    task = progress.add_task("[cyan]Recursive scan...", total=None)
                    rec_results = await active.recursive_enum(all_subdomains)
                    progress.update(task, completed=100, total=100)

                all_subdomains.update(rec_results)
                source_stats["Recursive"] = len(rec_results)
                if not args.silent:
                    console.print(f"  [green]Recursive: {len(rec_results)} new subdomains[/green]")

        # === RESOLUTION ===
        resolved = None
        if args.resolve or args.alive_only:
            if not args.silent:
                console.print(f"\n[bold green][+] Resolving {len(all_subdomains)} subdomains...[/bold green]")

            resolver = SubdomainResolver(domain, config.dns_resolvers, concurrency=args.threads)

            # Detect wildcards first
            wildcard = await resolver.detect_wildcard()
            if wildcard and not args.silent:
                console.print("  [yellow]Wildcard DNS detected! Filtering wildcard results.[/yellow]")

            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                console=console,
                disable=args.silent,
            ) as progress:
                task = progress.add_task("[cyan]Resolving DNS...", total=100)
                resolved = await resolver.resolve_all(all_subdomains, filter_wildcards=args.filter_wildcards)
                progress.update(task, completed=100)

            alive = [r for r in resolved if r.is_alive]
            if not args.silent:
                console.print(f"  [green]{len(alive)}/{len(all_subdomains)} hosts are alive[/green]")

            if args.alive_only:
                all_subdomains = {r.subdomain for r in alive}
                resolved = alive

        # === OUTPUT ===
        output_handler = OutputHandler(domain, args.output)
        saved_files = []

        if args.format == "txt" or args.format == "all":
            filepath = output_handler.save_text(all_subdomains)
            saved_files.append(filepath)

        if args.format == "json" or args.format == "all":
            filepath = output_handler.save_json(all_subdomains, resolved, source_stats)
            saved_files.append(filepath)

        if (args.format == "csv" or args.format == "all") and resolved:
            filepath = output_handler.save_csv(resolved)
            saved_files.append(filepath)

        if args.format == "html" or args.format == "all":
            filepath = output_handler.save_html_report(all_subdomains, resolved, source_stats, errors)
            saved_files.append(filepath)

        if not args.silent:
            console.print(f"\n[bold]{'=' * 60}[/bold]")
            console.print(f"[bold green]TOTAL UNIQUE SUBDOMAINS: {len(all_subdomains)}[/bold green]")
            console.print(f"\n[bold]Output saved to:[/bold]")
            for f in saved_files:
                console.print(f"  [cyan]{f}[/cyan]")
        else:
            # Silent mode - just print subdomains
            for sub in sorted(all_subdomains):
                print(sub)

        all_results[domain] = all_subdomains

    return all_results


def main():
    """Main entry point."""
    args = parse_args()
    config = Config.load()

    # Apply CLI overrides to config
    config.timeout = args.timeout
    config.brute_force_threads = args.threads
    config.retry_count = args.retries

    if not args.silent:
        console.print(BANNER)

    # Show sources
    if args.show_sources:
        available = config.get_available_sources()
        console.print("[bold]Available Sources:[/bold]")
        for source in available:
            console.print(f"  [green]+[/green] {source}")
        console.print(f"\n[bold]Total:[/bold] {len(available)} sources configured")
        console.print("\n[dim]Set API keys as environment variables or in ~/.subcollector/config.json[/dim]")
        sys.exit(0)

    if args.show_config:
        console.print("[bold]Current Configuration:[/bold]")
        console.print(f"  Timeout: {config.timeout}s")
        console.print(f"  Threads: {config.brute_force_threads}")
        console.print(f"  Resolvers: {', '.join(config.dns_resolvers[:4])}")
        console.print(f"\n[bold]API Keys:[/bold]")
        keys = {
            "VirusTotal": config.virustotal_api_key,
            "SecurityTrails": config.securitytrails_api_key,
            "Shodan": config.shodan_api_key,
            "Censys": config.censys_api_id,
            "URLScan": config.urlscan_api_key,
            "BinaryEdge": config.binaryedge_api_key,
            "FullHunt": config.fullhunt_api_key,
            "GitHub": config.github_token,
            "Netlas": config.netlas_api_key,
            "BeVigil": config.bevigil_api_key,
        }
        for name, key in keys.items():
            status = "[green]SET[/green]" if key else "[red]NOT SET[/red]"
            console.print(f"  {name}: {status}")
        sys.exit(0)

    if not args.domain and not args.domain_list:
        console.print("[red]Error: Specify a target with -d <domain> or -dL <file>[/red]")
        sys.exit(1)

    # Enable all methods if --all is specified
    if args.all:
        args.active = True
        args.brute_force = True
        args.permutations = True
        args.recursive = True
        args.zone_transfer = True

    start_time = time.time()

    try:
        results = asyncio.run(run_scan(args, config))
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user[/yellow]")
        sys.exit(1)

    elapsed = time.time() - start_time

    if not args.silent:
        console.print(f"\n[dim]Completed in {elapsed:.2f} seconds[/dim]")


if __name__ == "__main__":
    main()
