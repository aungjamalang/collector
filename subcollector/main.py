#!/usr/bin/env python3
"""
SubCollector - The Ultimate Subdomain Collector
==============================================

A comprehensive subdomain enumeration tool that combines 25+ passive and active
sources with post-discovery analysis, intelligence gathering, and workflow automation.

Usage:
  subcollector -d example.com
  subcollector -d example.com --all
  subcollector -d example.com --takeover --probe --ports
  subcollector -d example.com --intelligence --notify
"""

import argparse
import asyncio
import sys
import time
import json
from pathlib import Path
from typing import Set

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich import box

from .config import Config
from .sources.passive import PassiveCollector
from .sources.active import ActiveCollector
from .resolver import SubdomainResolver
from .output import OutputHandler
from .analyzer import SubdomainAnalyzer, TakeoverStatus
from .intelligence import IntelligenceEngine
from .workflow import (
    NotificationConfig, NotificationManager,
    ScanDatabase, CheckpointManager, RateLimiter, PluginManager,
)


console = Console()

BANNER = """
[bold cyan]
  ____        _      ____      _ _           _             
 / ___| _   _| |__  / ___|___ | | | ___  ___| |_ ___  _ __ 
 \\___ \\| | | | '_ \\| |   / _ \\| | |/ _ \\/ __| __/ _ \\| '__|
  ___) | |_| | |_) | |__| (_) | | |  __/ (__| || (_) | |   
 |____/ \\__,_|_.__/ \\____\\___/|_|_|\\___|\\___|\\__\\___/|_|   
[/bold cyan]
[dim]The Ultimate Subdomain Collector - v2.0.0[/dim]
[dim]25+ Sources | Passive & Active | Analysis & Intelligence[/dim]
"""


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="SubCollector - The Ultimate Subdomain Collector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Target
    target = parser.add_argument_group("Target")
    target.add_argument("-d", "--domain", help="Target domain")
    target.add_argument("-dL", "--domain-list", help="File with list of domains")

    # Scan modes
    modes = parser.add_argument_group("Scan Modes")
    modes.add_argument("--passive", action="store_true", default=True,
                       help="Passive enumeration (default)")
    modes.add_argument("--active", action="store_true",
                       help="Include active enumeration")
    modes.add_argument("--brute-force", action="store_true",
                       help="DNS brute force")
    modes.add_argument("--permutations", action="store_true",
                       help="Permutation scanning")
    modes.add_argument("--recursive", action="store_true",
                       help="Recursive enumeration")
    modes.add_argument("--zone-transfer", action="store_true",
                       help="Attempt zone transfer")
    modes.add_argument("--nsec-walk", action="store_true",
                       help="DNSSEC NSEC walking")
    modes.add_argument("--vhost", action="store_true",
                       help="Virtual host fuzzing")
    modes.add_argument("--js-scrape", action="store_true",
                       help="JavaScript/source scraping")
    modes.add_argument("--spf-mine", action="store_true",
                       help="SPF/TXT/SRV record mining")
    modes.add_argument("--reverse-ip", action="store_true",
                       help="Reverse IP lookup")
    modes.add_argument("--all", action="store_true",
                       help="Enable ALL enumeration methods")

    # Wordlist
    wordlist = parser.add_argument_group("Wordlist")
    wordlist.add_argument("-w", "--wordlist", help="Custom wordlist file")

    # Resolution
    resolution = parser.add_argument_group("Resolution")
    resolution.add_argument("--resolve", action="store_true",
                           help="Resolve all subdomains")
    resolution.add_argument("--alive-only", action="store_true",
                           help="Only show alive subdomains")
    resolution.add_argument("--filter-wildcards", action="store_true",
                           default=True, help="Filter wildcards")

    # Analysis
    analysis = parser.add_argument_group("Analysis")
    analysis.add_argument("--probe", action="store_true",
                         help="HTTP probe (status, title, tech)")
    analysis.add_argument("--takeover", action="store_true",
                         help="Subdomain takeover detection")
    analysis.add_argument("--ports", action="store_true",
                         help="Port scanning")
    analysis.add_argument("--waf", action="store_true",
                         help="WAF detection")
    analysis.add_argument("--screenshots", action="store_true",
                         help="Capture screenshots")
    analysis.add_argument("--full-analysis", action="store_true",
                         help="Run all analysis modules")

    # Pipeline (httpx + waybackurls)
    pipeline_grp = parser.add_argument_group("Pipeline (httpx + waybackurls)")
    pipeline_grp.add_argument("--pipeline", action="store_true",
                             help="Run full pipeline: subdomains -> httpx -> waybackurls")
    pipeline_grp.add_argument("--httpx", action="store_true",
                             help="Run httpx-style live host probing on results")
    pipeline_grp.add_argument("--httpx-ports", type=str, default=None,
                             help="Custom ports for httpx (comma-separated, e.g. 80,443,8080)")
    pipeline_grp.add_argument("--httpx-filter-codes", type=str, default=None,
                             help="Only show these status codes (comma-separated)")
    pipeline_grp.add_argument("--httpx-exclude-codes", type=str, default=None,
                             help="Exclude these status codes (comma-separated)")
    pipeline_grp.add_argument("--waybackurls", action="store_true",
                             help="Extract historical URLs from Wayback Machine for alive hosts")
    pipeline_grp.add_argument("--wayback-filter", type=str, default=None,
                             help="Filter wayback by category (js,api,config,backup,sensitive,auth,params)")

    # Intelligence
    intel = parser.add_argument_group("Intelligence")
    intel.add_argument("--intelligence", action="store_true",
                      help="Run all intelligence modules")
    intel.add_argument("--asn", action="store_true",
                      help="ASN mapping")
    intel.add_argument("--cdn", action="store_true",
                      help="CDN detection")
    intel.add_argument("--cloud", action="store_true",
                      help="Cloud provider detection")
    intel.add_argument("--track-changes", action="store_true",
                      help="Track changes from previous scans")
    intel.add_argument("--scope", help="Scope file (JSON with in_scope/out_of_scope)")

    # Workflow
    workflow = parser.add_argument_group("Workflow")
    workflow.add_argument("--notify", action="store_true",
                         help="Send notifications on findings")
    workflow.add_argument("--slack-webhook", help="Slack webhook URL")
    workflow.add_argument("--discord-webhook", help="Discord webhook URL")
    workflow.add_argument("--telegram-token", help="Telegram bot token")
    workflow.add_argument("--telegram-chat", help="Telegram chat ID")
    workflow.add_argument("--resume", action="store_true",
                         help="Resume previous interrupted scan")
    workflow.add_argument("--db", help="SQLite database path")
    workflow.add_argument("--plugins", action="store_true",
                         help="Load and run plugins")
    workflow.add_argument("--create-plugin", help="Create plugin template")
    workflow.add_argument("--schedule", type=float,
                         help="Schedule recurring scans (hours)")

    # Output
    output = parser.add_argument_group("Output")
    output.add_argument("-o", "--output", default=".",
                       help="Output directory")
    output.add_argument("--format",
                       choices=["txt", "json", "csv", "html", "all"],
                       default="txt", help="Output format")
    output.add_argument("--silent", action="store_true",
                       help="Only print subdomains")
    output.add_argument("--no-color", action="store_true",
                       help="Disable color")

    # Performance
    perf = parser.add_argument_group("Performance")
    perf.add_argument("-t", "--threads", type=int, default=100,
                     help="Concurrent threads (default: 100)")
    perf.add_argument("--timeout", type=int, default=30,
                     help="Request timeout (default: 30s)")
    perf.add_argument("--retries", type=int, default=3,
                     help="Retries for failed requests")

    # Info
    info = parser.add_argument_group("Info")
    info.add_argument("--show-sources", action="store_true",
                     help="Show available sources")
    info.add_argument("--show-config", action="store_true",
                     help="Show configuration")
    info.add_argument("--show-plugins", action="store_true",
                     help="Show available plugins")
    info.add_argument("--stats", action="store_true",
                     help="Show scan statistics from database")

    return parser.parse_args()



async def run_scan(args, config: Config):
    """Execute the full subdomain collection pipeline."""
    domains = []
    if args.domain:
        domains = [args.domain.lower().strip()]
    elif args.domain_list:
        with open(args.domain_list) as f:
            domains = [l.strip().lower() for l in f if l.strip() and not l.startswith("#")]

    if not domains:
        console.print("[red]Error: No target specified. Use -d or -dL[/red]")
        sys.exit(1)

    # ===== PIPELINE MODE: shortcut for subdomains -> httpx -> waybackurls =====
    if args.pipeline:
        from .pipeline import ReconPipeline
        for domain in domains:
            wayback_cats = None
            if args.wayback_filter:
                wayback_cats = [c.strip() for c in args.wayback_filter.split(",")]

            pipeline = ReconPipeline(
                domain=domain,
                config=config,
                output_dir=args.output,
                use_active=args.active or args.all,
                brute_force=args.brute_force or args.all,
                wordlist=args.wordlist,
                probe_concurrency=min(args.threads, 50),
                probe_timeout=args.timeout,
                wayback_categories=wayback_cats,
                threads=args.threads,
                silent=args.silent,
            )
            await pipeline.run()
        return {}

    # Initialize workflow components
    db = ScanDatabase(args.db) if args.db else None
    rate_limiter = RateLimiter()
    notifier = None
    if args.notify:
        notif_config = NotificationConfig(
            slack_webhook=args.slack_webhook or os.environ.get("SLACK_WEBHOOK"),
            discord_webhook=args.discord_webhook or os.environ.get("DISCORD_WEBHOOK"),
            telegram_bot_token=args.telegram_token or os.environ.get("TELEGRAM_BOT_TOKEN"),
            telegram_chat_id=args.telegram_chat or os.environ.get("TELEGRAM_CHAT_ID"),
        )
        notifier = NotificationManager(notif_config)

    # Plugin system
    plugin_manager = None
    if args.plugins:
        plugin_manager = PluginManager()
        plugins = plugin_manager.discover_plugins()
        if not args.silent and plugins:
            console.print(f"[green]Loaded {len(plugins)} plugins[/green]")

    all_results = {}

    for domain in domains:
        if not args.silent:
            console.print(f"\n[bold cyan]Target:[/bold cyan] {domain}")
            console.print(f"[dim]{'=' * 60}[/dim]")

        # Start database tracking
        scan_id = db.start_scan(domain) if db else None

        # Check for resume checkpoint
        checkpoint_mgr = CheckpointManager(domain)
        all_subdomains: Set[str] = set()
        source_stats = {}
        errors = {}

        if args.resume and checkpoint_mgr.has_checkpoint():
            if not args.silent:
                console.print("[yellow]Resuming from checkpoint...[/yellow]")
            all_subdomains = checkpoint_mgr.get_discovered_subdomains()
            if not args.silent:
                console.print(f"  Loaded {len(all_subdomains)} from checkpoint")

        # ========== PHASE 1: PASSIVE ENUMERATION ==========
        if not args.silent:
            console.print("\n[bold green][+] Phase 1: Passive Enumeration[/bold green]")

        import aiohttp
        timeout_obj = aiohttp.ClientTimeout(total=config.timeout)
        connector = aiohttp.TCPConnector(ssl=False, limit=config.max_concurrent)

        async with aiohttp.ClientSession(
            timeout=timeout_obj, connector=connector,
            headers={"User-Agent": config.user_agent}
        ) as session:
            collector = PassiveCollector(domain, config, session)

            with Progress(
                SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                BarColumn(), TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                console=console, disable=args.silent,
            ) as progress:
                task = progress.add_task("[cyan]Querying passive sources...", total=100)
                passive_results = await collector.collect_all()
                progress.update(task, completed=100)

            all_subdomains.update(passive_results)
            source_stats.update({name: len(subs) for name, subs in collector.results.items()})
            errors.update(collector.errors)

        # Run plugins
        if plugin_manager:
            plugin_results = await plugin_manager.run_all_plugins(domain, config.__dict__)
            for pname, psubs in plugin_results.items():
                all_subdomains.update(psubs)
                source_stats[f"Plugin:{pname}"] = len(psubs)

        if not args.silent:
            table = Table(title="Source Results", box=box.ROUNDED)
            table.add_column("Source", style="cyan")
            table.add_column("Found", justify="right", style="green")
            table.add_column("Status", style="yellow")
            for source, count in sorted(source_stats.items(), key=lambda x: x[1], reverse=True):
                status = "[green]OK[/green]" if source not in errors else f"[red]{errors[source][:30]}[/red]"
                table.add_row(source, str(count), status)
            console.print(table)
            console.print(f"\n[bold]Passive total:[/bold] [green]{len(all_subdomains)}[/green] unique subdomains")

        # Save checkpoint after passive phase
        checkpoint_mgr.save_checkpoint(all_subdomains, list(source_stats.keys()), phase="passive")

        # ========== PHASE 2: ACTIVE ENUMERATION ==========
        if args.active or args.all:
            if not args.silent:
                console.print("\n[bold green][+] Phase 2: Active Enumeration[/bold green]")

            active = ActiveCollector(domain, config)

            # Zone Transfer
            if args.zone_transfer or args.all:
                if not args.silent:
                    console.print("  [dim]Zone transfer...[/dim]")
                zt = await active.zone_transfer()
                if zt:
                    all_subdomains.update(zt)
                    source_stats["Zone Transfer"] = len(zt)
                    if not args.silent:
                        console.print(f"  [green]Zone transfer: {len(zt)} subdomains[/green]")

            # NSEC Walking
            if args.nsec_walk or args.all:
                if not args.silent:
                    console.print("  [dim]DNSSEC NSEC walking...[/dim]")
                nsec = await active.nsec_walk()
                new_nsec = nsec - all_subdomains
                all_subdomains.update(nsec)
                source_stats["NSEC Walk"] = len(new_nsec)
                if not args.silent:
                    console.print(f"  [green]NSEC walk: {len(new_nsec)} new[/green]")

            # DNS Brute Force
            if args.brute_force or args.active or args.all:
                if not args.silent:
                    console.print("  [dim]DNS brute force...[/dim]")
                with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                             console=console, disable=args.silent) as progress:
                    task = progress.add_task("[cyan]Brute forcing...", total=None)
                    bf = await active.brute_force(wordlist_file=args.wordlist, concurrency=args.threads)
                    progress.update(task, completed=100, total=100)
                new_bf = bf - all_subdomains
                all_subdomains.update(bf)
                source_stats["DNS Brute Force"] = len(new_bf)
                if not args.silent:
                    console.print(f"  [green]Brute force: {len(new_bf)} new[/green]")

            # SPF/TXT Mining
            if args.spf_mine or args.all:
                if not args.silent:
                    console.print("  [dim]SPF/TXT record mining...[/dim]")
                spf = await active.spf_txt_mining()
                new_spf = spf - all_subdomains
                all_subdomains.update(spf)
                source_stats["SPF/TXT Mining"] = len(new_spf)
                if not args.silent:
                    console.print(f"  [green]SPF/TXT: {len(new_spf)} new[/green]")

            # Reverse IP
            if args.reverse_ip or args.all:
                if not args.silent:
                    console.print("  [dim]Reverse IP lookup...[/dim]")
                rip = await active.reverse_ip_lookup(all_subdomains)
                new_rip = rip - all_subdomains
                all_subdomains.update(rip)
                source_stats["Reverse IP"] = len(new_rip)
                if not args.silent:
                    console.print(f"  [green]Reverse IP: {len(new_rip)} new[/green]")

            # Permutations
            if args.permutations or args.all:
                if not args.silent:
                    console.print("  [dim]Permutation scanning...[/dim]")
                perm = await active.permutation_scan(all_subdomains, concurrency=args.threads)
                all_subdomains.update(perm)
                source_stats["Permutations"] = len(perm)
                if not args.silent:
                    console.print(f"  [green]Permutations: {len(perm)} new[/green]")

            # Recursive
            if args.recursive or args.all:
                if not args.silent:
                    console.print("  [dim]Recursive enumeration...[/dim]")
                rec = await active.recursive_enum(all_subdomains)
                all_subdomains.update(rec)
                source_stats["Recursive"] = len(rec)
                if not args.silent:
                    console.print(f"  [green]Recursive: {len(rec)} new[/green]")

            # vHost Fuzzing
            if args.vhost or args.all:
                if not args.silent:
                    console.print("  [dim]Virtual host fuzzing...[/dim]")
                vhost = await active.vhost_fuzzing()
                new_vhost = vhost - all_subdomains
                all_subdomains.update(vhost)
                source_stats["vHost Fuzzing"] = len(new_vhost)
                if not args.silent:
                    console.print(f"  [green]vHost: {len(new_vhost)} new[/green]")

            # JS Scraping
            if args.js_scrape or args.all:
                if not args.silent:
                    console.print("  [dim]JavaScript scraping...[/dim]")
                js = await active.js_scraping(all_subdomains)
                new_js = js - all_subdomains
                all_subdomains.update(js)
                source_stats["JS Scraping"] = len(new_js)
                if not args.silent:
                    console.print(f"  [green]JS scrape: {len(new_js)} new[/green]")

            if not args.silent:
                console.print(f"\n[bold]After active:[/bold] [green]{len(all_subdomains)}[/green] total")

        # Save checkpoint after active phase
        checkpoint_mgr.save_checkpoint(all_subdomains, list(source_stats.keys()), phase="active")

        # ========== PHASE 3: RESOLUTION ==========
        resolved = None
        if args.resolve or args.alive_only:
            if not args.silent:
                console.print(f"\n[bold green][+] Phase 3: Resolving {len(all_subdomains)} subdomains[/bold green]")
            resolver = SubdomainResolver(domain, config.dns_resolvers, concurrency=args.threads)
            wildcard = await resolver.detect_wildcard()
            if wildcard and not args.silent:
                console.print("  [yellow]Wildcard DNS detected - filtering[/yellow]")
            with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                         BarColumn(), TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                         console=console, disable=args.silent) as progress:
                task = progress.add_task("[cyan]Resolving...", total=100)
                resolved = await resolver.resolve_all(all_subdomains, filter_wildcards=args.filter_wildcards)
                progress.update(task, completed=100)
            alive = [r for r in resolved if r.is_alive]
            if not args.silent:
                console.print(f"  [green]{len(alive)}/{len(all_subdomains)} alive[/green]")
            if args.alive_only:
                all_subdomains = {r.subdomain for r in alive}

        # ========== PHASE 4: ANALYSIS ==========
        probe_results = None
        takeover_results = None
        port_results = None
        waf_results = None

        if args.probe or args.takeover or args.ports or args.waf or args.screenshots or args.full_analysis:
            if not args.silent:
                console.print(f"\n[bold green][+] Phase 4: Analysis[/bold green]")

            analyzer = SubdomainAnalyzer(domain, concurrency=args.threads)

            # HTTP Probing
            if args.probe or args.full_analysis:
                if not args.silent:
                    console.print("  [dim]HTTP probing...[/dim]")
                probe_results = await analyzer.http_probe(all_subdomains)
                alive_probes = [p for p in probe_results if p.is_alive]
                if not args.silent:
                    console.print(f"  [green]Probed: {len(alive_probes)} alive web hosts[/green]")

                    # Show probe results table
                    if alive_probes:
                        ptable = Table(title="HTTP Probe Results (Top 20)", box=box.SIMPLE)
                        ptable.add_column("Subdomain", style="cyan", max_width=40)
                        ptable.add_column("Status", justify="center")
                        ptable.add_column("Title", max_width=30)
                        ptable.add_column("Server", max_width=15)
                        ptable.add_column("Tech", max_width=20)
                        for p in sorted(alive_probes, key=lambda x: x.subdomain)[:20]:
                            status_style = "green" if p.status_code < 400 else "yellow" if p.status_code < 500 else "red"
                            ptable.add_row(
                                p.subdomain, f"[{status_style}]{p.status_code}[/{status_style}]",
                                p.title[:30] if p.title else "-",
                                p.server[:15] if p.server else "-",
                                ", ".join(p.technologies[:3]) if p.technologies else "-",
                            )
                        console.print(ptable)

            # Subdomain Takeover
            if args.takeover or args.full_analysis:
                if not args.silent:
                    console.print("  [dim]Checking subdomain takeover...[/dim]")
                takeover_results = await analyzer.check_takeover(all_subdomains)
                vulnerable = [t for t in takeover_results if t.status == TakeoverStatus.VULNERABLE]
                potential = [t for t in takeover_results if t.status == TakeoverStatus.POTENTIALLY_VULNERABLE]
                if not args.silent:
                    if vulnerable:
                        console.print(f"  [bold red]VULNERABLE: {len(vulnerable)} subdomains![/bold red]")
                        for v in vulnerable:
                            console.print(f"    [red]! {v.subdomain} -> {v.service} ({v.evidence})[/red]")
                    if potential:
                        console.print(f"  [yellow]Potentially vulnerable: {len(potential)}[/yellow]")
                    if not vulnerable and not potential:
                        console.print("  [green]No takeover vulnerabilities found[/green]")

                # Send notification for takeovers
                if notifier and vulnerable:
                    for v in vulnerable:
                        await notifier.notify_takeover_found(domain, v.subdomain, v.service)

            # Port Scanning
            if args.ports or args.full_analysis:
                if not args.silent:
                    console.print("  [dim]Port scanning...[/dim]")
                port_results = await analyzer.port_scan(all_subdomains)
                hosts_with_ports = [p for p in port_results if p.open_ports]
                if not args.silent:
                    console.print(f"  [green]{len(hosts_with_ports)} hosts with open ports[/green]")

            # WAF Detection
            if args.waf or args.full_analysis:
                if not args.silent:
                    console.print("  [dim]WAF detection...[/dim]")
                waf_results = await analyzer.detect_waf(all_subdomains)
                waf_hosts = [w for w in waf_results if w.has_waf]
                if not args.silent:
                    console.print(f"  [green]{len(waf_hosts)} hosts behind WAF[/green]")
                    if waf_hosts:
                        waf_summary = {}
                        for w in waf_hosts:
                            waf_summary[w.waf_name] = waf_summary.get(w.waf_name, 0) + 1
                        for waf_name, count in sorted(waf_summary.items(), key=lambda x: x[1], reverse=True):
                            console.print(f"    {waf_name}: {count}")

            # Screenshots
            if args.screenshots or args.full_analysis:
                if not args.silent:
                    console.print("  [dim]Capturing screenshots...[/dim]")
                screenshot_dir = str(Path(args.output) / "screenshots")
                screenshots = await analyzer.capture_screenshots(all_subdomains, screenshot_dir)
                if not args.silent:
                    console.print(f"  [green]{len(screenshots)} screenshots saved[/green]")



        # ========== PHASE 5: INTELLIGENCE ==========
        asn_data = None
        cdn_data = None
        cloud_data = None
        changes = None

        if args.intelligence or args.asn or args.cdn or args.cloud or args.track_changes:
            if not args.silent:
                console.print(f"\n[bold green][+] Phase 5: Intelligence[/bold green]")

            intel = IntelligenceEngine(domain, concurrency=args.threads)

            # ASN Mapping
            if args.asn or args.intelligence:
                if not args.silent:
                    console.print("  [dim]ASN mapping...[/dim]")
                asn_data = await intel.map_asn(all_subdomains)
                unique_asns = set()
                for info in asn_data.values():
                    if info.asn:
                        unique_asns.add(f"{info.asn} ({info.asn_name})")
                if not args.silent:
                    console.print(f"  [green]{len(unique_asns)} unique ASNs[/green]")
                    for asn_str in list(unique_asns)[:10]:
                        console.print(f"    {asn_str}")

            # CDN Detection
            if args.cdn or args.intelligence:
                if not args.silent:
                    console.print("  [dim]CDN detection...[/dim]")
                cdn_data = await intel.detect_cdn(all_subdomains)
                cdn_hosts = [c for c in cdn_data if c.is_cdn]
                if not args.silent:
                    console.print(f"  [green]{len(cdn_hosts)} behind CDN[/green]")
                    cdn_summary = {}
                    for c in cdn_hosts:
                        cdn_summary[c.cdn_name] = cdn_summary.get(c.cdn_name, 0) + 1
                    for cdn_name, count in sorted(cdn_summary.items(), key=lambda x: x[1], reverse=True):
                        console.print(f"    {cdn_name}: {count}")

            # Cloud Provider Detection
            if args.cloud or args.intelligence:
                if not args.silent:
                    console.print("  [dim]Cloud provider detection...[/dim]")
                cloud_data = await intel.detect_cloud(all_subdomains)
                if not args.silent:
                    cloud_summary = {}
                    for c in cloud_data:
                        key = f"{c.provider}" + (f" ({c.service})" if c.service else "")
                        cloud_summary[key] = cloud_summary.get(key, 0) + 1
                    console.print(f"  [green]{len(cloud_data)} on cloud infrastructure[/green]")
                    for name, count in sorted(cloud_summary.items(), key=lambda x: x[1], reverse=True):
                        console.print(f"    {name}: {count}")

            # Historical Change Tracking
            if args.track_changes or args.intelligence:
                if not args.silent:
                    console.print("  [dim]Tracking changes...[/dim]")
                changes = await intel.track_changes(all_subdomains)
                if not args.silent:
                    console.print(f"  [green]New: {len(changes['new'])} | Removed: {len(changes['removed'])} | Unchanged: {len(changes['unchanged'])}[/green]")
                    if changes['new']:
                        console.print("  [cyan]New subdomains:[/cyan]")
                        for ns in changes['new'][:10]:
                            console.print(f"    + {ns}")
                        if len(changes['new']) > 10:
                            console.print(f"    ... +{len(changes['new']) - 10} more")

            # Scope Validation
            if args.scope:
                if not args.silent:
                    console.print("  [dim]Validating scope...[/dim]")
                scope_config = {}
                if Path(args.scope).exists():
                    with open(args.scope) as f:
                        scope_config = json.load(f)
                scope_results = await intel.validate_scope(
                    all_subdomains,
                    in_scope=scope_config.get("in_scope"),
                    out_of_scope=scope_config.get("out_of_scope"),
                )
                out_of_scope = [s for s in scope_results if not s.in_scope]
                if out_of_scope:
                    all_subdomains -= {s.subdomain for s in out_of_scope}
                    if not args.silent:
                        console.print(f"  [yellow]Removed {len(out_of_scope)} out-of-scope subdomains[/yellow]")

            # Generate intelligence summary
            if args.intelligence:
                summary = await intel.generate_summary(all_subdomains, asn_data, cdn_data, cloud_data)
                if not args.silent:
                    console.print("\n[bold]Infrastructure Summary:[/bold]")
                    console.print(f"  Unique IPs: {summary['infrastructure']['unique_ips']}")
                    console.print(f"  Countries: {', '.join(summary['infrastructure']['countries'][:5])}")

        # ========== PHASE 5.5: HTTPX PROBE (standalone) ==========
        httpx_results = None
        saved_files = []  # Initialize here for httpx/wayback to append to
        if args.httpx and not args.pipeline:
            from .httpx_probe import HTTPXProbe
            if not args.silent:
                console.print(f"\n[bold green][+] HTTPX Live Check ({len(all_subdomains)} targets)[/bold green]")

            # Parse custom ports
            ports = None
            if args.httpx_ports:
                ports = [int(p.strip()) for p in args.httpx_ports.split(",")]

            # Parse filter/exclude codes
            filter_codes = None
            if args.httpx_filter_codes:
                filter_codes = [int(c.strip()) for c in args.httpx_filter_codes.split(",")]
            exclude_codes = None
            if args.httpx_exclude_codes:
                exclude_codes = [int(c.strip()) for c in args.httpx_exclude_codes.split(",")]

            prober = HTTPXProbe(
                concurrency=min(args.threads, 50),
                timeout=args.timeout,
                ports=ports,
                filter_codes=filter_codes,
                exclude_codes=exclude_codes,
                extract_title=True,
                extract_tech=True,
            )

            with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                         BarColumn(), TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                         console=console, disable=args.silent) as progress:
                task = progress.add_task("[cyan]HTTPX probing...", total=100)
                httpx_results = await prober.probe_all(all_subdomains)
                progress.update(task, completed=100)

            alive_hosts = HTTPXProbe.filter_alive(httpx_results)
            if not args.silent:
                console.print(f"  [green]{len(alive_hosts)}/{len(all_subdomains)} alive[/green]")
                # Show summary
                summary = HTTPXProbe.summary(httpx_results)
                if summary["top_technologies"]:
                    console.print(f"  [dim]Top tech: {', '.join(list(summary['top_technologies'].keys())[:5])}[/dim]")

                # Results table
                if httpx_results[:25]:
                    htable = Table(title="HTTPX Results", box=box.SIMPLE)
                    htable.add_column("URL", style="cyan", max_width=50)
                    htable.add_column("Status", justify="center", width=6)
                    htable.add_column("Title", max_width=25)
                    htable.add_column("Server", max_width=12)
                    htable.add_column("Tech", max_width=18)
                    htable.add_column("Time", justify="right", width=7)
                    for p in httpx_results[:25]:
                        sc = f"[green]{p.status_code}[/green]" if p.status_code < 400 else \
                             f"[yellow]{p.status_code}[/yellow]" if p.status_code < 500 else \
                             f"[red]{p.status_code}[/red]"
                        htable.add_row(
                            p.url[:50], sc,
                            (p.title[:23] + "..") if len(p.title) > 25 else p.title or "-",
                            p.server[:12] or "-",
                            ", ".join(p.technologies[:2]) or "-",
                            f"{p.response_time_ms:.0f}ms",
                        )
                    console.print(htable)

            # Save httpx results
            httpx_file = Path(args.output) / f"{domain}_httpx.txt"
            with open(httpx_file, "w") as f:
                for r in httpx_results:
                    f.write(r.to_line() + "\n")
            saved_files.append(str(httpx_file))

            httpx_urls_file = Path(args.output) / f"{domain}_alive_urls.txt"
            with open(httpx_urls_file, "w") as f:
                for r in httpx_results:
                    f.write(r.url + "\n")
            saved_files.append(str(httpx_urls_file))

        # ========== PHASE 5.6: WAYBACK URLS (standalone) ==========
        if args.waybackurls and not args.pipeline:
            from .waybackurls import WaybackURLs
            if not args.silent:
                console.print(f"\n[bold green][+] Wayback URL Extraction[/bold green]")

            # Determine which hosts to scan (alive ones if httpx was run)
            wayback_targets = all_subdomains
            if httpx_results:
                wayback_targets = HTTPXProbe.filter_alive(httpx_results)
                if not args.silent:
                    console.print(f"  [dim]Targeting {len(wayback_targets)} alive hosts[/dim]")

            # Parse category filter
            wayback_cats = None
            if args.wayback_filter:
                wayback_cats = [c.strip() for c in args.wayback_filter.split(",")]

            wayback = WaybackURLs(
                concurrency=20,
                timeout=args.timeout,
            )

            with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                         BarColumn(), TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                         console=console, disable=args.silent) as progress:
                task = progress.add_task("[cyan]Fetching wayback URLs...", total=100)
                wayback_results = await wayback.fetch_urls(wayback_targets, filter_categories=wayback_cats)
                progress.update(task, completed=100)

            total_urls = sum(len(urls) for urls in wayback_results.values())
            if not args.silent:
                console.print(f"  [green]Extracted {total_urls} URLs from {len(wayback_results)} hosts[/green]")
                # Show category summary
                wb_summary = WaybackURLs.get_summary(wayback_results)
                if wb_summary["categories"]:
                    from collections import defaultdict
                    cat_table = Table(title="Wayback URL Categories", box=box.SIMPLE)
                    cat_table.add_column("Category", style="cyan")
                    cat_table.add_column("Count", justify="right", style="green")
                    for cat, count in wb_summary["categories"].items():
                        cat_table.add_row(cat, str(count))
                    console.print(cat_table)

                if wb_summary["interesting_parameters"]:
                    console.print(f"  [yellow]Interesting params: {', '.join(list(wb_summary['interesting_parameters'].keys())[:10])}[/yellow]")

            # Save wayback results
            wb_saved = wayback.save_urls(wayback_results, args.output, domain)
            saved_files.extend(wb_saved.values())

        # ========== PHASE 6: OUTPUT ==========
        if not args.silent:
            console.print(f"\n[bold]{'=' * 60}[/bold]")
            console.print(f"[bold green]TOTAL UNIQUE SUBDOMAINS: {len(all_subdomains)}[/bold green]")

        output_handler = OutputHandler(domain, args.output)

        if args.format == "txt" or args.format == "all":
            saved_files.append(output_handler.save_text(all_subdomains))
        if args.format == "json" or args.format == "all":
            saved_files.append(output_handler.save_json(all_subdomains, resolved, source_stats))
        if (args.format == "csv" or args.format == "all") and resolved:
            saved_files.append(output_handler.save_csv(resolved))
        if args.format == "html" or args.format == "all":
            saved_files.append(output_handler.save_html_report(
                all_subdomains, resolved, source_stats, errors
            ))

        if not args.silent:
            console.print(f"\n[bold]Output:[/bold]")
            for f in saved_files:
                console.print(f"  [cyan]{f}[/cyan]")
        else:
            for sub in sorted(all_subdomains):
                print(sub)

        # Save to database
        if db:
            db.save_subdomains(domain, all_subdomains)
            previous = db.get_previous_subdomains(domain)
            new_count = len(all_subdomains - previous)
            db.complete_scan(scan_id, len(all_subdomains), new_count, list(source_stats.keys()))

        # Send completion notification
        if notifier:
            new_count = len(changes['new']) if changes else len(all_subdomains)
            await notifier.notify_scan_complete(domain, len(all_subdomains), new_count)
            if changes and changes['new']:
                await notifier.notify_new_subdomains(domain, changes['new'])

        # Clear checkpoint on successful completion
        checkpoint_mgr.clear_checkpoint()

        all_results[domain] = all_subdomains

    return all_results


def main():
    """Main entry point."""
    import os
    args = parse_args()
    config = Config.load()

    # Apply CLI overrides
    config.timeout = args.timeout
    config.brute_force_threads = args.threads
    config.retry_count = args.retries

    if not args.silent:
        console.print(BANNER)

    # Handle info commands
    if args.show_sources:
        available = config.get_available_sources()
        console.print("[bold]Available Sources:[/bold]")
        for s in available:
            console.print(f"  [green]+[/green] {s}")
        console.print(f"\nTotal: {len(available)} sources")
        sys.exit(0)

    if args.show_config:
        console.print("[bold]Configuration:[/bold]")
        console.print(f"  Timeout: {config.timeout}s | Threads: {config.brute_force_threads}")
        console.print(f"  Resolvers: {', '.join(config.dns_resolvers[:4])}")
        keys = {
            "VirusTotal": config.virustotal_api_key, "SecurityTrails": config.securitytrails_api_key,
            "Shodan": config.shodan_api_key, "Censys": config.censys_api_id,
            "BinaryEdge": config.binaryedge_api_key, "FullHunt": config.fullhunt_api_key,
            "GitHub": config.github_token, "Netlas": config.netlas_api_key,
        }
        for name, key in keys.items():
            status = "[green]SET[/green]" if key else "[red]NOT SET[/red]"
            console.print(f"  {name}: {status}")
        sys.exit(0)

    if args.show_plugins:
        pm = PluginManager()
        plugins = pm.discover_plugins()
        if plugins:
            console.print("[bold]Installed Plugins:[/bold]")
            for p in plugins:
                console.print(f"  [green]+[/green] {p.name} v{p.version} - {p.description}")
        else:
            console.print("[dim]No plugins found. Create one with --create-plugin NAME[/dim]")
        sys.exit(0)

    if args.create_plugin:
        pm = PluginManager()
        path = pm.create_plugin_template(args.create_plugin)
        console.print(f"[green]Plugin template created:[/green] {path}")
        sys.exit(0)

    if args.stats:
        if not args.db:
            console.print("[red]Use --db to specify database path[/red]")
            sys.exit(1)
        db = ScanDatabase(args.db)
        if args.domain:
            stats = db.get_statistics(args.domain)
            console.print(f"[bold]Statistics for {args.domain}:[/bold]")
            for k, v in stats.items():
                console.print(f"  {k}: {v}")
        sys.exit(0)

    if not args.domain and not args.domain_list:
        console.print("[red]Error: Specify target with -d or -dL[/red]")
        sys.exit(1)

    # Enable all if --all
    if args.all:
        args.active = True
        args.brute_force = True
        args.permutations = True
        args.recursive = True
        args.zone_transfer = True
        args.nsec_walk = True
        args.vhost = True
        args.js_scrape = True
        args.spf_mine = True
        args.reverse_ip = True

    if args.full_analysis:
        args.probe = True
        args.takeover = True
        args.ports = True
        args.waf = True
        args.screenshots = True

    if args.intelligence:
        args.asn = True
        args.cdn = True
        args.cloud = True
        args.track_changes = True

    start_time = time.time()

    try:
        results = asyncio.run(run_scan(args, config))
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted[/yellow]")
        sys.exit(1)

    elapsed = time.time() - start_time
    if not args.silent:
        console.print(f"\n[dim]Completed in {elapsed:.2f}s[/dim]")


if __name__ == "__main__":
    main()
