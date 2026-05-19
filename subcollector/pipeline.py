"""
Recon Pipeline Module - Automated Full Workflow
================================================
Combines subdomain discovery -> live check (httpx) -> wayback URLs
into a single automated pipeline. One command to rule them all.

Pipeline phases:
1. Subdomain Discovery (passive + active)
2. Live Host Check (httpx-style probing)
3. Wayback URL Extraction (historical URLs)
4. Output consolidation (organized results)

Usage:
  subcollector -d example.com --pipeline
  subcollector -d example.com --pipeline --all --full-analysis
"""

import asyncio
import json
import time
from datetime import datetime
from typing import Set, Dict, List, Optional
from pathlib import Path
from dataclasses import dataclass, field

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich import box

from .config import Config
from .sources.passive import PassiveCollector
from .sources.active import ActiveCollector
from .httpx_probe import HTTPXProbe, ProbeResult
from .waybackurls import WaybackURLs, WaybackURL

import aiohttp

console = Console()


@dataclass
class PipelineResult:
    """Complete pipeline execution result."""
    domain: str
    started_at: str = ""
    completed_at: str = ""
    duration_seconds: float = 0

    # Phase 1: Discovery
    all_subdomains: Set[str] = field(default_factory=set)
    source_stats: Dict[str, int] = field(default_factory=dict)

    # Phase 2: Live Check
    alive_subdomains: Set[str] = field(default_factory=set)
    probe_results: List[ProbeResult] = field(default_factory=list)

    # Phase 3: Wayback
    wayback_urls: Dict[str, List[WaybackURL]] = field(default_factory=dict)
    total_wayback_urls: int = 0

    # Output files
    output_files: Dict[str, str] = field(default_factory=dict)


class ReconPipeline:
    """
    Full automated recon pipeline:
    Subdomains -> Live Hosts -> Wayback URLs

    Designed to replicate common bug bounty workflows in a single tool:
      subfinder | httpx | waybackurls
    """

    def __init__(
        self,
        domain: str,
        config: Config,
        output_dir: str = ".",
        # Discovery settings
        use_active: bool = False,
        brute_force: bool = False,
        wordlist: Optional[str] = None,
        # Probe settings
        probe_concurrency: int = 50,
        probe_timeout: int = 10,
        follow_redirects: bool = True,
        # Wayback settings
        wayback_concurrency: int = 20,
        wayback_timeout: int = 30,
        wayback_categories: Optional[List[str]] = None,
        # General
        threads: int = 100,
        silent: bool = False,
    ):
        self.domain = domain
        self.config = config
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.use_active = use_active
        self.brute_force = brute_force
        self.wordlist = wordlist

        self.probe_concurrency = probe_concurrency
        self.probe_timeout = probe_timeout
        self.follow_redirects = follow_redirects

        self.wayback_concurrency = wayback_concurrency
        self.wayback_timeout = wayback_timeout
        self.wayback_categories = wayback_categories

        self.threads = threads
        self.silent = silent

    async def run(self) -> PipelineResult:
        """Execute the full pipeline."""
        result = PipelineResult(
            domain=self.domain,
            started_at=datetime.now().isoformat(),
        )
        start_time = time.time()

        if not self.silent:
            console.print(Panel(
                f"[bold cyan]RECON PIPELINE[/bold cyan]\n"
                f"Target: [bold]{self.domain}[/bold]\n"
                f"Phases: Discovery -> Live Check -> Wayback URLs",
                title="SubCollector Pipeline",
                border_style="cyan",
            ))

        # ===== PHASE 1: SUBDOMAIN DISCOVERY =====
        if not self.silent:
            console.print("\n[bold green]Phase 1/3: Subdomain Discovery[/bold green]")

        all_subdomains = await self._phase_discovery()
        result.all_subdomains = all_subdomains

        if not self.silent:
            console.print(f"  [green]Found {len(all_subdomains)} unique subdomains[/green]")

        # Save subdomains
        subs_file = self.output_dir / f"{self.domain}_subdomains.txt"
        with open(subs_file, "w") as f:
            for sub in sorted(all_subdomains):
                f.write(sub + "\n")
        result.output_files["subdomains"] = str(subs_file)

        if not all_subdomains:
            if not self.silent:
                console.print("[yellow]No subdomains found. Pipeline stopped.[/yellow]")
            return result

        # ===== PHASE 2: LIVE HOST CHECK (HTTPX) =====
        if not self.silent:
            console.print(f"\n[bold green]Phase 2/3: Live Host Check ({len(all_subdomains)} targets)[/bold green]")

        alive_subs, probe_results = await self._phase_httpx(all_subdomains)
        result.alive_subdomains = alive_subs
        result.probe_results = probe_results

        if not self.silent:
            console.print(f"  [green]{len(alive_subs)}/{len(all_subdomains)} hosts are alive[/green]")

            # Show top results
            if probe_results:
                table = Table(title="Live Hosts (Top 25)", box=box.SIMPLE)
                table.add_column("URL", style="cyan", max_width=50)
                table.add_column("Status", justify="center", width=6)
                table.add_column("Title", max_width=30)
                table.add_column("Tech", max_width=20)
                table.add_column("Time", justify="right", width=7)

                for p in probe_results[:25]:
                    sc = f"[green]{p.status_code}[/green]" if p.status_code < 400 else \
                         f"[yellow]{p.status_code}[/yellow]" if p.status_code < 500 else \
                         f"[red]{p.status_code}[/red]"
                    table.add_row(
                        p.url[:50],
                        sc,
                        (p.title[:28] + "..") if len(p.title) > 30 else p.title or "-",
                        ", ".join(p.technologies[:2]) or "-",
                        f"{p.response_time_ms:.0f}ms",
                    )
                console.print(table)

        # Save alive hosts
        alive_file = self.output_dir / f"{self.domain}_alive.txt"
        with open(alive_file, "w") as f:
            for p in probe_results:
                f.write(p.to_line() + "\n")
        result.output_files["alive"] = str(alive_file)

        # Save alive URLs only
        alive_urls_file = self.output_dir / f"{self.domain}_alive_urls.txt"
        with open(alive_urls_file, "w") as f:
            for p in probe_results:
                f.write(p.url + "\n")
        result.output_files["alive_urls"] = str(alive_urls_file)

        if not alive_subs:
            if not self.silent:
                console.print("[yellow]No alive hosts found. Skipping wayback phase.[/yellow]")
            return result

        # ===== PHASE 3: WAYBACK URLS =====
        if not self.silent:
            console.print(f"\n[bold green]Phase 3/3: Wayback URL Extraction ({len(alive_subs)} hosts)[/bold green]")

        wayback_results = await self._phase_wayback(alive_subs)
        result.wayback_urls = wayback_results

        total_urls = sum(len(urls) for urls in wayback_results.values())
        result.total_wayback_urls = total_urls

        if not self.silent:
            console.print(f"  [green]Extracted {total_urls} historical URLs from {len(wayback_results)} hosts[/green]")

            # Show category breakdown
            from collections import defaultdict
            categories = defaultdict(int)
            for urls in wayback_results.values():
                for wu in urls:
                    categories[wu.category] += 1

            if categories:
                cat_table = Table(title="URL Categories", box=box.SIMPLE)
                cat_table.add_column("Category", style="cyan")
                cat_table.add_column("Count", justify="right", style="green")
                for cat, count in sorted(categories.items(), key=lambda x: x[1], reverse=True):
                    cat_table.add_row(cat, str(count))
                console.print(cat_table)

        # Save wayback URLs
        wayback_handler = WaybackURLs()
        saved = wayback_handler.save_urls(wayback_results, str(self.output_dir), self.domain)
        result.output_files.update({f"wayback_{k}": v for k, v in saved.items()})

        # ===== COMPLETE =====
        result.completed_at = datetime.now().isoformat()
        result.duration_seconds = time.time() - start_time

        if not self.silent:
            console.print(f"\n[bold]{'=' * 60}[/bold]")
            console.print(Panel(
                f"[bold green]PIPELINE COMPLETE[/bold green]\n\n"
                f"  Subdomains found:  [cyan]{len(all_subdomains)}[/cyan]\n"
                f"  Alive hosts:       [cyan]{len(alive_subs)}[/cyan]\n"
                f"  Wayback URLs:      [cyan]{total_urls}[/cyan]\n"
                f"  Duration:          [cyan]{result.duration_seconds:.1f}s[/cyan]\n\n"
                f"[bold]Output files:[/bold]",
                title="Results",
                border_style="green",
            ))
            for name, path in result.output_files.items():
                console.print(f"  [dim]{name}:[/dim] [cyan]{path}[/cyan]")

        # Save pipeline summary JSON
        summary = {
            "domain": self.domain,
            "started_at": result.started_at,
            "completed_at": result.completed_at,
            "duration_seconds": result.duration_seconds,
            "subdomains_found": len(all_subdomains),
            "alive_hosts": len(alive_subs),
            "wayback_urls": total_urls,
            "output_files": result.output_files,
        }
        summary_file = self.output_dir / f"{self.domain}_pipeline_summary.json"
        with open(summary_file, "w") as f:
            json.dump(summary, f, indent=2)
        result.output_files["pipeline_summary"] = str(summary_file)

        return result

    # ========================
    # PIPELINE PHASES
    # ========================

    async def _phase_discovery(self) -> Set[str]:
        """Phase 1: Discover subdomains."""
        all_subdomains = set()

        timeout_obj = aiohttp.ClientTimeout(total=self.config.timeout)
        connector = aiohttp.TCPConnector(ssl=False, limit=self.config.max_concurrent)

        async with aiohttp.ClientSession(
            timeout=timeout_obj, connector=connector,
            headers={"User-Agent": self.config.user_agent}
        ) as session:
            collector = PassiveCollector(self.domain, self.config, session)

            with Progress(
                SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                BarColumn(), TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                console=console, disable=self.silent,
            ) as progress:
                task = progress.add_task("[cyan]Passive enumeration...", total=100)
                passive_results = await collector.collect_all()
                progress.update(task, completed=100)

            all_subdomains.update(passive_results)

        # Active enumeration if enabled
        if self.use_active or self.brute_force:
            active = ActiveCollector(self.domain, self.config)

            if self.brute_force:
                with Progress(
                    SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                    console=console, disable=self.silent,
                ) as progress:
                    task = progress.add_task("[cyan]DNS brute force...", total=None)
                    bf_results = await active.brute_force(
                        wordlist_file=self.wordlist,
                        concurrency=self.threads,
                    )
                    progress.update(task, completed=100, total=100)
                all_subdomains.update(bf_results)

            if self.use_active:
                # SPF/TXT mining
                spf = await active.spf_txt_mining()
                all_subdomains.update(spf)

        return all_subdomains

    async def _phase_httpx(self, subdomains: Set[str]) -> Tuple[Set[str], List[ProbeResult]]:
        """Phase 2: Check which subdomains are alive."""
        prober = HTTPXProbe(
            concurrency=self.probe_concurrency,
            timeout=self.probe_timeout,
            follow_redirects=self.follow_redirects,
            extract_title=True,
            extract_tech=True,
        )

        with Progress(
            SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
            BarColumn(), TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            console=console, disable=self.silent,
        ) as progress:
            task = progress.add_task(f"[cyan]Probing {len(subdomains)} hosts...", total=100)
            results = await prober.probe_all(subdomains)
            progress.update(task, completed=100)

        alive = HTTPXProbe.filter_alive(results)
        return alive, results

    async def _phase_wayback(self, subdomains: Set[str]) -> Dict[str, List[WaybackURL]]:
        """Phase 3: Extract historical URLs."""
        wayback = WaybackURLs(
            concurrency=self.wayback_concurrency,
            timeout=self.wayback_timeout,
        )

        with Progress(
            SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
            BarColumn(), TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            console=console, disable=self.silent,
        ) as progress:
            task = progress.add_task(f"[cyan]Fetching wayback URLs for {len(subdomains)} hosts...", total=100)

            if self.wayback_categories:
                results = await wayback.fetch_urls(subdomains, filter_categories=self.wayback_categories)
            else:
                results = await wayback.fetch_urls(subdomains)

            progress.update(task, completed=100)

        return results


# Convenience function for quick pipeline execution
async def quick_pipeline(
    domain: str,
    output_dir: str = ".",
    active: bool = False,
    brute_force: bool = False,
    wordlist: Optional[str] = None,
    silent: bool = False,
) -> PipelineResult:
    """Quick one-call pipeline execution."""
    config = Config.load()
    pipeline = ReconPipeline(
        domain=domain,
        config=config,
        output_dir=output_dir,
        use_active=active,
        brute_force=brute_force,
        wordlist=wordlist,
        silent=silent,
    )
    return await pipeline.run()
