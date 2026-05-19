"""
Workflow & UX Module
====================
Provides operational features for production use:
- Notifications (Slack, Discord, Telegram webhooks)
- Scheduled scanning (cron-like continuous monitoring)
- SQLite database (persistent storage for all scan data)
- Plugin system (extensible custom source modules)
- Resume/Checkpoint (resume interrupted scans)
- Rate limiting (smart per-source throttling)
"""

import asyncio
import json
import os
import sqlite3
import time
import hashlib
import importlib
import importlib.util
from datetime import datetime, timedelta
from typing import Set, Dict, List, Optional, Callable, Any
from dataclasses import dataclass, field
from pathlib import Path

import aiohttp


# ========================
# NOTIFICATIONS
# ========================

@dataclass
class NotificationConfig:
    """Configuration for notification channels."""
    slack_webhook: Optional[str] = None
    discord_webhook: Optional[str] = None
    telegram_bot_token: Optional[str] = None
    telegram_chat_id: Optional[str] = None
    notify_on_new: bool = True
    notify_on_takeover: bool = True
    notify_on_complete: bool = True


class NotificationManager:
    """Send notifications to Slack, Discord, and Telegram."""

    def __init__(self, config: NotificationConfig):
        self.config = config

    async def notify_scan_complete(
        self, domain: str, total: int, new_count: int = 0, duration: float = 0
    ):
        """Send scan completion notification."""
        if not self.config.notify_on_complete:
            return

        message = (
            f"🔍 **SubCollector Scan Complete**\n"
            f"Target: `{domain}`\n"
            f"Total Subdomains: **{total}**\n"
            f"New Discoveries: **{new_count}**\n"
            f"Duration: {duration:.1f}s"
        )
        await self._send_all(message)

    async def notify_new_subdomains(self, domain: str, new_subs: List[str]):
        """Send notification about newly discovered subdomains."""
        if not self.config.notify_on_new or not new_subs:
            return

        subs_preview = "\n".join(f"• `{s}`" for s in new_subs[:20])
        extra = f"\n... and {len(new_subs) - 20} more" if len(new_subs) > 20 else ""

        message = (
            f"🆕 **New Subdomains Found**\n"
            f"Target: `{domain}`\n"
            f"Count: **{len(new_subs)}**\n\n"
            f"{subs_preview}{extra}"
        )
        await self._send_all(message)

    async def notify_takeover_found(self, domain: str, subdomain: str, service: str):
        """Send critical alert for potential subdomain takeover."""
        if not self.config.notify_on_takeover:
            return

        message = (
            f"🚨 **SUBDOMAIN TAKEOVER DETECTED**\n"
            f"Target: `{domain}`\n"
            f"Vulnerable: `{subdomain}`\n"
            f"Service: **{service}**\n"
            f"⚠️ Immediate action recommended!"
        )
        await self._send_all(message)

    async def _send_all(self, message: str):
        """Send message to all configured channels."""
        tasks = []
        if self.config.slack_webhook:
            tasks.append(self._send_slack(message))
        if self.config.discord_webhook:
            tasks.append(self._send_discord(message))
        if self.config.telegram_bot_token and self.config.telegram_chat_id:
            tasks.append(self._send_telegram(message))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _send_slack(self, message: str):
        """Send message to Slack webhook."""
        try:
            timeout = aiohttp.ClientTimeout(total=10)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                # Convert markdown to Slack mrkdwn format
                slack_msg = message.replace("**", "*").replace("`", "`")
                payload = {"text": slack_msg, "mrkdwn": True}
                await session.post(self.config.slack_webhook, json=payload)
        except Exception:
            pass

    async def _send_discord(self, message: str):
        """Send message to Discord webhook."""
        try:
            timeout = aiohttp.ClientTimeout(total=10)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                payload = {"content": message}
                await session.post(self.config.discord_webhook, json=payload)
        except Exception:
            pass

    async def _send_telegram(self, message: str):
        """Send message to Telegram bot."""
        try:
            timeout = aiohttp.ClientTimeout(total=10)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                # Convert to Telegram MarkdownV2
                tg_msg = message.replace("**", "*").replace("`", "`")
                url = f"https://api.telegram.org/bot{self.config.telegram_bot_token}/sendMessage"
                payload = {
                    "chat_id": self.config.telegram_chat_id,
                    "text": tg_msg,
                    "parse_mode": "Markdown",
                }
                await session.post(url, json=payload)
        except Exception:
            pass



# ========================
# SQLITE DATABASE
# ========================

class ScanDatabase:
    """SQLite database for persistent scan data storage."""

    def __init__(self, db_path: str = "subcollector.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self):
        """Initialize database schema."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()

        cursor.executescript("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                total_found INTEGER DEFAULT 0,
                new_found INTEGER DEFAULT 0,
                sources_used TEXT,
                status TEXT DEFAULT 'running',
                config_hash TEXT
            );

            CREATE TABLE IF NOT EXISTS subdomains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                subdomain TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                times_seen INTEGER DEFAULT 1,
                source TEXT,
                ips TEXT,
                cnames TEXT,
                is_alive INTEGER DEFAULT 0,
                http_status INTEGER,
                title TEXT,
                technologies TEXT,
                cdn TEXT,
                cloud_provider TEXT,
                takeover_status TEXT,
                UNIQUE(domain, subdomain)
            );

            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                subdomain TEXT NOT NULL,
                source TEXT,
                discovered_at TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            );

            CREATE INDEX IF NOT EXISTS idx_sub_domain ON subdomains(domain);
            CREATE INDEX IF NOT EXISTS idx_sub_subdomain ON subdomains(subdomain);
            CREATE INDEX IF NOT EXISTS idx_scan_domain ON scans(domain);
            CREATE INDEX IF NOT EXISTS idx_results_scan ON scan_results(scan_id);
        """)
        conn.commit()
        conn.close()

    def start_scan(self, domain: str, config_hash: str = "") -> int:
        """Record the start of a new scan. Returns scan_id."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO scans (domain, started_at, config_hash) VALUES (?, ?, ?)",
            (domain, datetime.now().isoformat(), config_hash)
        )
        scan_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return scan_id

    def complete_scan(self, scan_id: int, total: int, new_count: int, sources: List[str]):
        """Record scan completion."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        cursor.execute(
            """UPDATE scans SET completed_at = ?, total_found = ?, new_found = ?,
               sources_used = ?, status = 'completed' WHERE id = ?""",
            (datetime.now().isoformat(), total, new_count, json.dumps(sources), scan_id)
        )
        conn.commit()
        conn.close()

    def save_subdomains(self, domain: str, subdomains: Set[str], source: str = ""):
        """Save discovered subdomains with upsert logic."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        now = datetime.now().isoformat()

        for sub in subdomains:
            cursor.execute("""
                INSERT INTO subdomains (domain, subdomain, first_seen, last_seen, source)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(domain, subdomain) DO UPDATE SET
                    last_seen = ?,
                    times_seen = times_seen + 1
            """, (domain, sub, now, now, source, now))

        conn.commit()
        conn.close()

    def update_subdomain_info(self, domain: str, subdomain: str, **kwargs):
        """Update subdomain metadata (IPs, technologies, etc.)."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()

        set_clauses = []
        values = []
        for key, value in kwargs.items():
            if hasattr(self, '_valid_columns') or key in [
                'ips', 'cnames', 'is_alive', 'http_status', 'title',
                'technologies', 'cdn', 'cloud_provider', 'takeover_status'
            ]:
                set_clauses.append(f"{key} = ?")
                if isinstance(value, (list, dict)):
                    values.append(json.dumps(value))
                else:
                    values.append(value)

        if set_clauses:
            values.extend([domain, subdomain])
            cursor.execute(
                f"UPDATE subdomains SET {', '.join(set_clauses)} WHERE domain = ? AND subdomain = ?",
                values
            )
            conn.commit()
        conn.close()

    def get_previous_subdomains(self, domain: str) -> Set[str]:
        """Get all previously discovered subdomains for a domain."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        cursor.execute(
            "SELECT subdomain FROM subdomains WHERE domain = ?", (domain,)
        )
        results = {row[0] for row in cursor.fetchall()}
        conn.close()
        return results

    def get_scan_history(self, domain: str, limit: int = 10) -> List[Dict]:
        """Get scan history for a domain."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()
        cursor.execute(
            """SELECT id, started_at, completed_at, total_found, new_found, status
               FROM scans WHERE domain = ? ORDER BY id DESC LIMIT ?""",
            (domain, limit)
        )
        history = []
        for row in cursor.fetchall():
            history.append({
                "id": row[0], "started_at": row[1], "completed_at": row[2],
                "total_found": row[3], "new_found": row[4], "status": row[5],
            })
        conn.close()
        return history

    def get_statistics(self, domain: str) -> Dict:
        """Get overall statistics for a domain."""
        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()

        stats = {}
        cursor.execute("SELECT COUNT(*) FROM subdomains WHERE domain = ?", (domain,))
        stats["total_subdomains"] = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM subdomains WHERE domain = ? AND is_alive = 1", (domain,))
        stats["alive_subdomains"] = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM scans WHERE domain = ?", (domain,))
        stats["total_scans"] = cursor.fetchone()[0]

        cursor.execute(
            "SELECT MIN(first_seen), MAX(last_seen) FROM subdomains WHERE domain = ?",
            (domain,)
        )
        row = cursor.fetchone()
        stats["first_scan"] = row[0]
        stats["last_scan"] = row[1]

        conn.close()
        return stats



# ========================
# SCHEDULED SCANNING
# ========================

class ScheduledScanner:
    """Cron-like continuous monitoring with configurable intervals."""

    def __init__(self, scan_func: Callable, interval_hours: float = 24):
        self.scan_func = scan_func
        self.interval = timedelta(hours=interval_hours)
        self._running = False
        self._task = None

    async def start(self):
        """Start the scheduled scanning loop."""
        self._running = True
        while self._running:
            try:
                await self.scan_func()
            except Exception as e:
                print(f"[Scheduler] Scan error: {e}")
            # Wait for next interval
            await asyncio.sleep(self.interval.total_seconds())

    def stop(self):
        """Stop the scheduled scanning."""
        self._running = False


# ========================
# PLUGIN SYSTEM
# ========================

@dataclass
class PluginInfo:
    """Plugin metadata."""
    name: str
    version: str
    author: str
    description: str
    source_type: str  # "passive" or "active"


class PluginManager:
    """
    Extensible plugin system for custom subdomain sources.

    Plugins are Python files placed in ~/.subcollector/plugins/ directory.
    Each plugin must define:
      - PLUGIN_INFO: dict with name, version, author, description, source_type
      - async def run(domain: str, config: dict) -> Set[str]
    """

    PLUGIN_DIR = Path.home() / ".subcollector" / "plugins"

    def __init__(self):
        self.plugins: Dict[str, Any] = {}
        self.plugin_info: Dict[str, PluginInfo] = {}
        self.PLUGIN_DIR.mkdir(parents=True, exist_ok=True)

    def discover_plugins(self) -> List[PluginInfo]:
        """Discover available plugins in the plugin directory."""
        discovered = []
        if not self.PLUGIN_DIR.exists():
            return discovered

        for filepath in self.PLUGIN_DIR.glob("*.py"):
            if filepath.name.startswith("_"):
                continue
            try:
                spec = importlib.util.spec_from_file_location(
                    filepath.stem, filepath
                )
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)

                if hasattr(module, "PLUGIN_INFO") and hasattr(module, "run"):
                    info_dict = module.PLUGIN_INFO
                    info = PluginInfo(
                        name=info_dict.get("name", filepath.stem),
                        version=info_dict.get("version", "0.0.1"),
                        author=info_dict.get("author", "Unknown"),
                        description=info_dict.get("description", ""),
                        source_type=info_dict.get("source_type", "passive"),
                    )
                    self.plugins[info.name] = module
                    self.plugin_info[info.name] = info
                    discovered.append(info)
            except Exception as e:
                print(f"[Plugin] Failed to load {filepath.name}: {e}")

        return discovered

    async def run_plugin(self, name: str, domain: str, config: dict = None) -> Set[str]:
        """Execute a specific plugin and return discovered subdomains."""
        if name not in self.plugins:
            return set()

        module = self.plugins[name]
        try:
            result = await module.run(domain, config or {})
            if isinstance(result, set):
                return result
            return set(result) if result else set()
        except Exception as e:
            print(f"[Plugin] Error running {name}: {e}")
            return set()

    async def run_all_plugins(self, domain: str, config: dict = None) -> Dict[str, Set[str]]:
        """Run all discovered plugins and return results per plugin."""
        results = {}
        for name in self.plugins:
            subs = await self.run_plugin(name, domain, config)
            results[name] = subs
        return results

    def create_plugin_template(self, name: str) -> str:
        """Create a template plugin file."""
        template = f'''"""
SubCollector Plugin: {name}
Custom subdomain enumeration source.
"""

PLUGIN_INFO = {{
    "name": "{name}",
    "version": "1.0.0",
    "author": "Your Name",
    "description": "Description of what this plugin does",
    "source_type": "passive",  # or "active"
}}


async def run(domain: str, config: dict) -> set:
    """
    Main plugin entry point.

    Args:
        domain: Target domain to enumerate
        config: Configuration dictionary with API keys etc.

    Returns:
        Set of discovered subdomains
    """
    subdomains = set()

    # Your custom enumeration logic here
    # Example:
    # import aiohttp
    # async with aiohttp.ClientSession() as session:
    #     url = f"https://your-api.com/subdomains?domain={{domain}}"
    #     async with session.get(url) as resp:
    #         data = await resp.json()
    #         for item in data:
    #             subdomains.add(item)

    return subdomains
'''
        filepath = self.PLUGIN_DIR / f"{name}.py"
        with open(filepath, "w") as f:
            f.write(template)
        return str(filepath)


# ========================
# RESUME / CHECKPOINT
# ========================

class CheckpointManager:
    """
    Resume interrupted scans using checkpoint files.
    Saves progress periodically so scans can be resumed after interruption.
    """

    CHECKPOINT_DIR = Path.home() / ".subcollector" / "checkpoints"

    def __init__(self, domain: str):
        self.domain = domain
        self.CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)
        self._checkpoint_file = self.CHECKPOINT_DIR / f"{self._safe_filename(domain)}.json"

    def _safe_filename(self, domain: str) -> str:
        """Generate safe filename from domain."""
        return domain.replace(".", "_").replace("/", "_")

    def save_checkpoint(
        self,
        subdomains: Set[str],
        completed_sources: List[str],
        phase: str = "passive",
        metadata: Dict = None,
    ):
        """Save current scan progress."""
        checkpoint = {
            "domain": self.domain,
            "timestamp": datetime.now().isoformat(),
            "phase": phase,
            "subdomains": sorted(subdomains),
            "completed_sources": completed_sources,
            "total_found": len(subdomains),
            "metadata": metadata or {},
        }
        with open(self._checkpoint_file, "w") as f:
            json.dump(checkpoint, f, indent=2)

    def load_checkpoint(self) -> Optional[Dict]:
        """Load previous checkpoint if exists."""
        if not self._checkpoint_file.exists():
            return None
        try:
            with open(self._checkpoint_file) as f:
                data = json.load(f)
            # Check if checkpoint is less than 24 hours old
            ts = datetime.fromisoformat(data["timestamp"])
            if datetime.now() - ts > timedelta(hours=24):
                self.clear_checkpoint()
                return None
            return data
        except (json.JSONDecodeError, KeyError, ValueError):
            return None

    def has_checkpoint(self) -> bool:
        """Check if a valid checkpoint exists."""
        return self.load_checkpoint() is not None

    def get_remaining_sources(self, all_sources: List[str]) -> List[str]:
        """Get sources that haven't been completed yet."""
        checkpoint = self.load_checkpoint()
        if not checkpoint:
            return all_sources
        completed = set(checkpoint.get("completed_sources", []))
        return [s for s in all_sources if s not in completed]

    def get_discovered_subdomains(self) -> Set[str]:
        """Get subdomains from checkpoint."""
        checkpoint = self.load_checkpoint()
        if not checkpoint:
            return set()
        return set(checkpoint.get("subdomains", []))

    def clear_checkpoint(self):
        """Remove checkpoint file after successful scan."""
        if self._checkpoint_file.exists():
            self._checkpoint_file.unlink()


# ========================
# RATE LIMITING
# ========================

class RateLimiter:
    """
    Smart rate limiter with per-source throttling.
    Prevents API bans and respects service rate limits.
    """

    # Default rate limits per source (requests per minute)
    DEFAULT_LIMITS = {
        "crt.sh": 10,
        "HackerTarget": 20,
        "AlienVault OTX": 30,
        "Wayback Machine": 15,
        "RapidDNS": 10,
        "Anubis": 20,
        "CertSpotter": 30,
        "ThreatMiner": 10,
        "BufferOver": 20,
        "Omnisint/Crobat": 30,
        "URLScan.io": 60,
        "DNSDumpster": 5,
        "CommonCrawl": 5,
        "Google Dorking": 3,
        "Bing Search": 5,
        "DuckDuckGo": 5,
        "VirusTotal": 4,  # Free tier: 4/min
        "SecurityTrails": 50,
        "Shodan": 10,
        "Censys": 10,
        "BinaryEdge": 30,
        "FullHunt": 30,
        "GitHub": 30,
        "Netlas": 30,
        "BeVigil": 30,
        "ZoomEye": 20,
        "Hunter.io": 10,
    }

    def __init__(self, custom_limits: Optional[Dict[str, int]] = None):
        self.limits = {**self.DEFAULT_LIMITS}
        if custom_limits:
            self.limits.update(custom_limits)
        self._request_times: Dict[str, List[float]] = {}
        self._locks: Dict[str, asyncio.Lock] = {}

    async def acquire(self, source: str):
        """Wait until rate limit allows a request for this source."""
        if source not in self._locks:
            self._locks[source] = asyncio.Lock()

        async with self._locks[source]:
            limit = self.limits.get(source, 30)  # Default 30 rpm
            window = 60.0  # 1 minute window

            if source not in self._request_times:
                self._request_times[source] = []

            now = time.time()
            # Remove old timestamps outside window
            self._request_times[source] = [
                t for t in self._request_times[source]
                if now - t < window
            ]

            # If at limit, wait
            if len(self._request_times[source]) >= limit:
                oldest = self._request_times[source][0]
                wait_time = window - (now - oldest) + 0.1
                if wait_time > 0:
                    await asyncio.sleep(wait_time)

            # Record this request
            self._request_times[source].append(time.time())

    def get_stats(self) -> Dict[str, Dict]:
        """Get rate limiter statistics."""
        now = time.time()
        stats = {}
        for source, times in self._request_times.items():
            recent = [t for t in times if now - t < 60]
            limit = self.limits.get(source, 30)
            stats[source] = {
                "requests_last_minute": len(recent),
                "limit_per_minute": limit,
                "utilization": f"{len(recent) / limit * 100:.1f}%",
            }
        return stats
