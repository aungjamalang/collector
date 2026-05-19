"""
Configuration management for SubCollector.
Handles API keys and settings from environment variables or config file.
"""

import os
import json
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional


CONFIG_FILE = Path.home() / ".subcollector" / "config.json"


@dataclass
class Config:
    """Configuration holder for all API keys and settings."""

    # API Keys (optional - tool works without them but finds more with them)
    virustotal_api_key: Optional[str] = None
    securitytrails_api_key: Optional[str] = None
    shodan_api_key: Optional[str] = None
    censys_api_id: Optional[str] = None
    censys_api_secret: Optional[str] = None
    urlscan_api_key: Optional[str] = None
    binaryedge_api_key: Optional[str] = None
    chaos_api_key: Optional[str] = None  # ProjectDiscovery Chaos
    github_token: Optional[str] = None
    fullhunt_api_key: Optional[str] = None
    hunter_api_key: Optional[str] = None
    zoomeye_api_key: Optional[str] = None
    netlas_api_key: Optional[str] = None
    bevigil_api_key: Optional[str] = None

    # Settings
    timeout: int = 30
    max_concurrent: int = 50
    dns_resolvers: list = field(default_factory=lambda: [
        "8.8.8.8", "8.8.4.4",           # Google
        "1.1.1.1", "1.0.0.1",           # Cloudflare
        "9.9.9.9", "149.112.112.112",   # Quad9
        "208.67.222.222", "208.67.220.220",  # OpenDNS
    ])
    user_agent: str = "SubCollector/1.0 (Subdomain Enumeration Tool)"
    retry_count: int = 3
    brute_force_threads: int = 100

    @classmethod
    def load(cls) -> "Config":
        """Load configuration from environment variables and config file."""
        config = cls()

        # Load from config file if exists
        if CONFIG_FILE.exists():
            try:
                with open(CONFIG_FILE) as f:
                    data = json.load(f)
                for key, value in data.items():
                    if hasattr(config, key):
                        setattr(config, key, value)
            except (json.JSONDecodeError, IOError):
                pass

        # Environment variables override config file
        env_mappings = {
            "VIRUSTOTAL_API_KEY": "virustotal_api_key",
            "SECURITYTRAILS_API_KEY": "securitytrails_api_key",
            "SHODAN_API_KEY": "shodan_api_key",
            "CENSYS_API_ID": "censys_api_id",
            "CENSYS_API_SECRET": "censys_api_secret",
            "URLSCAN_API_KEY": "urlscan_api_key",
            "BINARYEDGE_API_KEY": "binaryedge_api_key",
            "CHAOS_API_KEY": "chaos_api_key",
            "GITHUB_TOKEN": "github_token",
            "FULLHUNT_API_KEY": "fullhunt_api_key",
            "HUNTER_API_KEY": "hunter_api_key",
            "ZOOMEYE_API_KEY": "zoomeye_api_key",
            "NETLAS_API_KEY": "netlas_api_key",
            "BEVIGIL_API_KEY": "bevigil_api_key",
        }

        for env_var, attr_name in env_mappings.items():
            value = os.environ.get(env_var)
            if value:
                setattr(config, attr_name, value)

        return config

    def save(self):
        """Save current configuration to config file."""
        CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        data = {
            k: v for k, v in self.__dict__.items()
            if v is not None and k.endswith("_key") or k.endswith("_id") or k.endswith("_secret")
        }
        with open(CONFIG_FILE, "w") as f:
            json.dump(data, f, indent=2)

    def get_available_sources(self) -> list:
        """Return list of sources that can be used based on available API keys."""
        # Free sources (always available)
        sources = [
            "crt.sh",
            "hackertarget",
            "alienvault_otx",
            "wayback_machine",
            "rapiddns",
            "anubis",
            "certspotter",
            "threatminer",
            "bufferover",
            "omnisint",
        ]

        # API key sources
        if self.virustotal_api_key:
            sources.append("virustotal")
        if self.securitytrails_api_key:
            sources.append("securitytrails")
        if self.shodan_api_key:
            sources.append("shodan")
        if self.censys_api_id and self.censys_api_secret:
            sources.append("censys")
        if self.urlscan_api_key:
            sources.append("urlscan")
        if self.binaryedge_api_key:
            sources.append("binaryedge")
        if self.chaos_api_key:
            sources.append("chaos")
        if self.github_token:
            sources.append("github")
        if self.fullhunt_api_key:
            sources.append("fullhunt")
        if self.netlas_api_key:
            sources.append("netlas")
        if self.bevigil_api_key:
            sources.append("bevigil")

        return sources
