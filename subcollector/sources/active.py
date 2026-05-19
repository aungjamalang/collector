"""
Active subdomain enumeration - DNS brute force, zone transfer, and permutation scanning.
These techniques send traffic directly to DNS servers.
"""

import asyncio
import random
import re
from typing import Set, List, Optional
from pathlib import Path

import dns.resolver
import dns.zone
import dns.query
import dns.rdatatype
import dns.name
import dns.exception

from ..config import Config


# Built-in wordlist of common subdomains
COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "ns3", "ns4", "dns", "dns1", "dns2", "mx", "mx1", "mx2", "cloud", "git",
    "admin", "portal", "api", "dev", "staging", "test", "testing", "qa",
    "uat", "prod", "production", "app", "apps", "web", "www1", "www2",
    "blog", "forum", "shop", "store", "secure", "vpn", "remote", "gateway",
    "proxy", "cache", "cdn", "media", "static", "assets", "img", "images",
    "video", "download", "downloads", "upload", "uploads", "backup", "bak",
    "old", "new", "beta", "alpha", "demo", "sandbox", "internal", "intranet",
    "extranet", "corp", "corporate", "office", "exchange", "autodiscover",
    "owa", "outlook", "calendar", "docs", "drive", "wiki", "confluence",
    "jira", "jenkins", "ci", "cd", "deploy", "build", "docker", "k8s",
    "kubernetes", "registry", "repo", "repository", "gitlab", "github",
    "bitbucket", "code", "svn", "cvs", "monitor", "monitoring", "grafana",
    "prometheus", "kibana", "elastic", "elasticsearch", "logstash", "splunk",
    "syslog", "log", "logs", "status", "health", "metrics", "analytics",
    "stats", "dashboard", "panel", "console", "management", "manager",
    "sso", "auth", "authentication", "login", "signin", "signup", "register",
    "account", "accounts", "profile", "user", "users", "member", "members",
    "customer", "customers", "client", "clients", "partner", "partners",
    "vendor", "vendors", "supplier", "support", "help", "helpdesk", "ticket",
    "tickets", "service", "services", "api-v1", "api-v2", "api1", "api2",
    "rest", "graphql", "ws", "websocket", "socket", "realtime", "live",
    "stream", "streaming", "chat", "messaging", "notify", "notification",
    "push", "mobile", "ios", "android", "m", "wap", "imap", "pop3",
    "smtp2", "mail2", "email", "relay", "mta", "mx3", "ns5", "ns6",
    "db", "database", "mysql", "postgres", "postgresql", "mongodb", "mongo",
    "redis", "memcached", "rabbitmq", "kafka", "queue", "mq", "amqp",
    "s3", "storage", "bucket", "file", "files", "share", "nas", "nfs",
    "cifs", "smb", "ldap", "ad", "dc", "dc1", "dc2", "win", "linux",
    "ubuntu", "centos", "server", "server1", "server2", "host", "node",
    "node1", "node2", "worker", "master", "slave", "primary", "secondary",
    "lb", "load", "balancer", "haproxy", "nginx", "apache", "iis",
    "tomcat", "jboss", "weblogic", "websphere", "glassfish", "wildfly",
    "cpanel", "whm", "plesk", "directadmin", "webmin", "phpmyadmin",
    "pgadmin", "adminer", "sentry", "bugsnag", "airbrake", "newrelic",
    "datadog", "pagerduty", "opsgenie", "slack", "teams", "zoom",
    "meet", "conference", "call", "voip", "sip", "pbx", "asterisk",
    "freepbx", "3cx", "citrix", "rdp", "vnc", "ssh", "telnet",
    "sftp", "ftps", "tftp", "ntp", "snmp", "radius", "tacacs",
    "firewall", "fw", "fw1", "fw2", "ids", "ips", "waf", "dmz",
    "edge", "border", "core", "switch", "router", "r1", "r2",
    "wireless", "wifi", "wlan", "ap", "printer", "print", "scan",
    "camera", "cam", "cctv", "nvr", "dvr", "iot", "sensor",
    "device", "hub", "controller", "plc", "scada", "hmi",
    "erp", "sap", "oracle", "salesforce", "crm", "hrm", "hr",
    "finance", "billing", "invoice", "payment", "pay", "checkout",
    "cart", "order", "orders", "catalog", "inventory", "warehouse",
    "shipping", "tracking", "delivery", "logistics", "fleet",
    "gis", "map", "maps", "geo", "location", "navigation",
    "search", "elastic-search", "solr", "sphinx", "algolia",
    "ai", "ml", "data", "bigdata", "hadoop", "spark", "jupyter",
    "notebook", "lab", "labs", "research", "science", "academy",
    "learn", "learning", "training", "education", "edu", "lms",
    "course", "courses", "class", "exam", "quiz", "survey",
    "poll", "feedback", "review", "reviews", "rating", "ratings",
    "news", "press", "media-kit", "brand", "marketing", "campaign",
    "ads", "adserver", "track", "pixel", "tag", "gtm",
    "seo", "sitemap", "robots", "feed", "rss", "atom", "xml",
    "json", "yaml", "config", "settings", "preferences", "options",
    "setup", "install", "update", "upgrade", "patch", "fix",
    "debug", "trace", "verbose", "info", "warn", "error",
    "cron", "job", "jobs", "task", "tasks", "queue2", "worker2",
    "temp", "tmp", "cache2", "proxy2", "relay2", "bridge",
    "tunnel", "vpn2", "openvpn", "wireguard", "ipsec",
    "dev1", "dev2", "dev3", "stage", "stage1", "stage2",
    "test1", "test2", "test3", "perf", "performance", "bench",
    "load-test", "stress", "chaos", "canary", "green", "blue",
    "preview", "review-app", "feature", "hotfix", "release",
    "v1", "v2", "v3", "version", "legacy", "deprecated",
    "archive", "vault", "secret", "secrets", "key", "keys",
    "cert", "certs", "ssl", "tls", "pki", "ca",
    "oauth", "oauth2", "saml", "openid", "oidc", "jwt",
    "token", "api-key", "webhook", "webhooks", "callback",
    "redirect", "return", "verify", "confirm", "activate",
    "unsubscribe", "opt-out", "privacy", "terms", "legal",
    "compliance", "audit", "governance", "risk", "security",
    "pentest", "bounty", "disclosure", "report", "incident",
    "forensics", "threat", "malware", "phishing", "spam",
    "abuse", "block", "blacklist", "whitelist", "allow", "deny",
]


class ActiveCollector:
    """Active subdomain discovery through DNS operations."""

    def __init__(self, domain: str, config: Config):
        self.domain = domain.lower().strip()
        self.config = config
        self.resolver = dns.resolver.Resolver()
        self.resolver.nameservers = config.dns_resolvers[:4]
        self.resolver.timeout = 3
        self.resolver.lifetime = 5

    async def zone_transfer(self) -> Set[str]:
        """Attempt DNS zone transfer (AXFR) on all nameservers."""
        subdomains = set()
        try:
            # Get nameservers for the domain
            ns_records = self.resolver.resolve(self.domain, "NS")
            for ns in ns_records:
                ns_str = str(ns).rstrip(".")
                try:
                    # Attempt zone transfer
                    zone = dns.zone.from_xfr(
                        dns.query.xfr(ns_str, self.domain, timeout=10)
                    )
                    for name, node in zone.nodes.items():
                        subdomain = str(name)
                        if subdomain != "@":
                            subdomains.add(f"{subdomain}.{self.domain}")
                except Exception:
                    continue
        except Exception:
            pass
        return subdomains

    async def brute_force(
        self,
        wordlist: Optional[List[str]] = None,
        wordlist_file: Optional[str] = None,
        concurrency: Optional[int] = None,
    ) -> Set[str]:
        """DNS brute force using wordlist."""
        if concurrency is None:
            concurrency = self.config.brute_force_threads

        # Load wordlist
        words = []
        if wordlist_file and Path(wordlist_file).exists():
            with open(wordlist_file) as f:
                words = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        elif wordlist:
            words = wordlist
        else:
            words = COMMON_SUBDOMAINS

        subdomains = set()
        semaphore = asyncio.Semaphore(concurrency)

        async def resolve_one(word: str):
            fqdn = f"{word}.{self.domain}"
            async with semaphore:
                try:
                    loop = asyncio.get_event_loop()
                    await loop.run_in_executor(
                        None, self._dns_resolve, fqdn
                    )
                    subdomains.add(fqdn)
                except Exception:
                    pass

        tasks = [resolve_one(word) for word in words]
        await asyncio.gather(*tasks, return_exceptions=True)
        return subdomains

    async def permutation_scan(self, known_subdomains: Set[str], concurrency: Optional[int] = None) -> Set[str]:
        """
        Generate permutations of known subdomains and resolve them.
        Techniques: prepend, append, insert word, replace dots, add numbers.
        """
        if concurrency is None:
            concurrency = self.config.brute_force_threads

        permutation_words = [
            "dev", "staging", "test", "prod", "api", "admin", "internal",
            "new", "old", "backup", "temp", "stage", "uat", "qa",
            "pre", "post", "v2", "v3", "beta", "alpha", "demo",
            "web", "app", "mobile", "cdn", "static", "media",
            "eu", "us", "asia", "east", "west", "north", "south",
            "01", "02", "03", "1", "2", "3",
        ]

        permutations = set()

        for sub in known_subdomains:
            # Remove the base domain to get the subdomain part
            if sub.endswith(f".{self.domain}"):
                prefix = sub[: -(len(self.domain) + 1)]
            else:
                continue

            parts = prefix.split(".")

            for word in permutation_words:
                # Prepend: word-prefix.domain or word.prefix.domain
                permutations.add(f"{word}-{prefix}.{self.domain}")
                permutations.add(f"{word}.{prefix}.{self.domain}")
                # Append: prefix-word.domain
                permutations.add(f"{prefix}-{word}.{self.domain}")
                # Number suffix
                permutations.add(f"{prefix}1.{self.domain}")
                permutations.add(f"{prefix}2.{self.domain}")
                permutations.add(f"{prefix}3.{self.domain}")

            # If multi-level, try swapping parts
            if len(parts) > 1:
                for i, part in enumerate(parts):
                    for word in permutation_words[:10]:
                        new_parts = parts.copy()
                        new_parts[i] = word
                        permutations.add(f"{'.'.join(new_parts)}.{self.domain}")

        # Remove already-known and invalid permutations
        permutations -= known_subdomains
        permutations = {p for p in permutations if re.match(r'^[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?\.' + re.escape(self.domain) + r'$', p)}

        # Resolve all permutations
        subdomains = set()
        semaphore = asyncio.Semaphore(concurrency)

        async def resolve_one(fqdn: str):
            async with semaphore:
                try:
                    loop = asyncio.get_event_loop()
                    await loop.run_in_executor(None, self._dns_resolve, fqdn)
                    subdomains.add(fqdn)
                except Exception:
                    pass

        tasks = [resolve_one(perm) for perm in permutations]
        await asyncio.gather(*tasks, return_exceptions=True)
        return subdomains

    async def recursive_enum(self, known_subdomains: Set[str], depth: int = 2) -> Set[str]:
        """
        Recursively enumerate subdomains of discovered subdomains.
        E.g., if we find api.example.com, try www.api.example.com, dev.api.example.com, etc.
        """
        all_new = set()
        current_level = known_subdomains.copy()
        common_prefixes = ["www", "dev", "staging", "api", "admin", "mail", "ftp", "test", "ns1", "ns2"]

        for _ in range(depth):
            new_found = set()
            semaphore = asyncio.Semaphore(self.config.brute_force_threads)

            async def resolve_one(fqdn: str):
                async with semaphore:
                    try:
                        loop = asyncio.get_event_loop()
                        await loop.run_in_executor(None, self._dns_resolve, fqdn)
                        new_found.add(fqdn)
                    except Exception:
                        pass

            tasks = []
            for sub in current_level:
                for prefix in common_prefixes:
                    candidate = f"{prefix}.{sub}"
                    if candidate not in known_subdomains and candidate not in all_new:
                        tasks.append(resolve_one(candidate))

            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

            if not new_found:
                break

            all_new.update(new_found)
            current_level = new_found

        return all_new

    def _dns_resolve(self, fqdn: str) -> bool:
        """Synchronous DNS resolution (to be called in executor)."""
        resolver = dns.resolver.Resolver()
        resolver.nameservers = random.sample(
            self.config.dns_resolvers, min(3, len(self.config.dns_resolvers))
        )
        resolver.timeout = 3
        resolver.lifetime = 5

        # Try A record
        try:
            resolver.resolve(fqdn, "A")
            return True
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            pass
        except dns.exception.Timeout:
            pass

        # Try AAAA record
        try:
            resolver.resolve(fqdn, "AAAA")
            return True
        except Exception:
            pass

        # Try CNAME record
        try:
            resolver.resolve(fqdn, "CNAME")
            return True
        except Exception:
            pass

        raise dns.resolver.NXDOMAIN()
