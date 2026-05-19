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


    # ========================
    # NEW ACTIVE TECHNIQUES
    # ========================

    async def nsec_walk(self) -> Set[str]:
        """
        DNSSEC NSEC Walking - enumerate zone via NSEC records.
        Works on DNSSEC-signed zones that use NSEC (not NSEC3).
        """
        subdomains = set()
        try:
            loop = asyncio.get_event_loop()
            current_name = self.domain

            for _ in range(500):  # Max iterations to prevent infinite loops
                try:
                    result = await loop.run_in_executor(
                        None, self._query_nsec, current_name
                    )
                    if result is None:
                        break

                    next_name = result
                    # Check if we've looped back to the start
                    if next_name == self.domain or next_name in subdomains:
                        break

                    if next_name.endswith(f".{self.domain}"):
                        subdomains.add(next_name)
                    current_name = next_name
                except Exception:
                    break
        except Exception:
            pass
        return subdomains

    def _query_nsec(self, name: str) -> Optional[str]:
        """Query NSEC record for the next domain name in zone."""
        import dns.message
        import dns.query as dns_query
        import dns.rdatatype

        try:
            # Create a query for a non-existent record type to trigger NSEC
            request = dns.message.make_query(name, dns.rdatatype.NSEC)
            request.flags |= dns.flags.AD  # Request authenticated data

            # Send to first resolver
            response = dns_query.udp(
                request, self.config.dns_resolvers[0], timeout=5
            )

            # Look for NSEC records in authority section
            for rrset in response.authority:
                if rrset.rdtype == dns.rdatatype.NSEC:
                    for rdata in rrset:
                        next_name = str(rdata.next).rstrip(".")
                        return next_name
        except Exception:
            pass
        return None

    async def vhost_fuzzing(
        self,
        target_ip: Optional[str] = None,
        wordlist: Optional[List[str]] = None,
        concurrency: Optional[int] = None,
    ) -> Set[str]:
        """
        Virtual Host (vHost) fuzzing - discover subdomains behind shared IPs.
        Sends HTTP requests with different Host headers to detect valid vhosts.
        """
        import aiohttp

        if concurrency is None:
            concurrency = min(self.config.brute_force_threads, 50)

        # Get target IP if not provided
        if not target_ip:
            try:
                loop = asyncio.get_event_loop()
                answers = await loop.run_in_executor(
                    None, lambda: self.resolver.resolve(self.domain, "A")
                )
                target_ip = str(list(answers)[0])
            except Exception:
                return set()

        # Use wordlist or default
        if not wordlist:
            wordlist = COMMON_SUBDOMAINS[:200]  # Use top 200

        subdomains = set()
        semaphore = asyncio.Semaphore(concurrency)

        # First, get the default response length for comparison
        default_length = 0
        try:
            timeout = aiohttp.ClientTimeout(total=5)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                url = f"http://{target_ip}"
                headers = {"Host": f"nonexistent-{random.randint(10000,99999)}.{self.domain}"}
                async with session.get(url, headers=headers, ssl=False) as resp:
                    body = await resp.text()
                    default_length = len(body)
        except Exception:
            pass

        async def check_vhost(word: str):
            async with semaphore:
                hostname = f"{word}.{self.domain}"
                try:
                    timeout = aiohttp.ClientTimeout(total=5)
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        url = f"http://{target_ip}"
                        headers = {"Host": hostname}
                        async with session.get(url, headers=headers, ssl=False) as resp:
                            body = await resp.text()
                            # If response differs from default, it's likely a valid vhost
                            if len(body) != default_length and resp.status != 404:
                                subdomains.add(hostname)
                except Exception:
                    pass

        tasks = [check_vhost(word) for word in wordlist]
        await asyncio.gather(*tasks, return_exceptions=True)
        return subdomains

    async def js_scraping(self, known_subdomains: Set[str], concurrency: Optional[int] = None) -> Set[str]:
        """
        JavaScript/Source Code Scraping - spider target's web pages and JS files
        to extract subdomain references from source code.
        """
        import aiohttp

        if concurrency is None:
            concurrency = 20

        subdomains = set()
        visited_urls = set()
        js_urls = set()
        semaphore = asyncio.Semaphore(concurrency)

        # Start with known subdomains that are likely web servers
        targets = list(known_subdomains)[:50]  # Limit targets

        async def fetch_and_extract(url: str):
            async with semaphore:
                if url in visited_urls:
                    return
                visited_urls.add(url)
                try:
                    timeout = aiohttp.ClientTimeout(total=10)
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        async with session.get(url, ssl=False) as resp:
                            if resp.status == 200:
                                content_type = resp.headers.get("Content-Type", "")
                                if "html" in content_type or "javascript" in content_type:
                                    text = await resp.text()
                                    # Extract subdomains from content
                                    pattern = r'([a-zA-Z0-9\-]+\.' + re.escape(self.domain) + r')'
                                    matches = re.findall(pattern, text)
                                    subdomains.update(m.lower() for m in matches)

                                    # Find JS file URLs
                                    if "html" in content_type:
                                        js_pattern = r'src=["\']([^"\']*\.js[^"\']*)["\']'
                                        js_matches = re.findall(js_pattern, text)
                                        for js_url in js_matches:
                                            if js_url.startswith("//"):
                                                js_url = f"https:{js_url}"
                                            elif js_url.startswith("/"):
                                                js_url = f"{url.rstrip('/')}{js_url}"
                                            elif not js_url.startswith("http"):
                                                js_url = f"{url.rstrip('/')}/{js_url}"
                                            js_urls.add(js_url)
                except Exception:
                    pass

        # Phase 1: Fetch main pages
        main_tasks = []
        for target in targets:
            for scheme in ["https", "http"]:
                main_tasks.append(fetch_and_extract(f"{scheme}://{target}/"))
        await asyncio.gather(*main_tasks, return_exceptions=True)

        # Phase 2: Fetch JS files
        js_tasks = [fetch_and_extract(js_url) for js_url in list(js_urls)[:100]]
        if js_tasks:
            await asyncio.gather(*js_tasks, return_exceptions=True)

        return subdomains

    async def spf_txt_mining(self) -> Set[str]:
        """
        SPF/DMARC/TXT Record Mining - parse TXT records for references
        to other subdomains, mail servers, and services.
        """
        subdomains = set()
        loop = asyncio.get_event_loop()

        # Check various TXT-related records
        records_to_check = [
            (self.domain, "TXT"),
            (self.domain, "MX"),
            (self.domain, "NS"),
            (self.domain, "SOA"),
            (f"_dmarc.{self.domain}", "TXT"),
            (f"_domainkey.{self.domain}", "TXT"),
            (f"_mta-sts.{self.domain}", "TXT"),
        ]

        # Also check common service records
        srv_records = [
            "_sip._tcp", "_sip._udp", "_xmpp-server._tcp", "_xmpp-client._tcp",
            "_jabber._tcp", "_imap._tcp", "_imaps._tcp", "_pop3._tcp", "_pop3s._tcp",
            "_smtp._tcp", "_submission._tcp", "_caldav._tcp", "_carddav._tcp",
            "_ldap._tcp", "_kerberos._tcp", "_kerberos._udp", "_http._tcp",
            "_https._tcp", "_autodiscover._tcp", "_minecraft._tcp",
        ]
        for srv in srv_records:
            records_to_check.append((f"{srv}.{self.domain}", "SRV"))

        async def query_record(name: str, rdtype: str):
            try:
                answers = await loop.run_in_executor(
                    None, lambda: self.resolver.resolve(name, rdtype)
                )
                for rdata in answers:
                    rdata_str = str(rdata)
                    # Extract any subdomain references
                    pattern = r'([a-zA-Z0-9\-]+\.' + re.escape(self.domain) + r')'
                    matches = re.findall(pattern, rdata_str)
                    subdomains.update(m.lower() for m in matches)

                    # For SPF records, extract include: and redirect= domains
                    if "include:" in rdata_str:
                        includes = re.findall(r'include:([^\s]+)', rdata_str)
                        for inc in includes:
                            if self.domain in inc:
                                subdomains.add(inc.rstrip("."))

                    # For MX/NS/SOA, extract hostnames
                    if rdtype in ("MX", "NS", "SOA", "SRV"):
                        hostnames = re.findall(r'([a-zA-Z0-9\-\.]+\.' + re.escape(self.domain) + r')', rdata_str)
                        subdomains.update(h.rstrip(".").lower() for h in hostnames)
            except Exception:
                pass

        tasks = [query_record(name, rdtype) for name, rdtype in records_to_check]
        await asyncio.gather(*tasks, return_exceptions=True)
        return subdomains

    async def reverse_ip_lookup(self, known_subdomains: Set[str], concurrency: Optional[int] = None) -> Set[str]:
        """
        Reverse IP Lookup - find all domains hosted on the same IP addresses
        as the target's known subdomains.
        """
        import aiohttp

        if concurrency is None:
            concurrency = 10

        subdomains = set()
        checked_ips = set()
        semaphore = asyncio.Semaphore(concurrency)

        # First resolve known subdomains to IPs
        ips_to_check = set()
        loop = asyncio.get_event_loop()

        for sub in list(known_subdomains)[:30]:  # Limit to prevent abuse
            try:
                answers = await loop.run_in_executor(
                    None, lambda s=sub: self.resolver.resolve(s, "A")
                )
                for rdata in answers:
                    ip = str(rdata)
                    if ip not in checked_ips:
                        ips_to_check.add(ip)
                        checked_ips.add(ip)
            except Exception:
                continue

        async def reverse_lookup(ip: str):
            async with semaphore:
                try:
                    # Use HackerTarget reverse IP API
                    timeout = aiohttp.ClientTimeout(total=10)
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        url = f"https://api.hackertarget.com/reverseiplookup/?q={ip}"
                        async with session.get(url) as resp:
                            if resp.status == 200:
                                text = await resp.text()
                                if "error" not in text.lower():
                                    for line in text.splitlines():
                                        hostname = line.strip().lower()
                                        if hostname and self.domain in hostname:
                                            subdomains.add(hostname)
                except Exception:
                    pass

        tasks = [reverse_lookup(ip) for ip in list(ips_to_check)[:20]]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        return subdomains
