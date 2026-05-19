"""
Intelligence Module
===================
Provides deep intelligence analysis of discovered subdomains:
- ASN mapping (map subdomains to Autonomous System Numbers)
- CDN detection (identify CDN providers)
- Cloud provider detection (AWS, Azure, GCP identification)
- Historical change tracking (compare scans over time)
- Scope validation (auto-exclude out-of-scope domains)
"""

import asyncio
import ipaddress
import json
import os
import re
import sqlite3
from datetime import datetime
from typing import Set, List, Dict, Optional, Tuple
from dataclasses import dataclass, field
from pathlib import Path

import aiohttp
import dns.resolver


@dataclass
class ASNInfo:
    """ASN information for an IP address."""
    ip: str
    asn: str = ""
    asn_name: str = ""
    country: str = ""
    cidr: str = ""


@dataclass
class CDNInfo:
    """CDN detection result for a subdomain."""
    subdomain: str
    is_cdn: bool = False
    cdn_name: str = ""
    evidence: str = ""


@dataclass
class CloudInfo:
    """Cloud provider detection result."""
    subdomain: str
    provider: str = ""
    service: str = ""
    region: str = ""
    evidence: str = ""


@dataclass
class ScopeResult:
    """Scope validation result."""
    subdomain: str
    in_scope: bool = True
    reason: str = ""


# Known CDN IP ranges and CNAME patterns
CDN_SIGNATURES = {
    "Cloudflare": {
        "cnames": ["cloudflare", "cdn.cloudflare.net"],
        "headers": {"server": "cloudflare", "cf-ray": ""},
        "ip_ranges": [
            "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
            "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
            "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
            "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
            "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        ],
    },
    "AWS CloudFront": {
        "cnames": ["cloudfront.net", "d1", "d2", "d3"],
        "headers": {"x-amz-cf-id": "", "via": "cloudfront", "x-amz-cf-pop": ""},
        "ip_ranges": ["13.32.0.0/15", "13.35.0.0/16", "52.84.0.0/15",
                      "54.182.0.0/16", "54.192.0.0/16", "54.230.0.0/16",
                      "54.239.128.0/18", "54.239.192.0/19", "70.132.0.0/18",
                      "99.84.0.0/16", "143.204.0.0/16", "204.246.164.0/22",
                      "204.246.168.0/22", "205.251.192.0/19"],
    },
    "Akamai": {
        "cnames": ["akamai.net", "akamaiedge.net", "akamaized.net",
                   "edgekey.net", "edgesuite.net"],
        "headers": {"x-akamai-transformed": "", "server": "akamaighost"},
        "ip_ranges": ["23.32.0.0/11", "23.192.0.0/11", "104.64.0.0/10"],
    },
    "Fastly": {
        "cnames": ["fastly.net", "fastlylb.net", "fastly.com"],
        "headers": {"x-served-by": "cache-", "x-fastly-request-id": ""},
        "ip_ranges": ["151.101.0.0/16", "199.232.0.0/16"],
    },
    "Google Cloud CDN": {
        "cnames": ["googleusercontent.com", "googlevideo.com", "c.storage.googleapis.com"],
        "headers": {"via": "google", "server": "gws"},
        "ip_ranges": ["35.186.0.0/16", "35.190.0.0/17"],
    },
    "Azure CDN": {
        "cnames": ["azureedge.net", "msecnd.net", "azure.microsoft.com"],
        "headers": {"x-ms-ref": "", "x-azure-ref": ""},
        "ip_ranges": [],
    },
    "StackPath/MaxCDN": {
        "cnames": ["stackpathdns.com", "netdna-cdn.com", "hwcdn.net"],
        "headers": {"x-hw": "", "server": "netdna"},
        "ip_ranges": [],
    },
    "Incapsula/Imperva": {
        "cnames": ["incapdns.net", "impervadns.net"],
        "headers": {"x-iinfo": "", "x-cdn": "incapsula"},
        "ip_ranges": ["199.83.128.0/21", "198.143.32.0/19", "149.126.72.0/21"],
    },
    "Sucuri": {
        "cnames": ["sucuri.net", "sucuridns.com"],
        "headers": {"x-sucuri-id": "", "server": "sucuri"},
        "ip_ranges": ["192.88.134.0/23", "185.93.228.0/22"],
    },
    "KeyCDN": {
        "cnames": ["kxcdn.com"],
        "headers": {"server": "keycdn"},
        "ip_ranges": [],
    },
    "Limelight": {
        "cnames": ["llnwd.net", "limelight.com"],
        "headers": {},
        "ip_ranges": [],
    },
    "ArvanCloud": {
        "cnames": ["arvancdn.com", "arvancloud.com"],
        "headers": {"server": "arvancloud"},
        "ip_ranges": [],
    },
}

# Cloud provider IP range patterns and CNAME signatures
CLOUD_SIGNATURES = {
    "AWS": {
        "cnames": [
            "amazonaws.com", "elasticbeanstalk.com", "elb.amazonaws.com",
            "s3.amazonaws.com", "cloudfront.net", "awsglobalaccelerator.com",
            "execute-api", "lambda-url", ".eks.amazonaws.com",
        ],
        "ip_ranges_url": "https://ip-ranges.amazonaws.com/ip-ranges.json",
        "services": {
            "s3": ["s3.amazonaws.com", "s3-website"],
            "ec2": ["compute.amazonaws.com", "ec2"],
            "elb": ["elb.amazonaws.com", "elasticloadbalancing"],
            "cloudfront": ["cloudfront.net"],
            "lambda": ["lambda-url", "execute-api"],
            "elastic_beanstalk": ["elasticbeanstalk.com"],
            "rds": ["rds.amazonaws.com"],
            "eks": ["eks.amazonaws.com"],
        },
    },
    "Azure": {
        "cnames": [
            "azure.com", "azurewebsites.net", "azure-api.net",
            "azurefd.net", "blob.core.windows.net", "cloudapp.azure.com",
            "azurecontainer.io", "database.windows.net", "azureedge.net",
            "trafficmanager.net", "servicebus.windows.net",
        ],
        "services": {
            "app_service": ["azurewebsites.net"],
            "blob_storage": ["blob.core.windows.net"],
            "cdn": ["azureedge.net"],
            "front_door": ["azurefd.net"],
            "sql": ["database.windows.net"],
            "traffic_manager": ["trafficmanager.net"],
            "container": ["azurecontainer.io"],
            "api_management": ["azure-api.net"],
        },
    },
    "GCP": {
        "cnames": [
            "googleapis.com", "googleusercontent.com", "appspot.com",
            "cloudfunctions.net", "run.app", "web.app", "firebaseapp.com",
            "storage.googleapis.com", "cloud.google.com",
        ],
        "services": {
            "app_engine": ["appspot.com"],
            "cloud_functions": ["cloudfunctions.net"],
            "cloud_run": ["run.app"],
            "firebase": ["web.app", "firebaseapp.com"],
            "cloud_storage": ["storage.googleapis.com"],
            "compute": ["googleusercontent.com"],
        },
    },
    "DigitalOcean": {
        "cnames": ["digitaloceanspaces.com", "ondigitalocean.app"],
        "services": {
            "spaces": ["digitaloceanspaces.com"],
            "app_platform": ["ondigitalocean.app"],
        },
    },
    "Heroku": {
        "cnames": ["herokuapp.com", "herokudns.com", "herokussl.com"],
        "services": {"dyno": ["herokuapp.com"]},
    },
    "Netlify": {
        "cnames": ["netlify.app", "netlify.com"],
        "services": {"hosting": ["netlify.app"]},
    },
    "Vercel": {
        "cnames": ["vercel.app", "now.sh", "vercel-dns.com"],
        "services": {"hosting": ["vercel.app"]},
    },
    "Fly.io": {
        "cnames": ["fly.dev", "edgeapp.net"],
        "services": {"hosting": ["fly.dev"]},
    },
    "Railway": {
        "cnames": ["railway.app", "up.railway.app"],
        "services": {"hosting": ["railway.app"]},
    },
    "Render": {
        "cnames": ["onrender.com"],
        "services": {"hosting": ["onrender.com"]},
    },
}



class IntelligenceEngine:
    """Provides deep intelligence analysis on discovered subdomains."""

    def __init__(self, domain: str, concurrency: int = 30, timeout: int = 10):
        self.domain = domain
        self.concurrency = concurrency
        self.timeout = timeout
        self._resolver = dns.resolver.Resolver()
        self._resolver.timeout = 5
        self._resolver.lifetime = 5

    # ========================
    # ASN MAPPING
    # ========================

    async def map_asn(self, subdomains: Set[str]) -> Dict[str, ASNInfo]:
        """Map subdomains to their ASN information."""
        results = {}
        ip_cache = {}
        semaphore = asyncio.Semaphore(self.concurrency)

        # First, resolve all subdomains to IPs
        loop = asyncio.get_event_loop()
        for sub in subdomains:
            try:
                answers = await loop.run_in_executor(
                    None, lambda s=sub: self._resolver.resolve(s, "A")
                )
                ip = str(list(answers)[0])
                ip_cache[sub] = ip
            except Exception:
                continue

        # Get unique IPs
        unique_ips = set(ip_cache.values())

        # Query ASN information for each unique IP
        asn_cache = {}

        async def lookup_asn(ip: str):
            async with semaphore:
                try:
                    timeout = aiohttp.ClientTimeout(total=self.timeout)
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        # Use ip-api.com for ASN lookup (free, no key)
                        url = f"http://ip-api.com/json/{ip}?fields=as,org,country,query"
                        async with session.get(url) as resp:
                            if resp.status == 200:
                                data = await resp.json()
                                asn_info = ASNInfo(
                                    ip=ip,
                                    asn=data.get("as", "").split()[0] if data.get("as") else "",
                                    asn_name=data.get("org", ""),
                                    country=data.get("country", ""),
                                )
                                asn_cache[ip] = asn_info
                except Exception:
                    pass

        # Rate-limited ASN lookups (ip-api has rate limits)
        ip_list = list(unique_ips)
        batch_size = 45  # ip-api allows 45 requests per minute
        for i in range(0, len(ip_list), batch_size):
            batch = ip_list[i:i + batch_size]
            tasks = [lookup_asn(ip) for ip in batch]
            await asyncio.gather(*tasks, return_exceptions=True)
            if i + batch_size < len(ip_list):
                await asyncio.sleep(1)  # Brief pause between batches

        # Map subdomains to ASN info
        for sub, ip in ip_cache.items():
            if ip in asn_cache:
                results[sub] = asn_cache[ip]
            else:
                results[sub] = ASNInfo(ip=ip)

        return results

    # ========================
    # CDN DETECTION
    # ========================

    async def detect_cdn(self, subdomains: Set[str]) -> List[CDNInfo]:
        """Detect which subdomains are behind CDN providers."""
        results = []
        semaphore = asyncio.Semaphore(self.concurrency)
        loop = asyncio.get_event_loop()

        async def check_cdn(subdomain: str):
            async with semaphore:
                info = CDNInfo(subdomain=subdomain)

                # Method 1: Check CNAME records
                try:
                    answers = await loop.run_in_executor(
                        None, lambda: self._resolver.resolve(subdomain, "CNAME")
                    )
                    cname = str(list(answers)[0]).rstrip(".").lower()

                    for cdn_name, sig in CDN_SIGNATURES.items():
                        for pattern in sig["cnames"]:
                            if pattern in cname:
                                info.is_cdn = True
                                info.cdn_name = cdn_name
                                info.evidence = f"CNAME: {cname}"
                                break
                        if info.is_cdn:
                            break
                except Exception:
                    pass

                # Method 2: Check IP against known CDN ranges
                if not info.is_cdn:
                    try:
                        answers = await loop.run_in_executor(
                            None, lambda: self._resolver.resolve(subdomain, "A")
                        )
                        ip = str(list(answers)[0])
                        ip_obj = ipaddress.ip_address(ip)

                        for cdn_name, sig in CDN_SIGNATURES.items():
                            for cidr in sig.get("ip_ranges", []):
                                try:
                                    if ip_obj in ipaddress.ip_network(cidr):
                                        info.is_cdn = True
                                        info.cdn_name = cdn_name
                                        info.evidence = f"IP {ip} in {cidr}"
                                        break
                                except ValueError:
                                    continue
                            if info.is_cdn:
                                break
                    except Exception:
                        pass

                # Method 3: Check HTTP headers
                if not info.is_cdn:
                    try:
                        timeout_obj = aiohttp.ClientTimeout(total=8)
                        async with aiohttp.ClientSession(timeout=timeout_obj) as session:
                            url = f"https://{subdomain}"
                            async with session.head(url, ssl=False) as resp:
                                headers_lower = {k.lower(): v.lower() for k, v in resp.headers.items()}
                                for cdn_name, sig in CDN_SIGNATURES.items():
                                    if "headers" in sig:
                                        for h_name, h_val in sig["headers"].items():
                                            if h_name in headers_lower:
                                                if not h_val or h_val in headers_lower[h_name]:
                                                    info.is_cdn = True
                                                    info.cdn_name = cdn_name
                                                    info.evidence = f"Header: {h_name}"
                                                    break
                                    if info.is_cdn:
                                        break
                    except Exception:
                        pass

                results.append(info)

        tasks = [check_cdn(sub) for sub in subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)
        return results

    # ========================
    # CLOUD PROVIDER DETECTION
    # ========================

    async def detect_cloud(self, subdomains: Set[str]) -> List[CloudInfo]:
        """Detect cloud provider and service for each subdomain."""
        results = []
        semaphore = asyncio.Semaphore(self.concurrency)
        loop = asyncio.get_event_loop()

        async def check_cloud(subdomain: str):
            async with semaphore:
                info = CloudInfo(subdomain=subdomain)

                # Check CNAME records against cloud signatures
                try:
                    answers = await loop.run_in_executor(
                        None, lambda: self._resolver.resolve(subdomain, "CNAME")
                    )
                    cname = str(list(answers)[0]).rstrip(".").lower()

                    for provider, sig in CLOUD_SIGNATURES.items():
                        for pattern in sig["cnames"]:
                            if pattern in cname:
                                info.provider = provider
                                info.evidence = f"CNAME: {cname}"

                                # Identify specific service
                                for service_name, service_patterns in sig.get("services", {}).items():
                                    for sp in service_patterns:
                                        if sp in cname:
                                            info.service = service_name
                                            break
                                    if info.service:
                                        break

                                # Try to extract region
                                region_match = re.search(
                                    r'(us-east-\d|us-west-\d|eu-west-\d|eu-central-\d|'
                                    r'ap-southeast-\d|ap-northeast-\d|sa-east-\d|'
                                    r'eastus|westus|westeurope|northeurope|'
                                    r'asia-east\d|us-central\d)',
                                    cname
                                )
                                if region_match:
                                    info.region = region_match.group(1)
                                break
                        if info.provider:
                            break
                except Exception:
                    pass

                # If no CNAME match, check A record IP against known ranges
                if not info.provider:
                    try:
                        answers = await loop.run_in_executor(
                            None, lambda: self._resolver.resolve(subdomain, "A")
                        )
                        ip = str(list(answers)[0])

                        # Quick heuristic for AWS (common ranges)
                        ip_parts = ip.split(".")
                        first_octet = int(ip_parts[0])
                        if first_octet in [3, 13, 15, 18, 34, 35, 43, 44, 46, 47,
                                           50, 51, 52, 54, 99, 176]:
                            info.provider = "AWS"
                            info.evidence = f"IP {ip} in AWS range"
                        elif first_octet in [20, 40, 52, 65, 104, 137, 138, 157, 168]:
                            info.provider = "Azure"
                            info.evidence = f"IP {ip} in Azure range"
                        elif first_octet in [34, 35, 104, 108, 142, 146]:
                            if not info.provider:
                                info.provider = "GCP"
                                info.evidence = f"IP {ip} in GCP range"
                    except Exception:
                        pass

                if info.provider:
                    results.append(info)

        tasks = [check_cloud(sub) for sub in subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)
        return results



    # ========================
    # HISTORICAL CHANGE TRACKING
    # ========================

    async def track_changes(
        self,
        subdomains: Set[str],
        db_path: str = "subcollector_history.db",
    ) -> Dict[str, List[str]]:
        """
        Compare current scan with previous scans to detect changes.
        Returns dict with keys: 'new', 'removed', 'unchanged'.
        """
        db_path = Path(db_path)
        changes = {"new": [], "removed": [], "unchanged": []}

        # Initialize database if needed
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                subdomain TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                times_seen INTEGER DEFAULT 1
            )
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_domain_sub
            ON scan_history(domain, subdomain)
        """)
        conn.commit()

        now = datetime.now().isoformat()

        # Get previous subdomains
        cursor.execute(
            "SELECT subdomain FROM scan_history WHERE domain = ?",
            (self.domain,)
        )
        previous_subs = {row[0] for row in cursor.fetchall()}

        # Calculate changes
        current_subs = subdomains
        new_subs = current_subs - previous_subs
        removed_subs = previous_subs - current_subs
        unchanged_subs = current_subs & previous_subs

        changes["new"] = sorted(new_subs)
        changes["removed"] = sorted(removed_subs)
        changes["unchanged"] = sorted(unchanged_subs)

        # Update database
        for sub in new_subs:
            cursor.execute(
                "INSERT INTO scan_history (domain, subdomain, first_seen, last_seen) VALUES (?, ?, ?, ?)",
                (self.domain, sub, now, now)
            )
        for sub in unchanged_subs:
            cursor.execute(
                "UPDATE scan_history SET last_seen = ?, times_seen = times_seen + 1 WHERE domain = ? AND subdomain = ?",
                (now, self.domain, sub)
            )

        conn.commit()
        conn.close()

        return changes

    # ========================
    # SCOPE VALIDATION
    # ========================

    async def validate_scope(
        self,
        subdomains: Set[str],
        in_scope: Optional[List[str]] = None,
        out_of_scope: Optional[List[str]] = None,
        exclude_wildcards: bool = True,
        exclude_third_party: bool = True,
    ) -> List[ScopeResult]:
        """
        Validate subdomains against scope rules.
        Removes out-of-scope, third-party hosted, and potentially unwanted results.
        """
        results = []
        loop = asyncio.get_event_loop()

        # Default out-of-scope patterns (common third-party services)
        default_out_of_scope = [
            "google.com", "googleapis.com", "gstatic.com",
            "facebook.com", "fbcdn.net",
            "twitter.com", "twimg.com",
            "linkedin.com",
            "amazonaws.com",  # Generic AWS (unless specifically in scope)
            "cloudflare.com",
            "akamai.com", "akamaized.net",
            "microsoft.com",
            "office365.com", "outlook.com",
            "zendesk.com",
            "salesforce.com",
            "hubspot.com",
        ]

        for subdomain in subdomains:
            result = ScopeResult(subdomain=subdomain)

            # Check explicit in-scope rules
            if in_scope:
                in_scope_match = False
                for pattern in in_scope:
                    if pattern in subdomain or subdomain.endswith(f".{pattern}"):
                        in_scope_match = True
                        break
                if not in_scope_match:
                    result.in_scope = False
                    result.reason = "Not matching in-scope patterns"
                    results.append(result)
                    continue

            # Check explicit out-of-scope rules
            if out_of_scope:
                for pattern in out_of_scope:
                    if pattern in subdomain:
                        result.in_scope = False
                        result.reason = f"Matches out-of-scope pattern: {pattern}"
                        break

            # Check if it's a third-party CNAME (if enabled)
            if exclude_third_party and result.in_scope:
                try:
                    answers = await loop.run_in_executor(
                        None, lambda s=subdomain: self._resolver.resolve(s, "CNAME")
                    )
                    cname = str(list(answers)[0]).rstrip(".").lower()

                    # Check if CNAME points to known third-party
                    for oos_domain in default_out_of_scope:
                        if oos_domain in cname and oos_domain != self.domain:
                            result.in_scope = False
                            result.reason = f"CNAME points to third-party: {cname}"
                            break
                except Exception:
                    pass

            # Check for wildcard-like patterns
            if exclude_wildcards and result.in_scope:
                # Subdomains with very long random-looking prefixes are often wildcards
                prefix = subdomain.split(f".{self.domain}")[0] if f".{self.domain}" in subdomain else ""
                if len(prefix) > 30 and re.match(r'^[a-z0-9\-]+$', prefix):
                    # Likely a wildcard or auto-generated
                    result.in_scope = False
                    result.reason = "Suspected wildcard/auto-generated subdomain"

            results.append(result)

        return results

    # ========================
    # INFRASTRUCTURE SUMMARY
    # ========================

    async def generate_summary(
        self,
        subdomains: Set[str],
        asn_data: Optional[Dict[str, ASNInfo]] = None,
        cdn_data: Optional[List[CDNInfo]] = None,
        cloud_data: Optional[List[CloudInfo]] = None,
    ) -> Dict:
        """Generate a comprehensive infrastructure intelligence summary."""
        summary = {
            "domain": self.domain,
            "total_subdomains": len(subdomains),
            "timestamp": datetime.now().isoformat(),
            "infrastructure": {
                "unique_ips": 0,
                "unique_asns": [],
                "countries": [],
                "cdn_usage": {},
                "cloud_providers": {},
                "hosting_breakdown": {},
            },
        }

        if asn_data:
            unique_ips = set()
            asn_set = set()
            country_set = set()
            hosting = {}

            for sub, info in asn_data.items():
                if info.ip:
                    unique_ips.add(info.ip)
                if info.asn:
                    asn_set.add(f"{info.asn} ({info.asn_name})")
                if info.country:
                    country_set.add(info.country)
                if info.asn_name:
                    hosting[info.asn_name] = hosting.get(info.asn_name, 0) + 1

            summary["infrastructure"]["unique_ips"] = len(unique_ips)
            summary["infrastructure"]["unique_asns"] = sorted(asn_set)
            summary["infrastructure"]["countries"] = sorted(country_set)
            summary["infrastructure"]["hosting_breakdown"] = dict(
                sorted(hosting.items(), key=lambda x: x[1], reverse=True)
            )

        if cdn_data:
            cdn_usage = {}
            for info in cdn_data:
                if info.is_cdn:
                    cdn_usage[info.cdn_name] = cdn_usage.get(info.cdn_name, 0) + 1
            summary["infrastructure"]["cdn_usage"] = cdn_usage

        if cloud_data:
            cloud_providers = {}
            for info in cloud_data:
                if info.provider:
                    key = f"{info.provider}"
                    if info.service:
                        key += f" ({info.service})"
                    cloud_providers[key] = cloud_providers.get(key, 0) + 1
            summary["infrastructure"]["cloud_providers"] = cloud_providers

        return summary
