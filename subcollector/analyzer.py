"""
Post-Discovery Analysis Module
==============================
Provides comprehensive analysis of discovered subdomains:
- Subdomain takeover detection (dangling CNAME)
- HTTP probing (alive detection, status codes, titles, redirects)
- Technology fingerprinting (web server, framework, CMS detection)
- Port scanning (common web/service ports)
- WAF detection (identify web application firewalls)
- Screenshot capture (headless browser snapshots)
"""

import asyncio
import re
import socket
import struct
from typing import Set, List, Dict, Optional, Tuple
from dataclasses import dataclass, field
from enum import Enum

import aiohttp


class TakeoverStatus(Enum):
    VULNERABLE = "VULNERABLE"
    POTENTIALLY_VULNERABLE = "POTENTIALLY_VULNERABLE"
    NOT_VULNERABLE = "NOT_VULNERABLE"
    UNKNOWN = "UNKNOWN"


@dataclass
class HTTPProbeResult:
    """Result of HTTP probing a subdomain."""
    subdomain: str
    is_alive: bool = False
    status_code: int = 0
    title: str = ""
    server: str = ""
    content_length: int = 0
    redirect_url: str = ""
    response_time_ms: float = 0
    headers: Dict[str, str] = field(default_factory=dict)
    technologies: List[str] = field(default_factory=list)
    scheme: str = ""
    final_url: str = ""


@dataclass
class TakeoverResult:
    """Result of subdomain takeover check."""
    subdomain: str
    status: TakeoverStatus = TakeoverStatus.UNKNOWN
    cname: str = ""
    service: str = ""
    evidence: str = ""


@dataclass
class PortScanResult:
    """Result of port scan on a subdomain."""
    subdomain: str
    open_ports: List[int] = field(default_factory=list)
    services: Dict[int, str] = field(default_factory=dict)


@dataclass
class WAFResult:
    """Result of WAF detection."""
    subdomain: str
    has_waf: bool = False
    waf_name: str = ""
    confidence: float = 0.0
    evidence: List[str] = field(default_factory=list)


# Known fingerprints for subdomain takeover detection
TAKEOVER_FINGERPRINTS = {
    # Service: (CNAME patterns, response fingerprints)
    "AWS S3": {
        "cnames": [".s3.amazonaws.com", ".s3-website"],
        "fingerprints": ["NoSuchBucket", "The specified bucket does not exist"],
    },
    "GitHub Pages": {
        "cnames": [".github.io", "github.map.fastly.net"],
        "fingerprints": ["There isn't a GitHub Pages site here", "For root URLs"],
    },
    "Heroku": {
        "cnames": [".herokuapp.com", ".herokudns.com", ".herokussl.com"],
        "fingerprints": ["No such app", "no-such-app", "herokucdn.com/error-pages"],
    },
    "Azure": {
        "cnames": [".azurewebsites.net", ".cloudapp.net", ".azure-api.net",
                   ".azurefd.net", ".blob.core.windows.net", ".trafficmanager.net"],
        "fingerprints": ["404 Web Site not found", "Azure Web App - Your web app is running"],
    },
    "Shopify": {
        "cnames": [".myshopify.com", "shops.myshopify.com"],
        "fingerprints": ["Sorry, this shop is currently unavailable", "Only one step left"],
    },
    "Fastly": {
        "cnames": [".fastly.net", ".fastlylb.net"],
        "fingerprints": ["Fastly error: unknown domain"],
    },
    "Pantheon": {
        "cnames": [".pantheonsite.io"],
        "fingerprints": ["404 error unknown site", "The gods are wise"],
    },
    "Tumblr": {
        "cnames": [".tumblr.com", "domains.tumblr.com"],
        "fingerprints": ["Whatever you were looking for doesn't currently exist"],
    },
    "WordPress.com": {
        "cnames": [".wordpress.com"],
        "fingerprints": ["Do you want to register"],
    },
    "Surge.sh": {
        "cnames": [".surge.sh"],
        "fingerprints": ["project not found"],
    },
    "Unbounce": {
        "cnames": [".unbounce.com", "unbouncepages.com"],
        "fingerprints": ["The requested URL was not found on this server"],
    },
    "Zendesk": {
        "cnames": [".zendesk.com"],
        "fingerprints": ["Help Center Closed", "this help center no longer exists"],
    },
    "Bitbucket": {
        "cnames": [".bitbucket.io"],
        "fingerprints": ["Repository not found"],
    },
    "Ghost": {
        "cnames": [".ghost.io"],
        "fingerprints": ["The thing you were looking for is no longer here"],
    },
    "Netlify": {
        "cnames": [".netlify.app", ".netlify.com"],
        "fingerprints": ["Not Found - Request ID"],
    },
    "Vercel": {
        "cnames": [".vercel.app", ".now.sh"],
        "fingerprints": ["The deployment could not be found"],
    },
    "Fly.io": {
        "cnames": [".fly.dev"],
        "fingerprints": ["404 Not Found"],
    },
    "Cargo Collective": {
        "cnames": [".cargocollective.com"],
        "fingerprints": ["404 Not Found"],
    },
    "HubSpot": {
        "cnames": [".hubspot.net", ".hs-sites.com"],
        "fingerprints": ["Domain not found"],
    },
    "Intercom": {
        "cnames": [".intercom.io", "custom.intercom.help"],
        "fingerprints": ["This page is reserved for a Intercom"],
    },
    "LaunchRock": {
        "cnames": [".launchrock.com"],
        "fingerprints": ["It looks like you may have taken a wrong turn"],
    },
    "Readme.io": {
        "cnames": [".readme.io"],
        "fingerprints": ["Project doesnt exist"],
    },
    "Tilda": {
        "cnames": [".tilda.ws"],
        "fingerprints": ["Please renew your subscription"],
    },
    "Wix": {
        "cnames": [".wixsite.com"],
        "fingerprints": ["Looks Like This Domain Isn"],
    },
    "Strikingly": {
        "cnames": [".strikinglydns.com", ".s.strikinglydns.com"],
        "fingerprints": ["page not found", "But if you're looking to build your own website"],
    },
    "Agile CRM": {
        "cnames": [".agilecrm.com"],
        "fingerprints": ["Sorry, this page is no longer available"],
    },
    "Airee.ru": {
        "cnames": [".airee.ru"],
        "fingerprints": ["Ошибка 402"],
    },
    "Anima": {
        "cnames": [".animaapp.io"],
        "fingerprints": ["If this is your website and you"],
    },
    "Canny": {
        "cnames": [".canny.io"],
        "fingerprints": ["Company Not Found", "There is no such company"],
    },
    "Gemfury": {
        "cnames": [".furyns.com"],
        "fingerprints": ["404: This page could not be found"],
    },
    "Getresponse": {
        "cnames": [".gr8.com"],
        "fingerprints": ["With GetResponse, lead generation has never been easier"],
    },
    "Smartling": {
        "cnames": [".smartling.com"],
        "fingerprints": ["Domain is not configured"],
    },
}

# Technology fingerprints for detection
TECH_FINGERPRINTS = {
    # Web Servers
    "Nginx": {"headers": {"server": "nginx"}},
    "Apache": {"headers": {"server": "apache"}},
    "IIS": {"headers": {"server": "microsoft-iis"}},
    "LiteSpeed": {"headers": {"server": "litespeed"}},
    "Caddy": {"headers": {"server": "caddy"}},
    "Cloudflare": {"headers": {"server": "cloudflare"}},
    # Frameworks
    "Express.js": {"headers": {"x-powered-by": "express"}},
    "PHP": {"headers": {"x-powered-by": "php"}},
    "ASP.NET": {"headers": {"x-powered-by": "asp.net", "x-aspnet-version": ""}},
    "Django": {"body_patterns": ["csrfmiddlewaretoken", "__admin_media_prefix__"]},
    "Ruby on Rails": {"headers": {"x-powered-by": "phusion passenger"}},
    "Laravel": {"body_patterns": ["laravel_session", "csrf-token"]},
    "Next.js": {"headers": {"x-nextjs-cache": ""}, "body_patterns": ["__NEXT_DATA__"]},
    "Nuxt.js": {"body_patterns": ["__NUXT__", "nuxt"]},
    "React": {"body_patterns": ["react-root", "_reactRoot", "react-app"]},
    "Vue.js": {"body_patterns": ["vue-app", "v-cloak", "__vue__"]},
    "Angular": {"body_patterns": ["ng-app", "ng-version", "angular"]},
    "WordPress": {"body_patterns": ["wp-content", "wp-includes", "wordpress"]},
    "Joomla": {"body_patterns": ["/media/jui/", "joomla"]},
    "Drupal": {"body_patterns": ["drupal.js", "Drupal.settings"]},
    "Magento": {"body_patterns": ["Mage.Cookies", "magento"]},
    # CDN/Proxy
    "Varnish": {"headers": {"via": "varnish", "x-varnish": ""}},
    "Fastly": {"headers": {"x-served-by": "cache-", "x-cache": ""}},
    "AWS CloudFront": {"headers": {"x-amz-cf-id": "", "via": "cloudfront"}},
    "Akamai": {"headers": {"x-akamai-transformed": ""}},
}

# WAF detection signatures
WAF_SIGNATURES = {
    "Cloudflare": {
        "headers": {"server": "cloudflare", "cf-ray": ""},
        "cookies": ["__cfduid", "__cf_bm", "cf_clearance"],
    },
    "AWS WAF": {
        "headers": {"x-amzn-requestid": ""},
        "body_patterns": ["Request blocked", "AWS WAF"],
    },
    "Akamai Kona": {
        "headers": {"server": "akamaighost"},
        "body_patterns": ["Reference&#32;&#35;"],
    },
    "Imperva Incapsula": {
        "headers": {"x-iinfo": "", "x-cdn": "incapsula"},
        "cookies": ["incap_ses_", "visid_incap_"],
    },
    "Sucuri": {
        "headers": {"x-sucuri-id": "", "server": "sucuri"},
        "body_patterns": ["Sucuri WebSite Firewall"],
    },
    "F5 BIG-IP": {
        "headers": {"server": "bigip", "x-cnection": ""},
        "cookies": ["BIGipServer", "TS01"],
    },
    "Barracuda": {
        "headers": {"server": "barracuda"},
        "cookies": ["barra_counter_session"],
    },
    "ModSecurity": {
        "headers": {"server": "mod_security"},
        "body_patterns": ["ModSecurity", "Mod_Security", "NOYB"],
    },
    "DenyAll": {
        "headers": {"set-cookie": "sessioncookie="},
        "body_patterns": ["Condition Intercepted"],
    },
    "FortiWeb": {
        "headers": {"set-cookie": "FORTIWAFSID="},
        "body_patterns": ["fgd_icon"],
    },
    "Wallarm": {
        "headers": {"server": "nginx-wallarm"},
    },
    "Reblaze": {
        "headers": {"server": "reblaze"},
        "cookies": ["rbzid"],
    },
    "StackPath": {
        "headers": {"x-sp-url": "", "x-sp-wl": ""},
    },
    "Wordfence": {
        "body_patterns": ["wordfence", "This response was generated by Wordfence"],
    },
    "Azure Front Door": {
        "headers": {"x-azure-ref": ""},
    },
}



class SubdomainAnalyzer:
    """Post-discovery analysis engine for discovered subdomains."""

    def __init__(self, domain: str, concurrency: int = 50, timeout: int = 10):
        self.domain = domain
        self.concurrency = concurrency
        self.timeout = timeout

    # ========================
    # HTTP PROBING
    # ========================

    async def http_probe(self, subdomains: Set[str]) -> List[HTTPProbeResult]:
        """Probe all subdomains for HTTP/HTTPS services."""
        results = []
        semaphore = asyncio.Semaphore(self.concurrency)

        async def probe_one(subdomain: str):
            async with semaphore:
                result = HTTPProbeResult(subdomain=subdomain)
                # Try HTTPS first, then HTTP
                for scheme in ["https", "http"]:
                    try:
                        import time
                        start = time.time()
                        timeout = aiohttp.ClientTimeout(total=self.timeout)
                        async with aiohttp.ClientSession(timeout=timeout) as session:
                            url = f"{scheme}://{subdomain}"
                            async with session.get(
                                url, ssl=False, allow_redirects=True
                            ) as resp:
                                elapsed = (time.time() - start) * 1000
                                body = await resp.text(errors='ignore')

                                result.is_alive = True
                                result.status_code = resp.status
                                result.scheme = scheme
                                result.final_url = str(resp.url)
                                result.content_length = len(body)
                                result.response_time_ms = round(elapsed, 2)
                                result.server = resp.headers.get("Server", "")
                                result.headers = dict(resp.headers)

                                # Extract title
                                title_match = re.search(
                                    r'<title[^>]*>(.*?)</title>',
                                    body, re.IGNORECASE | re.DOTALL
                                )
                                if title_match:
                                    result.title = title_match.group(1).strip()[:200]

                                # Check redirect
                                if str(resp.url) != url:
                                    result.redirect_url = str(resp.url)

                                # Technology detection
                                result.technologies = self._detect_technologies(
                                    resp.headers, body
                                )
                                break  # Success, no need to try HTTP
                    except Exception:
                        continue
                results.append(result)

        tasks = [probe_one(sub) for sub in subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)
        return results

    def _detect_technologies(self, headers: dict, body: str) -> List[str]:
        """Detect technologies from HTTP response."""
        detected = []
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
        body_lower = body.lower()

        for tech_name, fingerprint in TECH_FINGERPRINTS.items():
            # Check headers
            if "headers" in fingerprint:
                for header_name, header_value in fingerprint["headers"].items():
                    if header_name in headers_lower:
                        if not header_value or header_value in headers_lower[header_name]:
                            detected.append(tech_name)
                            break

            # Check body patterns
            if "body_patterns" in fingerprint and tech_name not in detected:
                for pattern in fingerprint["body_patterns"]:
                    if pattern.lower() in body_lower:
                        detected.append(tech_name)
                        break

        return list(set(detected))

    # ========================
    # SUBDOMAIN TAKEOVER DETECTION
    # ========================

    async def check_takeover(self, subdomains: Set[str]) -> List[TakeoverResult]:
        """Check subdomains for potential takeover vulnerabilities."""
        results = []
        semaphore = asyncio.Semaphore(self.concurrency)

        async def check_one(subdomain: str):
            async with semaphore:
                result = TakeoverResult(subdomain=subdomain)
                try:
                    # First, get CNAME record
                    import dns.resolver
                    resolver = dns.resolver.Resolver()
                    resolver.timeout = 5
                    resolver.lifetime = 5

                    loop = asyncio.get_event_loop()
                    try:
                        answers = await loop.run_in_executor(
                            None, lambda: resolver.resolve(subdomain, "CNAME")
                        )
                        cname = str(list(answers)[0]).rstrip(".")
                        result.cname = cname

                        # Check against known vulnerable services
                        for service, data in TAKEOVER_FINGERPRINTS.items():
                            for cname_pattern in data["cnames"]:
                                if cname_pattern in cname.lower():
                                    result.service = service
                                    # Try to fetch the page for fingerprint match
                                    try:
                                        timeout = aiohttp.ClientTimeout(total=8)
                                        async with aiohttp.ClientSession(timeout=timeout) as session:
                                            for scheme in ["https", "http"]:
                                                try:
                                                    url = f"{scheme}://{subdomain}"
                                                    async with session.get(url, ssl=False) as resp:
                                                        body = await resp.text(errors='ignore')
                                                        for fp in data["fingerprints"]:
                                                            if fp.lower() in body.lower():
                                                                result.status = TakeoverStatus.VULNERABLE
                                                                result.evidence = fp
                                                                break
                                                    if result.status == TakeoverStatus.VULNERABLE:
                                                        break
                                                except Exception:
                                                    continue
                                    except Exception:
                                        pass

                                    # If we matched CNAME but couldn't confirm via response
                                    if result.status == TakeoverStatus.UNKNOWN:
                                        # Check if CNAME target resolves
                                        try:
                                            await loop.run_in_executor(
                                                None, lambda: resolver.resolve(cname, "A")
                                            )
                                            result.status = TakeoverStatus.NOT_VULNERABLE
                                        except dns.resolver.NXDOMAIN:
                                            result.status = TakeoverStatus.POTENTIALLY_VULNERABLE
                                            result.evidence = f"CNAME {cname} does not resolve (NXDOMAIN)"
                                        except Exception:
                                            result.status = TakeoverStatus.POTENTIALLY_VULNERABLE
                                    break
                            if result.service:
                                break

                    except dns.resolver.NoAnswer:
                        result.status = TakeoverStatus.NOT_VULNERABLE
                    except dns.resolver.NXDOMAIN:
                        result.status = TakeoverStatus.POTENTIALLY_VULNERABLE
                        result.evidence = "Domain returns NXDOMAIN"
                    except Exception:
                        pass

                except Exception:
                    pass
                results.append(result)

        tasks = [check_one(sub) for sub in subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)
        return [r for r in results if r.status != TakeoverStatus.UNKNOWN]



    # ========================
    # PORT SCANNING
    # ========================

    async def port_scan(
        self, subdomains: Set[str], ports: Optional[List[int]] = None
    ) -> List[PortScanResult]:
        """Lightweight port scan on discovered subdomains."""
        if ports is None:
            ports = [
                21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
                993, 995, 1723, 3306, 3389, 5432, 5900, 5985, 6379, 8000,
                8080, 8443, 8888, 9090, 9200, 9443, 27017,
            ]

        results = []
        semaphore = asyncio.Semaphore(self.concurrency)

        # Common port-to-service mapping
        port_services = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
            143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
            1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
            5900: "VNC", 5985: "WinRM", 6379: "Redis", 8000: "HTTP-Alt",
            8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 8888: "HTTP-Alt2",
            9090: "Web-Console", 9200: "Elasticsearch", 9443: "HTTPS-Alt2",
            27017: "MongoDB",
        }

        async def scan_host(subdomain: str):
            async with semaphore:
                result = PortScanResult(subdomain=subdomain)
                # Resolve hostname first
                try:
                    loop = asyncio.get_event_loop()
                    import dns.resolver
                    resolver = dns.resolver.Resolver()
                    answers = await loop.run_in_executor(
                        None, lambda: resolver.resolve(subdomain, "A")
                    )
                    ip = str(list(answers)[0])
                except Exception:
                    results.append(result)
                    return

                # Scan ports concurrently
                async def check_port(port: int):
                    try:
                        conn = asyncio.open_connection(ip, port)
                        _, writer = await asyncio.wait_for(conn, timeout=2)
                        writer.close()
                        await writer.wait_closed()
                        result.open_ports.append(port)
                        result.services[port] = port_services.get(port, "Unknown")
                    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                        pass

                port_tasks = [check_port(port) for port in ports]
                await asyncio.gather(*port_tasks, return_exceptions=True)
                result.open_ports.sort()
                results.append(result)

        tasks = [scan_host(sub) for sub in subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)
        return results

    # ========================
    # WAF DETECTION
    # ========================

    async def detect_waf(self, subdomains: Set[str]) -> List[WAFResult]:
        """Detect Web Application Firewalls protecting subdomains."""
        results = []
        semaphore = asyncio.Semaphore(self.concurrency)

        async def check_waf(subdomain: str):
            async with semaphore:
                result = WAFResult(subdomain=subdomain)
                try:
                    timeout = aiohttp.ClientTimeout(total=self.timeout)
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        # Normal request first
                        url = f"https://{subdomain}"
                        try:
                            async with session.get(url, ssl=False) as resp:
                                headers = dict(resp.headers)
                                body = await resp.text(errors='ignore')
                                cookies_str = str(resp.cookies)

                                # Check WAF signatures
                                for waf_name, sig in WAF_SIGNATURES.items():
                                    score = 0
                                    evidence = []

                                    # Check headers
                                    if "headers" in sig:
                                        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
                                        for h_name, h_val in sig["headers"].items():
                                            if h_name in headers_lower:
                                                if not h_val or h_val in headers_lower[h_name]:
                                                    score += 1
                                                    evidence.append(f"Header: {h_name}")

                                    # Check cookies
                                    if "cookies" in sig:
                                        for cookie_pattern in sig["cookies"]:
                                            if cookie_pattern.lower() in cookies_str.lower():
                                                score += 1
                                                evidence.append(f"Cookie: {cookie_pattern}")

                                    # Check body patterns
                                    if "body_patterns" in sig:
                                        for pattern in sig["body_patterns"]:
                                            if pattern.lower() in body.lower():
                                                score += 1
                                                evidence.append(f"Body: {pattern}")

                                    if score > 0:
                                        result.has_waf = True
                                        result.waf_name = waf_name
                                        result.confidence = min(score / 3.0, 1.0)
                                        result.evidence = evidence
                                        break

                        except Exception:
                            # Try HTTP
                            try:
                                url = f"http://{subdomain}"
                                async with session.get(url, ssl=False) as resp:
                                    headers = dict(resp.headers)
                                    body = await resp.text(errors='ignore')
                                    cookies_str = str(resp.cookies)

                                    for waf_name, sig in WAF_SIGNATURES.items():
                                        score = 0
                                        evidence = []
                                        if "headers" in sig:
                                            headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
                                            for h_name, h_val in sig["headers"].items():
                                                if h_name in headers_lower:
                                                    if not h_val or h_val in headers_lower[h_name]:
                                                        score += 1
                                                        evidence.append(f"Header: {h_name}")
                                        if score > 0:
                                            result.has_waf = True
                                            result.waf_name = waf_name
                                            result.confidence = min(score / 3.0, 1.0)
                                            result.evidence = evidence
                                            break
                            except Exception:
                                pass

                        # If no WAF detected yet, try a malicious-looking request
                        if not result.has_waf:
                            try:
                                evil_url = f"https://{subdomain}/?id=1'+OR+1=1--&<script>alert(1)</script>"
                                async with session.get(evil_url, ssl=False) as resp:
                                    if resp.status in [403, 406, 429, 503]:
                                        result.has_waf = True
                                        result.waf_name = "Unknown WAF"
                                        result.confidence = 0.5
                                        result.evidence = [f"Blocked malicious request (HTTP {resp.status})"]
                            except Exception:
                                pass

                except Exception:
                    pass
                results.append(result)

        tasks = [check_waf(sub) for sub in subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)
        return results

    # ========================
    # SCREENSHOT CAPTURE
    # ========================

    async def capture_screenshots(
        self, subdomains: Set[str], output_dir: str = "screenshots"
    ) -> Dict[str, str]:
        """
        Capture screenshots of alive web hosts.
        Returns dict mapping subdomain -> screenshot file path.
        Uses a headless approach with aiohttp to save HTML snapshots.
        For actual screenshots, requires playwright/selenium.
        """
        import os
        os.makedirs(output_dir, exist_ok=True)

        screenshots = {}
        semaphore = asyncio.Semaphore(min(self.concurrency, 10))

        async def capture_one(subdomain: str):
            async with semaphore:
                try:
                    timeout = aiohttp.ClientTimeout(total=15)
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        for scheme in ["https", "http"]:
                            try:
                                url = f"{scheme}://{subdomain}"
                                async with session.get(url, ssl=False) as resp:
                                    if resp.status == 200:
                                        body = await resp.text(errors='ignore')
                                        # Save HTML snapshot
                                        filename = f"{subdomain.replace('.', '_')}.html"
                                        filepath = os.path.join(output_dir, filename)
                                        with open(filepath, "w", encoding="utf-8") as f:
                                            # Add metadata header
                                            f.write(f"<!-- Captured: {url} -->\n")
                                            f.write(f"<!-- Status: {resp.status} -->\n")
                                            f.write(body)
                                        screenshots[subdomain] = filepath
                                        break
                            except Exception:
                                continue
                except Exception:
                    pass

        tasks = [capture_one(sub) for sub in subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)
        return screenshots
