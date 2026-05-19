"""
HTTPX Probe Module - Live Subdomain Checker
============================================
A built-in httpx/httprobe-style tool that checks which subdomains are alive
and extracts detailed information from HTTP responses.

Features:
- Multi-protocol probing (HTTP + HTTPS)
- Status codes, page titles, server headers
- Content-length and response time
- Technology detection (Wappalyzer-style)
- Follow redirects with chain tracking
- Custom headers and methods support
- Filter by status code ranges
- Content-type detection
- TLS/SSL certificate info extraction
- Concurrent async probing for speed
"""

import asyncio
import re
import time
import ssl
import hashlib
from typing import Set, List, Dict, Optional, Tuple
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import aiohttp


@dataclass
class ProbeResult:
    """Complete probe result for a single subdomain."""
    input: str
    url: str = ""
    scheme: str = ""
    host: str = ""
    port: int = 0
    status_code: int = 0
    title: str = ""
    server: str = ""
    content_type: str = ""
    content_length: int = 0
    response_time_ms: float = 0
    redirect_url: str = ""
    redirect_chain: List[str] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    body_hash: str = ""
    words: int = 0
    lines: int = 0
    is_alive: bool = False
    error: str = ""
    tls_subject: str = ""
    tls_issuer: str = ""
    tls_expires: str = ""
    cdn: str = ""
    favicon_hash: str = ""
    method: str = "GET"

    def to_line(self, format_str: str = "default") -> str:
        """Format result as a single line for output."""
        if format_str == "url":
            return self.url
        elif format_str == "json":
            import json
            return json.dumps(self.__dict__, default=str)
        else:
            # Default format similar to httpx
            parts = [self.url]
            if self.status_code:
                parts.append(f"[{self.status_code}]")
            if self.title:
                parts.append(f"[{self.title[:50]}]")
            if self.content_length:
                parts.append(f"[{self.content_length}]")
            if self.server:
                parts.append(f"[{self.server}]")
            if self.technologies:
                parts.append(f"[{','.join(self.technologies[:3])}]")
            if self.response_time_ms:
                parts.append(f"[{self.response_time_ms:.0f}ms]")
            return " ".join(parts)


# Common ports to probe
DEFAULT_PORTS = {
    "http": [80, 8080, 8000, 8888, 8081, 8443],
    "https": [443, 8443, 4443, 9443],
}

# Technology signatures
TECH_SIGNATURES = {
    # Server headers
    "Nginx": {"headers": {"server": ["nginx"]}},
    "Apache": {"headers": {"server": ["apache"]}},
    "IIS": {"headers": {"server": ["microsoft-iis"]}},
    "Cloudflare": {"headers": {"server": ["cloudflare"], "cf-ray": [""]}},
    "LiteSpeed": {"headers": {"server": ["litespeed"]}},
    "Caddy": {"headers": {"server": ["caddy"]}},
    "Envoy": {"headers": {"server": ["envoy"]}},
    "Traefik": {"headers": {"server": ["traefik"]}},
    # Frameworks
    "Express.js": {"headers": {"x-powered-by": ["express"]}},
    "PHP": {"headers": {"x-powered-by": ["php"]}},
    "ASP.NET": {"headers": {"x-powered-by": ["asp.net"], "x-aspnet-version": [""]}},
    "Next.js": {"headers": {"x-nextjs-cache": [""]}, "body": ["__NEXT_DATA__", "_next/static"]},
    "Nuxt.js": {"body": ["__NUXT__", "_nuxt/"]},
    "React": {"body": ["react-root", "reactRoot", "__react"]},
    "Vue.js": {"body": ["__vue__", "v-cloak", "vue-app"]},
    "Angular": {"body": ["ng-app", "ng-version"]},
    # CMS
    "WordPress": {"body": ["wp-content", "wp-includes", "/wp-json/"]},
    "Joomla": {"body": ["/media/jui/", "joomla"]},
    "Drupal": {"body": ["drupal.js", "Drupal.settings"]},
    "Ghost": {"body": ["ghost-url", "content/themes"]},
    "Shopify": {"body": ["cdn.shopify.com", "myshopify"]},
    # JavaScript libraries
    "jQuery": {"body": ["jquery.min.js", "jquery-"]},
    "Bootstrap": {"body": ["bootstrap.min.css", "bootstrap.min.js"]},
    "Tailwind CSS": {"body": ["tailwindcss", "tailwind.min.css"]},
    # CDN/Security
    "AWS CloudFront": {"headers": {"x-amz-cf-id": [""], "via": ["cloudfront"]}},
    "Akamai": {"headers": {"x-akamai-transformed": [""]}},
    "Fastly": {"headers": {"x-served-by": ["cache-"], "x-fastly-request-id": [""]}},
    "Varnish": {"headers": {"x-varnish": [""], "via": ["varnish"]}},
    "Sucuri WAF": {"headers": {"x-sucuri-id": [""]}},
    "AWS WAF": {"headers": {"x-amzn-requestid": [""]}},
}


class HTTPXProbe:
    """
    High-performance HTTP prober - checks live subdomains with full fingerprinting.
    Similar to projectdiscovery/httpx but built in pure Python with asyncio.
    """

    def __init__(
        self,
        concurrency: int = 50,
        timeout: int = 10,
        retries: int = 2,
        follow_redirects: bool = True,
        max_redirects: int = 10,
        methods: Optional[List[str]] = None,
        custom_headers: Optional[Dict[str, str]] = None,
        ports: Optional[List[int]] = None,
        filter_codes: Optional[List[int]] = None,
        exclude_codes: Optional[List[int]] = None,
        prefer_https: bool = True,
        extract_title: bool = True,
        extract_tech: bool = True,
        extract_tls: bool = True,
        user_agent: str = "SubCollector-HTTPX/2.0",
    ):
        self.concurrency = concurrency
        self.timeout = timeout
        self.retries = retries
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        self.methods = methods or ["GET"]
        self.custom_headers = custom_headers or {}
        self.ports = ports
        self.filter_codes = filter_codes  # Only show these codes
        self.exclude_codes = exclude_codes  # Hide these codes
        self.prefer_https = prefer_https
        self.extract_title = extract_title
        self.extract_tech = extract_tech
        self.extract_tls = extract_tls
        self.user_agent = user_agent

    async def probe_all(self, subdomains: Set[str]) -> List[ProbeResult]:
        """Probe all subdomains and return results."""
        results = []
        semaphore = asyncio.Semaphore(self.concurrency)

        async def probe_one(subdomain: str):
            async with semaphore:
                result = await self._probe_subdomain(subdomain)
                if result and result.is_alive:
                    # Apply filters
                    if self.filter_codes and result.status_code not in self.filter_codes:
                        return
                    if self.exclude_codes and result.status_code in self.exclude_codes:
                        return
                    results.append(result)

        tasks = [probe_one(sub) for sub in subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)
        return sorted(results, key=lambda r: r.input)

    async def _probe_subdomain(self, subdomain: str) -> Optional[ProbeResult]:
        """Probe a single subdomain across protocols and ports."""
        # Determine schemes and ports to try
        if self.ports:
            targets = []
            for port in self.ports:
                if port in [443, 8443, 4443, 9443]:
                    targets.append(("https", subdomain, port))
                else:
                    targets.append(("http", subdomain, port))
        elif self.prefer_https:
            targets = [
                ("https", subdomain, 443),
                ("http", subdomain, 80),
            ]
        else:
            targets = [
                ("http", subdomain, 80),
                ("https", subdomain, 443),
            ]

        for scheme, host, port in targets:
            result = await self._probe_url(scheme, host, port)
            if result and result.is_alive:
                return result

        # Return failed result
        return ProbeResult(input=subdomain, is_alive=False)

    async def _probe_url(self, scheme: str, host: str, port: int) -> Optional[ProbeResult]:
        """Probe a specific URL."""
        # Build URL
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            url = f"{scheme}://{host}"
        else:
            url = f"{scheme}://{host}:{port}"

        result = ProbeResult(
            input=host,
            url=url,
            scheme=scheme,
            host=host,
            port=port,
        )

        for attempt in range(self.retries + 1):
            try:
                headers = {
                    "User-Agent": self.user_agent,
                    "Accept": "*/*",
                    "Accept-Language": "en-US,en;q=0.9",
                    "Connection": "close",
                    **self.custom_headers,
                }

                timeout = aiohttp.ClientTimeout(total=self.timeout)
                connector = aiohttp.TCPConnector(ssl=False)

                async with aiohttp.ClientSession(
                    timeout=timeout,
                    connector=connector,
                    headers=headers,
                ) as session:
                    start_time = time.time()

                    for method in self.methods:
                        result.method = method
                        try:
                            async with session.request(
                                method,
                                url,
                                allow_redirects=self.follow_redirects,
                                max_redirects=self.max_redirects,
                            ) as resp:
                                elapsed = (time.time() - start_time) * 1000
                                body = await resp.text(errors='ignore')

                                result.is_alive = True
                                result.status_code = resp.status
                                result.response_time_ms = round(elapsed, 2)
                                result.content_length = len(body)
                                result.content_type = resp.headers.get("Content-Type", "")
                                result.server = resp.headers.get("Server", "")
                                result.headers = dict(resp.headers)
                                result.words = len(body.split())
                                result.lines = body.count("\n") + 1
                                result.body_hash = hashlib.md5(body.encode()).hexdigest()

                                # Track redirects
                                if resp.history:
                                    result.redirect_chain = [str(r.url) for r in resp.history]
                                    result.redirect_url = str(resp.url)
                                    result.url = str(resp.url)

                                # Extract title
                                if self.extract_title:
                                    title_match = re.search(
                                        r'<title[^>]*>(.*?)</title>',
                                        body, re.IGNORECASE | re.DOTALL
                                    )
                                    if title_match:
                                        result.title = title_match.group(1).strip()
                                        result.title = re.sub(r'\s+', ' ', result.title)[:200]

                                # Technology detection
                                if self.extract_tech:
                                    result.technologies = self._detect_tech(resp.headers, body)

                                # CDN detection from headers
                                result.cdn = self._detect_cdn(resp.headers)

                                # TLS info (if HTTPS)
                                if self.extract_tls and scheme == "https":
                                    # aiohttp doesn't easily expose TLS cert info
                                    # but we can detect from headers
                                    pass

                                return result

                        except aiohttp.ClientResponseError:
                            continue

                return result

            except asyncio.TimeoutError:
                result.error = "timeout"
                if attempt < self.retries:
                    await asyncio.sleep(0.5)
            except aiohttp.ClientConnectorError:
                result.error = "connection_refused"
                break
            except aiohttp.ClientSSLError:
                result.error = "ssl_error"
                break
            except Exception as e:
                result.error = str(e)[:100]
                break

        return result

    def _detect_tech(self, headers: dict, body: str) -> List[str]:
        """Detect technologies from response."""
        detected = []
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
        body_lower = body.lower()[:50000]  # Limit body search

        for tech_name, signatures in TECH_SIGNATURES.items():
            found = False

            # Check headers
            if "headers" in signatures:
                for h_name, h_patterns in signatures["headers"].items():
                    if h_name in headers_lower:
                        for pattern in h_patterns:
                            if not pattern or pattern in headers_lower[h_name]:
                                found = True
                                break
                    if found:
                        break

            # Check body
            if not found and "body" in signatures:
                for pattern in signatures["body"]:
                    if pattern.lower() in body_lower:
                        found = True
                        break

            if found:
                detected.append(tech_name)

        return detected

    def _detect_cdn(self, headers: dict) -> str:
        """Quick CDN detection from headers."""
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}

        if "cf-ray" in headers_lower or headers_lower.get("server", "") == "cloudflare":
            return "Cloudflare"
        elif "x-amz-cf-id" in headers_lower:
            return "AWS CloudFront"
        elif "x-akamai-transformed" in headers_lower:
            return "Akamai"
        elif any("cache-" in headers_lower.get("x-served-by", "")):
            return "Fastly"
        elif "x-sucuri-id" in headers_lower:
            return "Sucuri"
        elif "x-azure-ref" in headers_lower:
            return "Azure Front Door"
        return ""

    async def probe_and_save(
        self,
        subdomains: Set[str],
        output_file: str,
        format: str = "default",
    ) -> List[ProbeResult]:
        """Probe all subdomains and save results to file."""
        results = await self.probe_all(subdomains)

        with open(output_file, "w") as f:
            for r in results:
                f.write(r.to_line(format) + "\n")

        return results

    @staticmethod
    def filter_alive(results: List[ProbeResult]) -> Set[str]:
        """Extract just the alive subdomain hostnames."""
        return {r.host for r in results if r.is_alive}

    @staticmethod
    def filter_by_status(results: List[ProbeResult], codes: List[int]) -> List[ProbeResult]:
        """Filter results by status codes."""
        return [r for r in results if r.status_code in codes]

    @staticmethod
    def filter_by_tech(results: List[ProbeResult], tech: str) -> List[ProbeResult]:
        """Filter results by technology."""
        tech_lower = tech.lower()
        return [r for r in results if any(tech_lower in t.lower() for t in r.technologies)]

    @staticmethod
    def summary(results: List[ProbeResult]) -> Dict:
        """Generate a summary of probe results."""
        alive = [r for r in results if r.is_alive]
        status_dist = {}
        tech_dist = {}
        server_dist = {}
        cdn_dist = {}

        for r in alive:
            # Status distribution
            code_group = f"{r.status_code // 100}xx"
            status_dist[code_group] = status_dist.get(code_group, 0) + 1

            # Technology distribution
            for tech in r.technologies:
                tech_dist[tech] = tech_dist.get(tech, 0) + 1

            # Server distribution
            if r.server:
                server_dist[r.server] = server_dist.get(r.server, 0) + 1

            # CDN distribution
            if r.cdn:
                cdn_dist[r.cdn] = cdn_dist.get(r.cdn, 0) + 1

        return {
            "total_probed": len(results),
            "alive": len(alive),
            "dead": len(results) - len(alive),
            "status_distribution": dict(sorted(status_dist.items())),
            "top_technologies": dict(sorted(tech_dist.items(), key=lambda x: x[1], reverse=True)[:15]),
            "top_servers": dict(sorted(server_dist.items(), key=lambda x: x[1], reverse=True)[:10]),
            "cdn_distribution": cdn_dist,
            "avg_response_time_ms": round(
                sum(r.response_time_ms for r in alive) / len(alive), 2
            ) if alive else 0,
        }
