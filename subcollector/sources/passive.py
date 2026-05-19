"""
Passive subdomain enumeration - collects subdomains from public sources
without sending any traffic to the target domain.
"""

import asyncio
import re
import json
import ssl
from typing import Set, Optional
from urllib.parse import quote

import aiohttp
from bs4 import BeautifulSoup

from ..config import Config


class PassiveCollector:
    """Aggregates subdomains from multiple passive sources concurrently."""

    def __init__(self, domain: str, config: Config, session: Optional[aiohttp.ClientSession] = None):
        self.domain = domain.lower().strip()
        self.config = config
        self.session = session
        self._own_session = session is None
        self.results: dict = {}  # source_name -> set of subdomains
        self.errors: dict = {}   # source_name -> error message

    async def __aenter__(self):
        if self._own_session:
            timeout = aiohttp.ClientTimeout(total=self.config.timeout)
            connector = aiohttp.TCPConnector(ssl=False, limit=self.config.max_concurrent)
            self.session = aiohttp.ClientSession(
                timeout=timeout,
                connector=connector,
                headers={"User-Agent": self.config.user_agent}
            )
        return self

    async def __aexit__(self, *args):
        if self._own_session and self.session:
            await self.session.close()

    async def collect_all(self) -> Set[str]:
        """Run all passive sources concurrently and return unified results."""
        tasks = [
            self._run_source("crt.sh", self._crtsh),
            self._run_source("HackerTarget", self._hackertarget),
            self._run_source("AlienVault OTX", self._alienvault_otx),
            self._run_source("Wayback Machine", self._wayback_machine),
            self._run_source("RapidDNS", self._rapiddns),
            self._run_source("Anubis", self._anubis),
            self._run_source("CertSpotter", self._certspotter),
            self._run_source("ThreatMiner", self._threatminer),
            self._run_source("BufferOver", self._bufferover),
            self._run_source("Omnisint/Crobat", self._omnisint),
            self._run_source("URLScan.io", self._urlscan),
            self._run_source("DNSDumpster", self._dnsdumpster),
            # New free sources
            self._run_source("CommonCrawl", self._commoncrawl),
            self._run_source("Google Dorking", self._google_dorking),
            self._run_source("Bing Search", self._bing_search),
            self._run_source("DuckDuckGo", self._duckduckgo),
            self._run_source("ASN/BGP Discovery", self._asn_bgp_discovery),
            self._run_source("DNSRepo", self._dnsrepo),
            self._run_source("Digitorus", self._digitorus),
            self._run_source("Riddler", self._riddler),
            self._run_source("Archive.org", self._archive_org),
        ]

        # Add API-key sources if configured
        if self.config.virustotal_api_key:
            tasks.append(self._run_source("VirusTotal", self._virustotal))
        if self.config.securitytrails_api_key:
            tasks.append(self._run_source("SecurityTrails", self._securitytrails))
        if self.config.shodan_api_key:
            tasks.append(self._run_source("Shodan", self._shodan))
        if self.config.censys_api_id and self.config.censys_api_secret:
            tasks.append(self._run_source("Censys", self._censys))
        if self.config.binaryedge_api_key:
            tasks.append(self._run_source("BinaryEdge", self._binaryedge))
        if self.config.fullhunt_api_key:
            tasks.append(self._run_source("FullHunt", self._fullhunt))
        if self.config.github_token:
            tasks.append(self._run_source("GitHub", self._github))
        if self.config.netlas_api_key:
            tasks.append(self._run_source("Netlas", self._netlas))
        if self.config.bevigil_api_key:
            tasks.append(self._run_source("BeVigil", self._bevigil))
        if self.config.zoomeye_api_key:
            tasks.append(self._run_source("ZoomEye", self._zoomeye))
        if self.config.hunter_api_key:
            tasks.append(self._run_source("Hunter.io", self._hunter))

        await asyncio.gather(*tasks, return_exceptions=True)

        # Merge all results
        all_subdomains = set()
        for source_subs in self.results.values():
            all_subdomains.update(source_subs)

        return all_subdomains

    async def _run_source(self, name: str, func):
        """Run a single source with error handling."""
        try:
            subs = await func()
            valid_subs = self._validate_subdomains(subs)
            self.results[name] = valid_subs
        except asyncio.TimeoutError:
            self.errors[name] = "Timeout"
            self.results[name] = set()
        except Exception as e:
            self.errors[name] = str(e)
            self.results[name] = set()

    def _validate_subdomains(self, subdomains: Set[str]) -> Set[str]:
        """Filter and validate subdomains to ensure they belong to target domain."""
        valid = set()
        for sub in subdomains:
            sub = sub.lower().strip().rstrip(".")
            # Remove wildcard prefix
            if sub.startswith("*."):
                sub = sub[2:]
            # Must end with the target domain
            if sub.endswith(f".{self.domain}") or sub == self.domain:
                # Basic validation - only valid DNS characters
                if re.match(r'^[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?$', sub):
                    valid.add(sub)
        return valid

    # ========================
    # FREE SOURCES (No API Key)
    # ========================

    async def _crtsh(self) -> Set[str]:
        """Certificate Transparency logs via crt.sh"""
        subdomains = set()
        url = f"https://crt.sh/?q=%25.{self.domain}&output=json"
        async with self.session.get(url) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for name in name_value.split("\n"):
                        name = name.strip().lower()
                        if name:
                            subdomains.add(name)
        return subdomains

    async def _hackertarget(self) -> Set[str]:
        """HackerTarget API - free subdomain lookup."""
        subdomains = set()
        url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
        async with self.session.get(url) as resp:
            if resp.status == 200:
                text = await resp.text()
                if "error" not in text.lower() and "api count" not in text.lower():
                    for line in text.splitlines():
                        parts = line.split(",")
                        if parts:
                            subdomains.add(parts[0].strip())
        return subdomains

    async def _alienvault_otx(self) -> Set[str]:
        """AlienVault OTX - Open Threat Exchange passive DNS."""
        subdomains = set()
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{self.domain}/passive_dns"
        headers = {"Accept": "application/json"}
        async with self.session.get(url, headers=headers) as resp:
            if resp.status == 200:
                data = await resp.json()
                for record in data.get("passive_dns", []):
                    hostname = record.get("hostname", "")
                    if hostname:
                        subdomains.add(hostname)
        return subdomains

    async def _wayback_machine(self) -> Set[str]:
        """Wayback Machine CDX API - historical URL data."""
        subdomains = set()
        url = (
            f"http://web.archive.org/cdx/search/cdx"
            f"?url=*.{self.domain}/*&output=json&fl=original&collapse=urlkey&limit=10000"
        )
        async with self.session.get(url) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for entry in data[1:]:  # Skip header row
                    try:
                        from urllib.parse import urlparse
                        parsed = urlparse(entry[0])
                        hostname = parsed.hostname
                        if hostname:
                            subdomains.add(hostname)
                    except (IndexError, ValueError):
                        continue
        return subdomains

    async def _rapiddns(self) -> Set[str]:
        """RapidDNS.io - DNS database with 8+ billion records."""
        subdomains = set()
        url = f"https://rapiddns.io/subdomain/{self.domain}?full=1#result"
        async with self.session.get(url) as resp:
            if resp.status == 200:
                text = await resp.text()
                # Parse HTML table for subdomains
                pattern = r'<td>([a-zA-Z0-9\.\-]+\.' + re.escape(self.domain) + r')</td>'
                matches = re.findall(pattern, text)
                subdomains.update(matches)
        return subdomains

    async def _anubis(self) -> Set[str]:
        """Anubis DB - subdomain enumeration API."""
        subdomains = set()
        url = f"https://jldc.me/anubis/subdomains/{self.domain}"
        async with self.session.get(url) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                if isinstance(data, list):
                    subdomains.update(data)
        return subdomains

    async def _certspotter(self) -> Set[str]:
        """CertSpotter - Certificate Transparency monitoring."""
        subdomains = set()
        url = f"https://api.certspotter.com/v1/issuances?domain={self.domain}&include_subdomains=true&expand=dns_names"
        async with self.session.get(url) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for cert in data:
                    for name in cert.get("dns_names", []):
                        subdomains.add(name)
        return subdomains

    async def _threatminer(self) -> Set[str]:
        """ThreatMiner - threat intelligence subdomain data."""
        subdomains = set()
        url = f"https://api.threatminer.org/v2/domain.php?q={self.domain}&rt=5"
        async with self.session.get(url) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                results = data.get("results", [])
                if isinstance(results, list):
                    subdomains.update(results)
        return subdomains

    async def _bufferover(self) -> Set[str]:
        """BufferOver DNS records."""
        subdomains = set()
        url = f"https://dns.bufferover.run/dns?q=.{self.domain}"
        async with self.session.get(url) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for record in data.get("FDNS_A", []) or []:
                    parts = record.split(",")
                    if len(parts) >= 2:
                        subdomains.add(parts[1])
                for record in data.get("RDNS", []) or []:
                    parts = record.split(",")
                    if len(parts) >= 2:
                        subdomains.add(parts[1])
        return subdomains

    async def _omnisint(self) -> Set[str]:
        """Omnisint/Crobat - rapid subdomain API."""
        subdomains = set()
        url = f"https://sonar.omnisint.io/subdomains/{self.domain}"
        async with self.session.get(url) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                if isinstance(data, list):
                    subdomains.update(data)
        return subdomains

    async def _urlscan(self) -> Set[str]:
        """URLScan.io - web page scanning service."""
        subdomains = set()
        headers = {}
        if self.config.urlscan_api_key:
            headers["API-Key"] = self.config.urlscan_api_key
        url = f"https://urlscan.io/api/v1/search/?q=domain:{self.domain}&size=1000"
        async with self.session.get(url, headers=headers) as resp:
            if resp.status == 200:
                data = await resp.json()
                for result in data.get("results", []):
                    page = result.get("page", {})
                    domain = page.get("domain", "")
                    if domain:
                        subdomains.add(domain)
        return subdomains

    async def _dnsdumpster(self) -> Set[str]:
        """DNSDumpster - DNS reconnaissance tool."""
        subdomains = set()
        # DNSDumpster requires a CSRF token
        url = "https://dnsdumpster.com/"
        try:
            async with self.session.get(url) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    # Extract CSRF token
                    match = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', text)
                    if match:
                        csrf_token = match.group(1)
                        cookies = resp.cookies
                        # Submit the form
                        data = {
                            "csrfmiddlewaretoken": csrf_token,
                            "targetip": self.domain,
                            "user": "free"
                        }
                        headers = {
                            "Referer": "https://dnsdumpster.com/",
                            "Content-Type": "application/x-www-form-urlencoded"
                        }
                        async with self.session.post(url, data=data, headers=headers) as post_resp:
                            if post_resp.status == 200:
                                html = await post_resp.text()
                                # Extract subdomains from response
                                pattern = r'([a-zA-Z0-9\.\-]+\.' + re.escape(self.domain) + r')'
                                matches = re.findall(pattern, html)
                                subdomains.update(matches)
        except Exception:
            pass
        return subdomains

    # ========================
    # API KEY SOURCES
    # ========================

    async def _virustotal(self) -> Set[str]:
        """VirusTotal - comprehensive threat intelligence."""
        subdomains = set()
        url = f"https://www.virustotal.com/vtapi/v2/domain/report?apikey={self.config.virustotal_api_key}&domain={self.domain}"
        async with self.session.get(url) as resp:
            if resp.status == 200:
                data = await resp.json()
                for sub in data.get("subdomains", []):
                    subdomains.add(sub)
        # Also try v3 API
        url_v3 = f"https://www.virustotal.com/api/v3/domains/{self.domain}/subdomains?limit=1000"
        headers = {"x-apikey": self.config.virustotal_api_key}
        try:
            async with self.session.get(url_v3, headers=headers) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for item in data.get("data", []):
                        sub_id = item.get("id", "")
                        if sub_id:
                            subdomains.add(sub_id)
        except Exception:
            pass
        return subdomains

    async def _securitytrails(self) -> Set[str]:
        """SecurityTrails - extensive DNS and domain intelligence."""
        subdomains = set()
        url = f"https://api.securitytrails.com/v1/domain/{self.domain}/subdomains"
        headers = {"APIKEY": self.config.securitytrails_api_key}
        async with self.session.get(url, headers=headers) as resp:
            if resp.status == 200:
                data = await resp.json()
                for sub in data.get("subdomains", []):
                    subdomains.add(f"{sub}.{self.domain}")
        return subdomains

    async def _shodan(self) -> Set[str]:
        """Shodan - Internet-wide scanning data."""
        subdomains = set()
        url = f"https://api.shodan.io/dns/domain/{self.domain}?key={self.config.shodan_api_key}"
        async with self.session.get(url) as resp:
            if resp.status == 200:
                data = await resp.json()
                for record in data.get("data", []):
                    subdomain = record.get("subdomain", "")
                    if subdomain:
                        subdomains.add(f"{subdomain}.{self.domain}")
                    # Also check value field
                    value = record.get("value", "")
                    if value and self.domain in value:
                        subdomains.add(value)
        return subdomains

    async def _censys(self) -> Set[str]:
        """Censys - Internet-wide certificate and host scanning."""
        subdomains = set()
        url = "https://search.censys.io/api/v2/certificates/search"
        auth = aiohttp.BasicAuth(self.config.censys_api_id, self.config.censys_api_secret)
        params = {"q": f"names: {self.domain}", "per_page": 100}
        async with self.session.get(url, auth=auth, params=params) as resp:
            if resp.status == 200:
                data = await resp.json()
                for hit in data.get("result", {}).get("hits", []):
                    for name in hit.get("names", []):
                        subdomains.add(name)
        return subdomains

    async def _binaryedge(self) -> Set[str]:
        """BinaryEdge - Internet scanning platform."""
        subdomains = set()
        url = f"https://api.binaryedge.io/v2/query/domains/subdomain/{self.domain}"
        headers = {"X-Key": self.config.binaryedge_api_key}
        async with self.session.get(url, headers=headers) as resp:
            if resp.status == 200:
                data = await resp.json()
                for sub in data.get("events", []):
                    subdomains.add(sub)
        return subdomains

    async def _fullhunt(self) -> Set[str]:
        """FullHunt - attack surface management."""
        subdomains = set()
        url = f"https://fullhunt.io/api/v1/domain/{self.domain}/subdomains"
        headers = {"X-API-KEY": self.config.fullhunt_api_key}
        async with self.session.get(url, headers=headers) as resp:
            if resp.status == 200:
                data = await resp.json()
                for host in data.get("hosts", []):
                    subdomains.add(host)
        return subdomains

    async def _github(self) -> Set[str]:
        """GitHub code search for subdomains."""
        subdomains = set()
        headers = {
            "Authorization": f"token {self.config.github_token}",
            "Accept": "application/vnd.github.v3.text-match+json"
        }
        # Search for domain mentions in code
        url = f"https://api.github.com/search/code?q=%22{self.domain}%22&per_page=100"
        async with self.session.get(url, headers=headers) as resp:
            if resp.status == 200:
                data = await resp.json()
                for item in data.get("items", []):
                    for match in item.get("text_matches", []):
                        fragment = match.get("fragment", "")
                        # Extract subdomains from code fragments
                        pattern = r'([a-zA-Z0-9\-]+\.' + re.escape(self.domain) + r')'
                        matches = re.findall(pattern, fragment)
                        subdomains.update(matches)
        return subdomains

    async def _netlas(self) -> Set[str]:
        """Netlas.io - Internet intelligence search engine."""
        subdomains = set()
        url = f"https://app.netlas.io/api/domains/?q=domain:*.{self.domain}&source_type=include&start=0&count=1000"
        headers = {"X-API-Key": self.config.netlas_api_key}
        async with self.session.get(url, headers=headers) as resp:
            if resp.status == 200:
                data = await resp.json()
                for item in data.get("items", []):
                    domain_val = item.get("data", {}).get("domain", "")
                    if domain_val:
                        subdomains.add(domain_val)
        return subdomains

    async def _bevigil(self) -> Set[str]:
        """BeVigil OSINT - mobile app intelligence."""
        subdomains = set()
        url = f"https://osint.bevigil.com/api/{self.domain}/subdomains/"
        headers = {"X-Access-Token": self.config.bevigil_api_key}
        async with self.session.get(url, headers=headers) as resp:
            if resp.status == 200:
                data = await resp.json()
                for sub in data.get("subdomains", []):
                    subdomains.add(sub)
        return subdomains


    # ========================
    # NEW FREE SOURCES
    # ========================

    async def _commoncrawl(self) -> Set[str]:
        """CommonCrawl - Web crawl index with billions of URLs."""
        subdomains = set()
        # Query CommonCrawl index
        index_url = "https://index.commoncrawl.org/CC-MAIN-2024-10-index"
        params = {"url": f"*.{self.domain}", "output": "json", "limit": 5000}
        try:
            async with self.session.get(index_url, params=params) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    for line in text.splitlines():
                        try:
                            record = json.loads(line)
                            url_val = record.get("url", "")
                            from urllib.parse import urlparse
                            parsed = urlparse(url_val)
                            if parsed.hostname:
                                subdomains.add(parsed.hostname)
                        except (json.JSONDecodeError, ValueError):
                            continue
        except Exception:
            pass
        return subdomains

    async def _google_dorking(self) -> Set[str]:
        """Google search dorking for subdomains via scraping."""
        subdomains = set()
        queries = [
            f"site:*.{self.domain}",
            f"site:{self.domain} -www",
        ]
        for query in queries:
            try:
                url = f"https://www.google.com/search?q={quote(query)}&num=100"
                headers = {
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
                }
                async with self.session.get(url, headers=headers) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        pattern = r'([a-zA-Z0-9\-]+\.' + re.escape(self.domain) + r')'
                        matches = re.findall(pattern, text)
                        subdomains.update(matches)
                await asyncio.sleep(2)  # Rate limiting
            except Exception:
                continue
        return subdomains

    async def _bing_search(self) -> Set[str]:
        """Bing search for subdomains."""
        subdomains = set()
        try:
            for page in range(0, 3):
                url = f"https://www.bing.com/search?q=site%3A{self.domain}&first={page * 10}"
                headers = {
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
                }
                async with self.session.get(url, headers=headers) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        pattern = r'([a-zA-Z0-9\-]+\.' + re.escape(self.domain) + r')'
                        matches = re.findall(pattern, text)
                        subdomains.update(matches)
                await asyncio.sleep(1)
        except Exception:
            pass
        return subdomains

    async def _duckduckgo(self) -> Set[str]:
        """DuckDuckGo search for subdomains."""
        subdomains = set()
        try:
            url = f"https://html.duckduckgo.com/html/?q=site%3A{self.domain}"
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            }
            async with self.session.get(url, headers=headers) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    pattern = r'([a-zA-Z0-9\-]+\.' + re.escape(self.domain) + r')'
                    matches = re.findall(pattern, text)
                    subdomains.update(matches)
        except Exception:
            pass
        return subdomains

    async def _asn_bgp_discovery(self) -> Set[str]:
        """ASN/BGP discovery - find subdomains via IP range reverse DNS."""
        subdomains = set()
        try:
            # First, get the organization's ASN from bgp.he.net or similar
            url = f"https://api.hackertarget.com/aslookup/?q={self.domain}"
            async with self.session.get(url) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    # Extract IPs and do reverse DNS
                    ip_pattern = r'\d+\.\d+\.\d+\.\d+'
                    ips = re.findall(ip_pattern, text)
                    for ip in ips[:10]:  # Limit to prevent abuse
                        rev_url = f"https://api.hackertarget.com/reversedns/?q={ip}"
                        async with self.session.get(rev_url) as rev_resp:
                            if rev_resp.status == 200:
                                rev_text = await rev_resp.text()
                                for line in rev_text.splitlines():
                                    if self.domain in line:
                                        parts = line.split()
                                        for part in parts:
                                            if part.endswith(self.domain) or f".{self.domain}" in part:
                                                subdomains.add(part.rstrip("."))
        except Exception:
            pass
        return subdomains

    async def _dnsrepo(self) -> Set[str]:
        """DNSRepo - DNS repository for subdomain lookup."""
        subdomains = set()
        try:
            url = f"https://dnsrepo.noc.org/?domain={self.domain}"
            async with self.session.get(url) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    pattern = r'([a-zA-Z0-9\-]+\.' + re.escape(self.domain) + r')'
                    matches = re.findall(pattern, text)
                    subdomains.update(matches)
        except Exception:
            pass
        return subdomains

    async def _digitorus(self) -> Set[str]:
        """Digitorus/Synapsint - subdomain enumeration."""
        subdomains = set()
        try:
            url = f"https://synapsint.com/report.php"
            data = {"name": self.domain, "btn": "Search"}
            async with self.session.post(url, data=data) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    pattern = r'([a-zA-Z0-9\-]+\.' + re.escape(self.domain) + r')'
                    matches = re.findall(pattern, text)
                    subdomains.update(matches)
        except Exception:
            pass
        return subdomains

    async def _riddler(self) -> Set[str]:
        """Riddler.io - subdomain search."""
        subdomains = set()
        try:
            url = f"https://riddler.io/search/exportcsv?q=pld:{self.domain}"
            async with self.session.get(url) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    pattern = r'([a-zA-Z0-9\-]+\.' + re.escape(self.domain) + r')'
                    matches = re.findall(pattern, text)
                    subdomains.update(matches)
        except Exception:
            pass
        return subdomains

    async def _archive_org(self) -> Set[str]:
        """Archive.org additional search - domain listing."""
        subdomains = set()
        try:
            url = f"https://web.archive.org/cdx/search/cdx?url=*.{self.domain}&output=text&fl=original&collapse=urlkey&limit=5000"
            async with self.session.get(url) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    from urllib.parse import urlparse
                    for line in text.splitlines():
                        try:
                            parsed = urlparse(line.strip())
                            if parsed.hostname and self.domain in parsed.hostname:
                                subdomains.add(parsed.hostname)
                        except Exception:
                            continue
        except Exception:
            pass
        return subdomains

    async def _zoomeye(self) -> Set[str]:
        """ZoomEye - cyberspace search engine."""
        subdomains = set()
        try:
            url = f"https://api.zoomeye.org/domain/search?q={self.domain}&type=1&page=1"
            headers = {"API-KEY": self.config.zoomeye_api_key}
            async with self.session.get(url, headers=headers) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for item in data.get("list", []):
                        name = item.get("name", "")
                        if name:
                            subdomains.add(name)
        except Exception:
            pass
        return subdomains

    async def _hunter(self) -> Set[str]:
        """Hunter.io - email and domain intelligence."""
        subdomains = set()
        try:
            url = f"https://api.hunter.io/v2/domain-search?domain={self.domain}&api_key={self.config.hunter_api_key}"
            async with self.session.get(url) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    # Extract subdomains from email patterns
                    for email in data.get("data", {}).get("emails", []):
                        sources = email.get("sources", [])
                        for source in sources:
                            domain_val = source.get("domain", "")
                            if domain_val and self.domain in domain_val:
                                subdomains.add(domain_val)
        except Exception:
            pass
        return subdomains
