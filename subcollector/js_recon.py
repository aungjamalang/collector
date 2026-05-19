"""
JS Recon Module - JavaScript File Analysis for Bug Bounty
==========================================================
Automated pipeline to find low-hanging bugs by:
1. Discovering all JavaScript files from alive subdomains
2. Downloading and validating JS files
3. Extracting sensitive data:
   - API endpoints and paths
   - API keys, tokens, secrets
   - Internal/private URLs
   - Cloud service URLs (S3 buckets, Firebase, etc.)
   - Hardcoded credentials
   - Email addresses
   - IP addresses and internal hosts
   - GraphQL endpoints
   - WebSocket URLs
   - JWT tokens
   - OAuth/Auth endpoints
   - Debug/admin paths
   - Source maps

Usage:
  subcollector -d example.com --js-recon
  subcollector -d example.com --pipeline --js-recon
  subcollector -d example.com --js-recon --js-download --js-secrets
"""

import asyncio
import re
import os
import json
import hashlib
import time
from typing import Set, List, Dict, Optional, Tuple
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse, urljoin
from collections import defaultdict

import aiohttp



# ========================
# DATA CLASSES
# ========================

@dataclass
class JSFile:
    """Represents a discovered JavaScript file."""
    url: str
    source_page: str = ""
    size: int = 0
    hash: str = ""
    is_valid: bool = False
    is_minified: bool = False
    is_source_map: bool = False
    status_code: int = 0
    content_type: str = ""
    local_path: str = ""


@dataclass
class SecretFinding:
    """A sensitive finding extracted from a JS file."""
    type: str  # e.g., "api_key", "endpoint", "secret", "cloud_url"
    value: str
    context: str = ""  # surrounding code for reference
    js_file: str = ""
    line_number: int = 0
    severity: str = "info"  # info, low, medium, high, critical
    description: str = ""


@dataclass
class EndpointFinding:
    """An API endpoint or path extracted from JS."""
    path: str
    method: str = ""  # GET, POST, PUT, DELETE, etc.
    full_url: str = ""
    js_file: str = ""
    has_params: bool = False
    params: List[str] = field(default_factory=list)
    category: str = "other"  # api, admin, auth, internal, graphql, websocket



# ========================
# SECRET PATTERNS (Regex)
# ========================

SECRET_PATTERNS = {
    # API Keys & Tokens
    "AWS Access Key": {
        "pattern": r"(?:AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
        "severity": "critical",
    },
    "AWS Secret Key": {
        "pattern": r"(?i)aws[_\-]?secret[_\-]?(?:access)?[_\-]?key[\s]*[=:\"']+\s*([A-Za-z0-9/+=]{40})",
        "severity": "critical",
    },
    "Google API Key": {
        "pattern": r"AIza[0-9A-Za-z\-_]{35}",
        "severity": "high",
    },
    "Google OAuth": {
        "pattern": r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",
        "severity": "high",
    },
    "Firebase URL": {
        "pattern": r"https?://[a-zA-Z0-9\-]+\.firebaseio\.com",
        "severity": "medium",
    },
    "Firebase API Key": {
        "pattern": r"(?i)firebase[_\-]?(?:api)?[_\-]?key[\s]*[=:\"']+\s*([A-Za-z0-9\-_]{20,})",
        "severity": "high",
    },
    "GitHub Token": {
        "pattern": r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}",
        "severity": "critical",
    },
    "GitHub OAuth": {
        "pattern": r"(?i)github[_\-]?(?:token|secret|key|oauth)[\s]*[=:\"']+\s*([A-Za-z0-9\-_]{20,})",
        "severity": "high",
    },
    "Slack Token": {
        "pattern": r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*",
        "severity": "critical",
    },
    "Slack Webhook": {
        "pattern": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,}/B[a-zA-Z0-9_]{8,}/[a-zA-Z0-9_]{24,}",
        "severity": "high",
    },
    "Stripe Key": {
        "pattern": r"(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{24,}",
        "severity": "critical",
    },
    "Square Access Token": {
        "pattern": r"sq0atp-[0-9A-Za-z\-_]{22,}",
        "severity": "high",
    },
    "Twilio API Key": {
        "pattern": r"SK[0-9a-fA-F]{32}",
        "severity": "high",
    },
    "SendGrid API Key": {
        "pattern": r"SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}",
        "severity": "high",
    },
    "Mailgun API Key": {
        "pattern": r"key-[0-9a-zA-Z]{32}",
        "severity": "high",
    },
    "Heroku API Key": {
        "pattern": r"(?i)heroku[_\-]?(?:api)?[_\-]?key[\s]*[=:\"']+\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
        "severity": "high",
    },
    "JWT Token": {
        "pattern": r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+",
        "severity": "medium",
    },
    "Private Key": {
        "pattern": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        "severity": "critical",
    },
    "Generic API Key": {
        "pattern": r"(?i)(?:api[_\-]?key|apikey|api_secret|api_token)[\s]*[=:\"']+\s*[\"']?([A-Za-z0-9\-_]{16,64})[\"']?",
        "severity": "medium",
    },
    "Generic Secret": {
        "pattern": r"(?i)(?:secret|password|passwd|pwd|token|auth_token|access_token|client_secret)[\s]*[=:\"']+\s*[\"']?([A-Za-z0-9\-_!@#$%^&*]{8,64})[\"']?",
        "severity": "medium",
    },
    "Basic Auth": {
        "pattern": r"(?i)(?:basic|bearer)\s+[A-Za-z0-9+/=]{20,}",
        "severity": "high",
    },
    "Authorization Header": {
        "pattern": r"(?i)[\"']?authorization[\"']?\s*[:=]\s*[\"'](?:Basic|Bearer|Token)\s+[A-Za-z0-9+/=\-_.]+[\"']",
        "severity": "high",
    },
}



# Cloud & Infrastructure patterns
CLOUD_PATTERNS = {
    "S3 Bucket": {
        "pattern": r"(?:https?://)?(?:[a-zA-Z0-9\-]+\.)?s3[.\-](?:us|eu|ap|sa|ca|me|af)?\-?(?:east|west|north|south|central|southeast|northeast)?\-?[0-9]?\.?amazonaws\.com(?:/[^\s\"'<>]*)?",
        "severity": "medium",
    },
    "S3 Bucket (path style)": {
        "pattern": r"(?:https?://)?s3\.amazonaws\.com/[a-zA-Z0-9\-_.]+",
        "severity": "medium",
    },
    "Azure Blob Storage": {
        "pattern": r"https?://[a-zA-Z0-9\-]+\.blob\.core\.windows\.net(?:/[^\s\"'<>]*)?",
        "severity": "medium",
    },
    "Azure Table": {
        "pattern": r"https?://[a-zA-Z0-9\-]+\.table\.core\.windows\.net",
        "severity": "medium",
    },
    "Google Cloud Storage": {
        "pattern": r"https?://storage\.googleapis\.com/[a-zA-Z0-9\-_.]+",
        "severity": "medium",
    },
    "Google Cloud Storage (gs://)": {
        "pattern": r"gs://[a-zA-Z0-9\-_.]+",
        "severity": "medium",
    },
    "DigitalOcean Spaces": {
        "pattern": r"https?://[a-zA-Z0-9\-]+\.digitaloceanspaces\.com(?:/[^\s\"'<>]*)?",
        "severity": "medium",
    },
    "Cloudfront Domain": {
        "pattern": r"https?://[a-zA-Z0-9]+\.cloudfront\.net",
        "severity": "low",
    },
}

# Endpoint extraction patterns
ENDPOINT_PATTERNS = {
    "Absolute URL Path": {
        "pattern": r"""(?:["'`])(/(?:api|v[0-9]+|graphql|admin|auth|internal|debug|console|ws|socket|webhook|callback|oauth|token|login|signup|register|upload|download|export|import|search|user|account|profile|settings|config|health|status|metrics|manage|dashboard|panel|portal)[^\s"'`<>]*?)(?:["'`])""",
        "category": "api",
    },
    "REST API Path": {
        "pattern": r"""(?:["'`])((?:/api/|/v[0-9]+/|/rest/)[^\s"'`<>]{2,})(?:["'`])""",
        "category": "api",
    },
    "Full URL": {
        "pattern": r"""(?:["'`])(https?://[^\s"'`<>]{10,})(?:["'`])""",
        "category": "url",
    },
    "Relative Path": {
        "pattern": r"""(?:["'`])(/[a-zA-Z0-9_\-/]{3,}(?:\.[a-zA-Z]{2,4})?)(?:["'`])""",
        "category": "path",
    },
    "GraphQL Endpoint": {
        "pattern": r"""(?:["'`])([^\s"'`]*graphql[^\s"'`]*)(?:["'`])""",
        "category": "graphql",
    },
    "WebSocket URL": {
        "pattern": r"""(?:["'`])(wss?://[^\s"'`<>]+)(?:["'`])""",
        "category": "websocket",
    },
    "Internal IP/Host": {
        "pattern": r"""(?:["'`])((?:https?://)?(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.0\.0\.1|localhost)[^\s"'`<>]*)(?:["'`])""",
        "category": "internal",
    },
}

# Sensitive info patterns
SENSITIVE_PATTERNS = {
    "Email Address": {
        "pattern": r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
        "severity": "info",
    },
    "IP Address (Private)": {
        "pattern": r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b",
        "severity": "low",
    },
    "Source Map Reference": {
        "pattern": r"//[#@]\s*sourceMappingURL=([^\s]+\.map)",
        "severity": "info",
    },
    "TODO/FIXME/HACK Comment": {
        "pattern": r"(?://|/\*)\s*(?:TODO|FIXME|HACK|XXX|BUG|TEMP)[:\s].*",
        "severity": "info",
    },
    "Hardcoded Password": {
        "pattern": r"""(?i)(?:password|passwd|pwd)\s*[=:]\s*["']([^"']{4,})["']""",
        "severity": "high",
    },
    "Database Connection String": {
        "pattern": r"(?:mongodb|postgres|mysql|redis|amqp|mssql)://[^\s\"'<>]+",
        "severity": "critical",
    },
    "OAuth Client ID": {
        "pattern": r"(?i)(?:client[_\-]?id|oauth[_\-]?client)[\s]*[=:\"']+\s*([A-Za-z0-9\-_.]{10,})",
        "severity": "medium",
    },
    "Webhook URL": {
        "pattern": r"https?://[^\s\"'<>]*(?:webhook|hook|notify|callback)[^\s\"'<>]*",
        "severity": "low",
    },
}



# HTTP methods for endpoint context detection
HTTP_METHODS_PATTERN = re.compile(
    r"""(?:fetch|axios|ajax|\$\.(?:get|post|put|delete|patch)|XMLHttpRequest|\.(?:get|post|put|delete|patch|request))\s*\(\s*["'`]([^"'`]+)["'`]""",
    re.IGNORECASE
)

# Common false positive patterns to filter
FALSE_POSITIVE_PATHS = {
    "/node_modules/", "/bower_components/", "/vendor/",
    ".min.js", ".bundle.js", "webpack", "polyfill",
    "/static/js/", "/assets/js/", "/dist/",
    "data:image", "data:application", "javascript:void",
}


class JSRecon:
    """
    JavaScript Recon Engine - discovers, downloads, and analyzes JS files
    to extract sensitive endpoints, secrets, and paths for bug bounty hunting.
    """

    def __init__(
        self,
        domain: str,
        output_dir: str = "js_recon",
        concurrency: int = 30,
        timeout: int = 15,
        download_js: bool = True,
        max_file_size: int = 10 * 1024 * 1024,  # 10MB max
        user_agent: str = "SubCollector-JSRecon/2.0",
    ):
        self.domain = domain
        self.output_dir = Path(output_dir)
        self.concurrency = concurrency
        self.timeout = timeout
        self.download_js = download_js
        self.max_file_size = max_file_size
        self.user_agent = user_agent

        # Results
        self.js_files: List[JSFile] = []
        self.secrets: List[SecretFinding] = []
        self.endpoints: List[EndpointFinding] = []
        self.source_maps: List[str] = []

        # Create output directories
        self.output_dir.mkdir(parents=True, exist_ok=True)
        (self.output_dir / "downloads").mkdir(exist_ok=True)

    async def run(self, subdomains: Set[str]) -> Dict:
        """Execute full JS recon pipeline."""
        # Phase 1: Discover JS files
        js_urls = await self.discover_js_files(subdomains)

        # Phase 2: Download and validate
        valid_js = await self.download_and_validate(js_urls)

        # Phase 3: Extract secrets and endpoints
        await self.analyze_js_files(valid_js)

        # Phase 4: Save results
        return self.save_results()

    # ========================
    # PHASE 1: DISCOVERY
    # ========================

    async def discover_js_files(self, subdomains: Set[str]) -> Set[str]:
        """Discover JS files from multiple sources."""
        all_js_urls = set()
        semaphore = asyncio.Semaphore(self.concurrency)

        # Method 1: Crawl pages for <script src="...">
        async def crawl_page(subdomain: str):
            async with semaphore:
                try:
                    timeout = aiohttp.ClientTimeout(total=self.timeout)
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        for scheme in ["https", "http"]:
                            try:
                                url = f"{scheme}://{subdomain}"
                                headers = {"User-Agent": self.user_agent}
                                async with session.get(url, headers=headers, ssl=False) as resp:
                                    if resp.status == 200:
                                        html = await resp.text(errors='ignore')
                                        # Extract script src
                                        script_srcs = re.findall(
                                            r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']',
                                            html, re.IGNORECASE
                                        )
                                        for src in script_srcs:
                                            full_url = self._resolve_url(src, url)
                                            if full_url:
                                                all_js_urls.add(full_url)

                                        # Also look for dynamically loaded JS
                                        dynamic_js = re.findall(
                                            r"""(?:import|require|loadScript|src)\s*[\(=]\s*["'`]([^"'`]+\.js[^"'`]*)["'`]""",
                                            html
                                        )
                                        for src in dynamic_js:
                                            full_url = self._resolve_url(src, url)
                                            if full_url:
                                                all_js_urls.add(full_url)
                                        break
                            except Exception:
                                continue
                except Exception:
                    pass

        # Method 2: Common JS paths brute force
        common_js_paths = [
            "/main.js", "/app.js", "/bundle.js", "/vendor.js",
            "/static/js/main.js", "/static/js/app.js",
            "/assets/js/app.js", "/assets/js/main.js",
            "/dist/main.js", "/dist/bundle.js",
            "/js/app.js", "/js/main.js", "/js/scripts.js",
            "/build/static/js/main.js", "/build/bundle.js",
            "/_next/static/chunks/main.js",
            "/_next/static/chunks/pages/_app.js",
            "/static/js/2.chunk.js", "/static/js/main.chunk.js",
            "/wp-content/themes/theme/js/scripts.js",
            "/wp-includes/js/jquery/jquery.min.js",
            "/runtime.js", "/polyfills.js", "/scripts.js",
            "/chunk-vendors.js", "/chunk-common.js",
        ]

        async def check_common_path(subdomain: str, path: str):
            async with semaphore:
                try:
                    timeout = aiohttp.ClientTimeout(total=5)
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        for scheme in ["https", "http"]:
                            url = f"{scheme}://{subdomain}{path}"
                            try:
                                async with session.head(url, ssl=False) as resp:
                                    if resp.status == 200:
                                        ct = resp.headers.get("Content-Type", "")
                                        if "javascript" in ct or "application/js" in ct or path.endswith(".js"):
                                            all_js_urls.add(url)
                                        break
                            except Exception:
                                continue
                except Exception:
                    pass

        # Method 3: Wayback Machine JS files
        async def wayback_js(subdomain: str):
            async with semaphore:
                try:
                    timeout = aiohttp.ClientTimeout(total=self.timeout)
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        url = f"http://web.archive.org/cdx/search/cdx?url={subdomain}/*.js&output=text&fl=original&collapse=urlkey&limit=500"
                        async with session.get(url) as resp:
                            if resp.status == 200:
                                text = await resp.text()
                                for line in text.splitlines():
                                    line = line.strip()
                                    if line and line.endswith(".js"):
                                        all_js_urls.add(line)
                except Exception:
                    pass

        # Execute all discovery methods
        tasks = []
        for sub in list(subdomains)[:100]:  # Limit to 100 subdomains
            tasks.append(crawl_page(sub))
            tasks.append(wayback_js(sub))
            for path in common_js_paths[:10]:  # Top 10 common paths
                tasks.append(check_common_path(sub, path))

        await asyncio.gather(*tasks, return_exceptions=True)

        # Filter and deduplicate
        filtered = set()
        for url in all_js_urls:
            # Skip obvious false positives
            if any(fp in url.lower() for fp in ["data:image", "javascript:void", "about:blank"]):
                continue
            # Must end with .js or contain javascript content type indicator
            if ".js" in urlparse(url).path:
                filtered.add(url)

        return filtered



    # ========================
    # PHASE 2: DOWNLOAD & VALIDATE
    # ========================

    async def download_and_validate(self, js_urls: Set[str]) -> List[JSFile]:
        """Download JS files and validate them."""
        valid_files = []
        semaphore = asyncio.Semaphore(self.concurrency)

        async def download_one(url: str):
            async with semaphore:
                js_file = JSFile(url=url)
                try:
                    timeout = aiohttp.ClientTimeout(total=self.timeout)
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        headers = {"User-Agent": self.user_agent}
                        async with session.get(url, headers=headers, ssl=False) as resp:
                            js_file.status_code = resp.status
                            js_file.content_type = resp.headers.get("Content-Type", "")

                            if resp.status != 200:
                                return

                            # Check content type
                            ct = js_file.content_type.lower()
                            if not any(t in ct for t in ["javascript", "ecmascript", "text/plain", "application/x-js"]):
                                # Some servers don't set correct content type
                                if not url.endswith(".js"):
                                    return

                            # Read content with size limit
                            content = await resp.read()
                            if len(content) > self.max_file_size:
                                return
                            if len(content) < 50:  # Too small to be useful
                                return

                            text_content = content.decode('utf-8', errors='ignore')

                            # Validate it's actual JavaScript (not HTML error page)
                            if text_content.strip().startswith("<!DOCTYPE") or text_content.strip().startswith("<html"):
                                return

                            js_file.is_valid = True
                            js_file.size = len(content)
                            js_file.hash = hashlib.md5(content).hexdigest()
                            js_file.is_minified = self._is_minified(text_content)

                            # Check for source map reference
                            map_match = re.search(r'//[#@]\s*sourceMappingURL=(\S+)', text_content)
                            if map_match:
                                map_url = map_match.group(1)
                                if not map_url.startswith("http"):
                                    map_url = urljoin(url, map_url)
                                self.source_maps.append(map_url)

                            # Save to disk if enabled
                            if self.download_js:
                                safe_name = self._safe_filename(url)
                                filepath = self.output_dir / "downloads" / safe_name
                                with open(filepath, "wb") as f:
                                    f.write(content)
                                js_file.local_path = str(filepath)

                            valid_files.append(js_file)

                except Exception:
                    pass

        tasks = [download_one(url) for url in js_urls]
        await asyncio.gather(*tasks, return_exceptions=True)

        self.js_files = valid_files
        return valid_files

    # ========================
    # PHASE 3: ANALYSIS
    # ========================

    async def analyze_js_files(self, js_files: List[JSFile]):
        """Analyze downloaded JS files for secrets and endpoints."""
        for js_file in js_files:
            if not js_file.local_path or not os.path.exists(js_file.local_path):
                continue

            try:
                with open(js_file.local_path, 'r', errors='ignore') as f:
                    content = f.read()

                # Extract secrets
                self._extract_secrets(content, js_file.url)

                # Extract endpoints
                self._extract_endpoints(content, js_file.url)

                # Extract cloud URLs
                self._extract_cloud_urls(content, js_file.url)

                # Extract sensitive info
                self._extract_sensitive_info(content, js_file.url)

            except Exception:
                continue

    def _extract_secrets(self, content: str, js_url: str):
        """Extract API keys, tokens, and secrets from JS content."""
        for secret_name, config in SECRET_PATTERNS.items():
            try:
                matches = re.finditer(config["pattern"], content)
                for match in matches:
                    value = match.group(0)
                    # Get context (surrounding 100 chars)
                    start = max(0, match.start() - 50)
                    end = min(len(content), match.end() + 50)
                    context = content[start:end].strip()

                    # Calculate line number
                    line_num = content[:match.start()].count('\n') + 1

                    # Skip if looks like example/placeholder
                    if self._is_placeholder(value):
                        continue

                    self.secrets.append(SecretFinding(
                        type=secret_name,
                        value=value[:200],  # Truncate long values
                        context=context[:300],
                        js_file=js_url,
                        line_number=line_num,
                        severity=config["severity"],
                        description=f"Found {secret_name} in {os.path.basename(urlparse(js_url).path)}",
                    ))
            except Exception:
                continue

    def _extract_endpoints(self, content: str, js_url: str):
        """Extract API endpoints and paths from JS content."""
        found_paths = set()

        # Method 1: Pattern-based extraction
        for ep_name, config in ENDPOINT_PATTERNS.items():
            try:
                matches = re.finditer(config["pattern"], content)
                for match in matches:
                    path = match.group(1) if match.groups() else match.group(0)
                    path = path.strip()

                    # Filter noise
                    if len(path) < 3 or len(path) > 500:
                        continue
                    if any(fp in path.lower() for fp in FALSE_POSITIVE_PATHS):
                        continue
                    if path in found_paths:
                        continue

                    found_paths.add(path)

                    # Detect parameters
                    has_params = "?" in path or ":" in path or "{" in path
                    params = []
                    if "?" in path:
                        query = path.split("?", 1)[1] if "?" in path else ""
                        params = [p.split("=")[0] for p in query.split("&") if "=" in p]
                    elif "{" in path:
                        params = re.findall(r'\{([^}]+)\}', path)
                    elif ":" in path:
                        params = re.findall(r':([a-zA-Z_]+)', path)

                    self.endpoints.append(EndpointFinding(
                        path=path,
                        full_url=path if path.startswith("http") else "",
                        js_file=js_url,
                        has_params=has_params,
                        params=params,
                        category=config.get("category", "other"),
                    ))
            except Exception:
                continue

        # Method 2: HTTP method context extraction
        try:
            for match in HTTP_METHODS_PATTERN.finditer(content):
                path = match.group(1).strip()
                if len(path) < 3 or len(path) > 500:
                    continue
                if path in found_paths:
                    continue
                if any(fp in path.lower() for fp in FALSE_POSITIVE_PATHS):
                    continue

                found_paths.add(path)

                # Detect HTTP method from context
                method_context = content[max(0, match.start()-20):match.start()].lower()
                method = "GET"
                if "post" in method_context:
                    method = "POST"
                elif "put" in method_context:
                    method = "PUT"
                elif "delete" in method_context:
                    method = "DELETE"
                elif "patch" in method_context:
                    method = "PATCH"

                self.endpoints.append(EndpointFinding(
                    path=path,
                    method=method,
                    full_url=path if path.startswith("http") else "",
                    js_file=js_url,
                    category="api",
                ))
        except Exception:
            pass

    def _extract_cloud_urls(self, content: str, js_url: str):
        """Extract cloud service URLs (S3, Azure, GCS, etc.)."""
        for cloud_name, config in CLOUD_PATTERNS.items():
            try:
                matches = re.finditer(config["pattern"], content)
                for match in matches:
                    value = match.group(0)
                    line_num = content[:match.start()].count('\n') + 1

                    self.secrets.append(SecretFinding(
                        type=cloud_name,
                        value=value,
                        js_file=js_url,
                        line_number=line_num,
                        severity=config["severity"],
                        description=f"Cloud resource URL found: {cloud_name}",
                    ))
            except Exception:
                continue

    def _extract_sensitive_info(self, content: str, js_url: str):
        """Extract emails, IPs, source maps, and other sensitive info."""
        for info_name, config in SENSITIVE_PATTERNS.items():
            try:
                matches = re.finditer(config["pattern"], content)
                seen = set()
                for match in matches:
                    value = match.group(0)
                    if value in seen:
                        continue
                    seen.add(value)

                    if self._is_placeholder(value):
                        continue

                    line_num = content[:match.start()].count('\n') + 1

                    self.secrets.append(SecretFinding(
                        type=info_name,
                        value=value[:200],
                        js_file=js_url,
                        line_number=line_num,
                        severity=config["severity"],
                    ))
            except Exception:
                continue



    # ========================
    # PHASE 4: OUTPUT
    # ========================

    def save_results(self) -> Dict:
        """Save all results to organized output files."""
        saved_files = {}

        # Save all discovered JS file URLs
        js_urls_file = self.output_dir / f"{self.domain}_js_files.txt"
        with open(js_urls_file, "w") as f:
            for js in sorted(self.js_files, key=lambda x: x.url):
                f.write(f"{js.url}\n")
        saved_files["js_files"] = str(js_urls_file)

        # Save secrets by severity
        if self.secrets:
            # All secrets
            secrets_file = self.output_dir / f"{self.domain}_secrets.json"
            secrets_data = []
            for s in sorted(self.secrets, key=lambda x: (
                {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(x.severity, 5)
            )):
                secrets_data.append({
                    "type": s.type,
                    "value": s.value,
                    "severity": s.severity,
                    "js_file": s.js_file,
                    "line": s.line_number,
                    "context": s.context,
                })
            with open(secrets_file, "w") as f:
                json.dump(secrets_data, f, indent=2)
            saved_files["secrets_json"] = str(secrets_file)

            # High/Critical secrets (quick view)
            critical_file = self.output_dir / f"{self.domain}_secrets_critical.txt"
            with open(critical_file, "w") as f:
                for s in self.secrets:
                    if s.severity in ("critical", "high"):
                        f.write(f"[{s.severity.upper()}] {s.type}: {s.value}\n")
                        f.write(f"  File: {s.js_file}\n")
                        f.write(f"  Line: {s.line_number}\n\n")
            saved_files["secrets_critical"] = str(critical_file)

        # Save endpoints
        if self.endpoints:
            # All endpoints as text
            endpoints_file = self.output_dir / f"{self.domain}_endpoints.txt"
            with open(endpoints_file, "w") as f:
                for ep in sorted(set(e.path for e in self.endpoints)):
                    f.write(f"{ep}\n")
            saved_files["endpoints"] = str(endpoints_file)

            # Endpoints with metadata as JSON
            endpoints_json = self.output_dir / f"{self.domain}_endpoints.json"
            ep_data = []
            seen_paths = set()
            for ep in self.endpoints:
                if ep.path in seen_paths:
                    continue
                seen_paths.add(ep.path)
                ep_data.append({
                    "path": ep.path,
                    "method": ep.method,
                    "category": ep.category,
                    "has_params": ep.has_params,
                    "params": ep.params,
                    "js_file": ep.js_file,
                })
            with open(endpoints_json, "w") as f:
                json.dump(ep_data, f, indent=2)
            saved_files["endpoints_json"] = str(endpoints_json)

            # Endpoints by category
            by_category = defaultdict(set)
            for ep in self.endpoints:
                by_category[ep.category].add(ep.path)

            for category, paths in by_category.items():
                cat_file = self.output_dir / f"{self.domain}_endpoints_{category}.txt"
                with open(cat_file, "w") as f:
                    for path in sorted(paths):
                        f.write(f"{path}\n")
                saved_files[f"endpoints_{category}"] = str(cat_file)

            # Parameterized endpoints (great for fuzzing)
            param_endpoints = [ep for ep in self.endpoints if ep.has_params]
            if param_endpoints:
                params_file = self.output_dir / f"{self.domain}_endpoints_with_params.txt"
                with open(params_file, "w") as f:
                    for ep in param_endpoints:
                        params_str = ",".join(ep.params) if ep.params else ""
                        f.write(f"{ep.path} [{ep.method or 'GET'}] params: {params_str}\n")
                saved_files["endpoints_parameterized"] = str(params_file)

        # Save source maps
        if self.source_maps:
            maps_file = self.output_dir / f"{self.domain}_source_maps.txt"
            with open(maps_file, "w") as f:
                for sm in sorted(set(self.source_maps)):
                    f.write(f"{sm}\n")
            saved_files["source_maps"] = str(maps_file)

        # Save summary
        summary = {
            "domain": self.domain,
            "total_js_files": len(self.js_files),
            "valid_js_files": len([j for j in self.js_files if j.is_valid]),
            "total_secrets": len(self.secrets),
            "critical_secrets": len([s for s in self.secrets if s.severity == "critical"]),
            "high_secrets": len([s for s in self.secrets if s.severity == "high"]),
            "medium_secrets": len([s for s in self.secrets if s.severity == "medium"]),
            "total_endpoints": len(set(e.path for e in self.endpoints)),
            "api_endpoints": len([e for e in self.endpoints if e.category == "api"]),
            "internal_endpoints": len([e for e in self.endpoints if e.category == "internal"]),
            "graphql_endpoints": len([e for e in self.endpoints if e.category == "graphql"]),
            "websocket_urls": len([e for e in self.endpoints if e.category == "websocket"]),
            "source_maps_found": len(self.source_maps),
            "output_files": saved_files,
        }
        summary_file = self.output_dir / f"{self.domain}_js_recon_summary.json"
        with open(summary_file, "w") as f:
            json.dump(summary, f, indent=2)
        saved_files["summary"] = str(summary_file)

        return saved_files

    # ========================
    # UTILITY METHODS
    # ========================

    def _resolve_url(self, src: str, base_url: str) -> Optional[str]:
        """Resolve a relative URL to absolute."""
        try:
            if src.startswith("//"):
                return f"https:{src}"
            elif src.startswith("http"):
                return src
            elif src.startswith("/"):
                parsed = urlparse(base_url)
                return f"{parsed.scheme}://{parsed.netloc}{src}"
            else:
                return urljoin(base_url, src)
        except Exception:
            return None

    def _safe_filename(self, url: str) -> str:
        """Generate a safe filename from URL."""
        parsed = urlparse(url)
        name = f"{parsed.netloc}{parsed.path}".replace("/", "_").replace(".", "_")
        if len(name) > 100:
            name = name[:80] + "_" + hashlib.md5(url.encode()).hexdigest()[:10]
        return name + ".js"

    def _is_minified(self, content: str) -> bool:
        """Check if JS content is minified."""
        lines = content.split('\n')
        if len(lines) < 5:
            return True
        avg_line_length = sum(len(l) for l in lines[:100]) / min(len(lines), 100)
        return avg_line_length > 200

    def _is_placeholder(self, value: str) -> bool:
        """Check if a value looks like a placeholder/example."""
        placeholders = [
            "xxxx", "yyyy", "zzzz", "example", "your_", "my_", "test",
            "CHANGEME", "TODO", "placeholder", "dummy", "sample",
            "insert_", "replace_", "fill_in", "YOUR_", "ENTER_",
            "0000000", "1234567", "abcdef", "xxxxxxxx",
        ]
        value_lower = value.lower()
        return any(p in value_lower for p in placeholders)

    def get_summary_text(self) -> str:
        """Generate a human-readable summary."""
        lines = [
            f"JS Recon Results for {self.domain}",
            "=" * 50,
            f"JS Files Found: {len(self.js_files)}",
            f"Valid/Downloaded: {len([j for j in self.js_files if j.is_valid])}",
            f"Source Maps: {len(self.source_maps)}",
            "",
            "SECRETS:",
            f"  Critical: {len([s for s in self.secrets if s.severity == 'critical'])}",
            f"  High: {len([s for s in self.secrets if s.severity == 'high'])}",
            f"  Medium: {len([s for s in self.secrets if s.severity == 'medium'])}",
            f"  Low/Info: {len([s for s in self.secrets if s.severity in ('low', 'info')])}",
            "",
            "ENDPOINTS:",
            f"  Total Unique: {len(set(e.path for e in self.endpoints))}",
            f"  API: {len([e for e in self.endpoints if e.category == 'api'])}",
            f"  Internal: {len([e for e in self.endpoints if e.category == 'internal'])}",
            f"  GraphQL: {len([e for e in self.endpoints if e.category == 'graphql'])}",
            f"  WebSocket: {len([e for e in self.endpoints if e.category == 'websocket'])}",
            f"  With Params: {len([e for e in self.endpoints if e.has_params])}",
        ]

        if self.secrets:
            lines.append("")
            lines.append("TOP FINDINGS:")
            for s in self.secrets[:10]:
                if s.severity in ("critical", "high"):
                    lines.append(f"  [{s.severity.upper()}] {s.type}: {s.value[:60]}...")

        return "\n".join(lines)
