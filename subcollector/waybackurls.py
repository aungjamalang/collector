"""
WaybackURLs Module - Historical URL Extraction
===============================================
Extracts all archived URLs from the Wayback Machine and other URL archive
sources for discovered subdomains. Filters and categorizes URLs by type.

Features:
- Wayback Machine CDX API integration
- Common Crawl URL extraction
- AlienVault OTX URL history
- URLScan.io archived URLs
- Smart filtering for interesting files:
  - JavaScript files (.js)
  - API endpoints (/api/, /v1/, /graphql)
  - Config files (.env, .json, .xml, .yaml, .toml, .ini)
  - Backup files (.bak, .old, .zip, .tar, .sql)
  - Sensitive paths (admin, debug, internal, phpinfo)
  - Parameters (URLs with query strings)
  - Authentication endpoints (login, oauth, token)
- Deduplication and normalization
- Export in multiple formats
"""

import asyncio
import re
import json
import hashlib
from typing import Set, List, Dict, Optional, Tuple
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from collections import defaultdict

import aiohttp


@dataclass
class WaybackURL:
    """A single archived URL with metadata."""
    url: str
    subdomain: str = ""
    path: str = ""
    params: Dict[str, str] = field(default_factory=dict)
    extension: str = ""
    category: str = "other"
    source: str = ""
    timestamp: str = ""
    status_code: int = 0
    mime_type: str = ""


# URL categories and their patterns
URL_CATEGORIES = {
    "javascript": {
        "extensions": [".js", ".mjs", ".jsx", ".ts", ".tsx"],
        "patterns": [r"/static/js/", r"/assets/.*\.js", r"/bundle"],
    },
    "api_endpoint": {
        "extensions": [],
        "patterns": [
            r"/api/", r"/v[0-9]+/", r"/graphql", r"/rest/",
            r"/ws/", r"/rpc/", r"/webhook", r"/callback",
            r"/_api/", r"/internal/api",
        ],
    },
    "config_file": {
        "extensions": [
            ".env", ".json", ".xml", ".yaml", ".yml", ".toml",
            ".ini", ".conf", ".cfg", ".config", ".properties",
            ".htaccess", ".htpasswd", ".npmrc", ".dockerignore",
        ],
        "patterns": [
            r"/config", r"/settings", r"\.env\.", r"/\.git/",
            r"/wp-config", r"/application\.", r"/database\.",
        ],
    },
    "backup_file": {
        "extensions": [
            ".bak", ".backup", ".old", ".orig", ".copy",
            ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z",
            ".sql", ".dump", ".db", ".sqlite",
            ".swp", ".swo", ".save",
        ],
        "patterns": [
            r"backup", r"\.bk$", r"copy\.", r"\.old$",
            r"dump", r"export", r"archive",
        ],
    },
    "sensitive_path": {
        "extensions": [],
        "patterns": [
            r"/admin", r"/debug", r"/internal", r"/private",
            r"/phpinfo", r"/server-status", r"/server-info",
            r"/.well-known/", r"/actuator", r"/metrics",
            r"/health", r"/status", r"/info",
            r"/console", r"/dashboard", r"/panel",
            r"/phpmyadmin", r"/adminer", r"/wp-admin",
            r"/manager/", r"/.git/", r"/.svn/",
            r"/.env", r"/crossdomain\.xml", r"/robots\.txt",
            r"/sitemap", r"/swagger", r"/openapi",
            r"/graphiql", r"/playground", r"/__debug__",
            r"/trace", r"/elmah", r"/error_log",
        ],
    },
    "auth_endpoint": {
        "extensions": [],
        "patterns": [
            r"/login", r"/signin", r"/signup", r"/register",
            r"/oauth", r"/auth", r"/token", r"/session",
            r"/sso", r"/saml", r"/cas/", r"/oidc",
            r"/forgot", r"/reset", r"/password",
            r"/2fa", r"/mfa", r"/verify",
            r"/logout", r"/signout",
        ],
    },
    "upload_endpoint": {
        "extensions": [],
        "patterns": [
            r"/upload", r"/file", r"/media", r"/attachment",
            r"/import", r"/export", r"/download",
        ],
    },
    "parameterized": {
        "extensions": [],
        "patterns": [r"\?.*="],  # URLs with query parameters
    },
}

# Interesting parameter names that might be vulnerable
INTERESTING_PARAMS = [
    "id", "user", "username", "email", "password", "pass",
    "token", "key", "api_key", "apikey", "secret",
    "url", "redirect", "next", "return", "returnurl", "goto", "dest",
    "file", "path", "filename", "filepath", "document",
    "page", "dir", "folder", "root",
    "cmd", "exec", "command", "run", "query", "search",
    "lang", "language", "locale",
    "template", "theme", "style", "view",
    "callback", "jsonp", "func",
    "debug", "test", "admin",
    "include", "require", "src", "source",
    "data", "input", "output", "content",
    "action", "type", "method", "mode",
    "format", "export", "download",
]


class WaybackURLs:
    """
    Fetches and analyzes historical URLs from web archives.
    Combines multiple archive sources for maximum coverage.
    """

    def __init__(
        self,
        concurrency: int = 20,
        timeout: int = 30,
        max_urls_per_domain: int = 50000,
        include_subdomains: bool = True,
        user_agent: str = "SubCollector-Wayback/2.0",
        sources: Optional[List[str]] = None,
    ):
        self.concurrency = concurrency
        self.timeout = timeout
        self.max_urls = max_urls_per_domain
        self.include_subdomains = include_subdomains
        self.user_agent = user_agent
        self.sources = sources or ["wayback", "commoncrawl", "otx", "urlscan"]

    async def fetch_urls(
        self,
        subdomains: Set[str],
        filter_categories: Optional[List[str]] = None,
    ) -> Dict[str, List[WaybackURL]]:
        """
        Fetch all archived URLs for the given subdomains.
        Returns dict mapping subdomain -> list of WaybackURL objects.
        """
        all_urls: Dict[str, List[WaybackURL]] = defaultdict(list)
        semaphore = asyncio.Semaphore(self.concurrency)

        async def fetch_for_subdomain(subdomain: str):
            async with semaphore:
                urls = set()

                # Fetch from all configured sources
                tasks = []
                if "wayback" in self.sources:
                    tasks.append(self._fetch_wayback(subdomain))
                if "commoncrawl" in self.sources:
                    tasks.append(self._fetch_commoncrawl(subdomain))
                if "otx" in self.sources:
                    tasks.append(self._fetch_otx(subdomain))
                if "urlscan" in self.sources:
                    tasks.append(self._fetch_urlscan(subdomain))

                results = await asyncio.gather(*tasks, return_exceptions=True)
                for result in results:
                    if isinstance(result, set):
                        urls.update(result)

                # Deduplicate and categorize
                seen = set()
                for url_str in urls:
                    normalized = self._normalize_url(url_str)
                    if normalized in seen:
                        continue
                    seen.add(normalized)

                    wayback_url = self._categorize_url(url_str, subdomain)

                    # Apply category filter
                    if filter_categories and wayback_url.category not in filter_categories:
                        continue

                    all_urls[subdomain].append(wayback_url)

                    if len(all_urls[subdomain]) >= self.max_urls:
                        break

        tasks = [fetch_for_subdomain(sub) for sub in subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)
        return dict(all_urls)

    async def fetch_urls_flat(
        self,
        subdomains: Set[str],
        filter_categories: Optional[List[str]] = None,
    ) -> List[str]:
        """Fetch all URLs as a flat deduplicated list of strings."""
        results = await self.fetch_urls(subdomains, filter_categories)
        all_urls = set()
        for urls in results.values():
            for wu in urls:
                all_urls.add(wu.url)
        return sorted(all_urls)

    async def fetch_interesting(self, subdomains: Set[str]) -> Dict[str, List[WaybackURL]]:
        """Fetch only interesting/sensitive URLs."""
        categories = [
            "javascript", "api_endpoint", "config_file",
            "backup_file", "sensitive_path", "auth_endpoint",
        ]
        return await self.fetch_urls(subdomains, filter_categories=categories)

    async def fetch_parameters(self, subdomains: Set[str]) -> Dict[str, Set[str]]:
        """
        Extract unique parameters from all archived URLs.
        Returns dict mapping parameter_name -> set of URLs using it.
        """
        results = await self.fetch_urls(subdomains, filter_categories=["parameterized"])
        param_map: Dict[str, Set[str]] = defaultdict(set)

        for subdomain, urls in results.items():
            for wu in urls:
                for param_name in wu.params.keys():
                    param_map[param_name].add(wu.url)

        return dict(param_map)

    async def fetch_interesting_params(self, subdomains: Set[str]) -> Dict[str, List[str]]:
        """
        Extract URLs with potentially vulnerable parameters.
        Returns dict mapping parameter_name -> list of URLs.
        """
        param_map = await self.fetch_parameters(subdomains)
        interesting = {}
        for param, urls in param_map.items():
            if param.lower() in INTERESTING_PARAMS:
                interesting[param] = sorted(urls)[:100]  # Limit per param
        return interesting

    # ========================
    # ARCHIVE SOURCES
    # ========================

    async def _fetch_wayback(self, subdomain: str) -> Set[str]:
        """Fetch URLs from Wayback Machine CDX API."""
        urls = set()
        try:
            timeout = aiohttp.ClientTimeout(total=self.timeout)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                # CDX API with all fields
                api_url = (
                    f"http://web.archive.org/cdx/search/cdx"
                    f"?url={subdomain}/*"
                    f"&output=json"
                    f"&fl=original,statuscode,mimetype,timestamp"
                    f"&collapse=urlkey"
                    f"&limit={self.max_urls}"
                )
                headers = {"User-Agent": self.user_agent}
                async with session.get(api_url, headers=headers) as resp:
                    if resp.status == 200:
                        data = await resp.json(content_type=None)
                        if data and len(data) > 1:
                            for row in data[1:]:  # Skip header
                                if len(row) >= 1:
                                    urls.add(row[0])
        except Exception:
            pass
        return urls

    async def _fetch_commoncrawl(self, subdomain: str) -> Set[str]:
        """Fetch URLs from Common Crawl index."""
        urls = set()
        try:
            timeout = aiohttp.ClientTimeout(total=self.timeout)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                # Try recent indexes
                for index in ["CC-MAIN-2024-10", "CC-MAIN-2023-50", "CC-MAIN-2023-40"]:
                    try:
                        api_url = (
                            f"https://index.commoncrawl.org/{index}-index"
                            f"?url={subdomain}/*"
                            f"&output=json"
                            f"&limit=5000"
                        )
                        async with session.get(api_url) as resp:
                            if resp.status == 200:
                                text = await resp.text()
                                for line in text.splitlines():
                                    try:
                                        record = json.loads(line)
                                        url = record.get("url", "")
                                        if url:
                                            urls.add(url)
                                    except json.JSONDecodeError:
                                        continue
                        if urls:
                            break  # Got results, no need to try older indexes
                    except Exception:
                        continue
        except Exception:
            pass
        return urls

    async def _fetch_otx(self, subdomain: str) -> Set[str]:
        """Fetch URLs from AlienVault OTX."""
        urls = set()
        try:
            timeout = aiohttp.ClientTimeout(total=self.timeout)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                api_url = f"https://otx.alienvault.com/api/v1/indicators/hostname/{subdomain}/url_list?limit=500"
                async with session.get(api_url) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for entry in data.get("url_list", []):
                            url = entry.get("url", "")
                            if url:
                                urls.add(url)
        except Exception:
            pass
        return urls

    async def _fetch_urlscan(self, subdomain: str) -> Set[str]:
        """Fetch URLs from URLScan.io."""
        urls = set()
        try:
            timeout = aiohttp.ClientTimeout(total=self.timeout)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                api_url = f"https://urlscan.io/api/v1/search/?q=domain:{subdomain}&size=1000"
                async with session.get(api_url) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for result in data.get("results", []):
                            page = result.get("page", {})
                            url = page.get("url", "")
                            if url:
                                urls.add(url)
                            # Also grab task URL
                            task_url = result.get("task", {}).get("url", "")
                            if task_url:
                                urls.add(task_url)
        except Exception:
            pass
        return urls

    # ========================
    # URL PROCESSING
    # ========================

    def _normalize_url(self, url: str) -> str:
        """Normalize URL for deduplication."""
        try:
            parsed = urlparse(url.lower().strip())
            # Remove fragment and normalize
            normalized = urlunparse((
                parsed.scheme or "http",
                parsed.netloc,
                parsed.path.rstrip("/") or "/",
                "",
                parsed.query,
                "",
            ))
            return normalized
        except Exception:
            return url.lower().strip()

    def _categorize_url(self, url: str, subdomain: str) -> WaybackURL:
        """Categorize a URL based on its path, extension, and parameters."""
        try:
            parsed = urlparse(url)
            path = parsed.path.lower()
            extension = ""

            # Extract extension
            if "." in path.split("/")[-1]:
                extension = "." + path.split("/")[-1].rsplit(".", 1)[-1]

            # Extract parameters
            params = {}
            if parsed.query:
                try:
                    params = {k: v[0] if v else "" for k, v in parse_qs(parsed.query).items()}
                except Exception:
                    pass

            # Determine category
            category = "other"
            for cat_name, cat_rules in URL_CATEGORIES.items():
                # Check extensions
                if extension and extension in cat_rules.get("extensions", []):
                    category = cat_name
                    break
                # Check patterns
                for pattern in cat_rules.get("patterns", []):
                    if re.search(pattern, url, re.IGNORECASE):
                        category = cat_name
                        break
                if category != "other":
                    break

            return WaybackURL(
                url=url,
                subdomain=subdomain,
                path=parsed.path,
                params=params,
                extension=extension,
                category=category,
            )
        except Exception:
            return WaybackURL(url=url, subdomain=subdomain, category="other")

    # ========================
    # OUTPUT
    # ========================

    def save_urls(
        self,
        results: Dict[str, List[WaybackURL]],
        output_dir: str,
        domain: str,
    ) -> Dict[str, str]:
        """
        Save URLs to categorized output files.
        Returns dict mapping category -> filepath.
        """
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        saved_files = {}

        # Collect all URLs by category
        by_category: Dict[str, Set[str]] = defaultdict(set)
        all_urls = set()

        for subdomain, urls in results.items():
            for wu in urls:
                by_category[wu.category].add(wu.url)
                all_urls.add(wu.url)

        # Save all URLs
        all_file = output_path / f"{domain}_wayback_all.txt"
        with open(all_file, "w") as f:
            for url in sorted(all_urls):
                f.write(url + "\n")
        saved_files["all"] = str(all_file)

        # Save by category
        for category, urls in by_category.items():
            if urls:
                cat_file = output_path / f"{domain}_wayback_{category}.txt"
                with open(cat_file, "w") as f:
                    for url in sorted(urls):
                        f.write(url + "\n")
                saved_files[category] = str(cat_file)

        # Save parameters
        params_file = output_path / f"{domain}_wayback_params.txt"
        param_urls = by_category.get("parameterized", set())
        if param_urls:
            with open(params_file, "w") as f:
                for url in sorted(param_urls):
                    f.write(url + "\n")
            saved_files["parameters"] = str(params_file)

        # Save JSON summary
        summary = {
            "domain": domain,
            "total_urls": len(all_urls),
            "categories": {cat: len(urls) for cat, urls in by_category.items()},
            "subdomains_with_urls": len(results),
        }
        summary_file = output_path / f"{domain}_wayback_summary.json"
        with open(summary_file, "w") as f:
            json.dump(summary, f, indent=2)
        saved_files["summary"] = str(summary_file)

        return saved_files

    @staticmethod
    def get_summary(results: Dict[str, List[WaybackURL]]) -> Dict:
        """Generate statistics summary of fetched URLs."""
        total = 0
        categories = defaultdict(int)
        extensions = defaultdict(int)
        interesting_params_found = defaultdict(int)

        for subdomain, urls in results.items():
            total += len(urls)
            for wu in urls:
                categories[wu.category] += 1
                if wu.extension:
                    extensions[wu.extension] += 1
                for param in wu.params:
                    if param.lower() in INTERESTING_PARAMS:
                        interesting_params_found[param] += 1

        return {
            "total_urls": total,
            "subdomains_with_urls": len(results),
            "categories": dict(sorted(categories.items(), key=lambda x: x[1], reverse=True)),
            "top_extensions": dict(sorted(extensions.items(), key=lambda x: x[1], reverse=True)[:20]),
            "interesting_parameters": dict(sorted(
                interesting_params_found.items(), key=lambda x: x[1], reverse=True
            )[:20]),
        }
