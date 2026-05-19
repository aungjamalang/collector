"""
DNS Resolver module - validates and resolves discovered subdomains.
Provides IP resolution, wildcard detection, and alive checking.
"""

import asyncio
import random
import string
from typing import Dict, Set, Tuple, Optional, List
from dataclasses import dataclass

import dns.resolver
import dns.exception


@dataclass
class ResolvedSubdomain:
    """Holds resolution data for a subdomain."""
    subdomain: str
    ips: List[str]
    cnames: List[str]
    is_alive: bool
    is_wildcard: bool = False


class SubdomainResolver:
    """Resolves and validates discovered subdomains."""

    def __init__(self, domain: str, resolvers: List[str], concurrency: int = 100):
        self.domain = domain
        self.dns_resolvers = resolvers
        self.concurrency = concurrency
        self._wildcard_ips: Set[str] = set()
        self._wildcard_detected = False

    async def detect_wildcard(self) -> bool:
        """Detect if the domain uses wildcard DNS records."""
        random_subs = [
            ''.join(random.choices(string.ascii_lowercase + string.digits, k=12))
            for _ in range(5)
        ]

        wildcard_ips = set()
        for rand_sub in random_subs:
            fqdn = f"{rand_sub}.{self.domain}"
            try:
                loop = asyncio.get_event_loop()
                ips = await loop.run_in_executor(None, self._resolve_a, fqdn)
                wildcard_ips.update(ips)
            except Exception:
                pass

        # If all random subdomains resolve to the same IP(s), it's a wildcard
        if wildcard_ips:
            self._wildcard_ips = wildcard_ips
            self._wildcard_detected = True
            return True

        return False

    async def resolve_all(self, subdomains: Set[str], filter_wildcards: bool = True) -> List[ResolvedSubdomain]:
        """Resolve all subdomains and optionally filter wildcards."""
        semaphore = asyncio.Semaphore(self.concurrency)
        results = []

        async def resolve_one(sub: str):
            async with semaphore:
                try:
                    loop = asyncio.get_event_loop()
                    ips = await loop.run_in_executor(None, self._resolve_a, sub)
                    cnames = await loop.run_in_executor(None, self._resolve_cname, sub)

                    is_wildcard = False
                    if filter_wildcards and self._wildcard_detected:
                        if set(ips).issubset(self._wildcard_ips):
                            is_wildcard = True

                    resolved = ResolvedSubdomain(
                        subdomain=sub,
                        ips=ips,
                        cnames=cnames,
                        is_alive=True,
                        is_wildcard=is_wildcard,
                    )
                    results.append(resolved)
                except Exception:
                    results.append(ResolvedSubdomain(
                        subdomain=sub, ips=[], cnames=[], is_alive=False
                    ))

        tasks = [resolve_one(sub) for sub in subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)

        if filter_wildcards:
            return [r for r in results if not r.is_wildcard]
        return results

    def _resolve_a(self, fqdn: str) -> List[str]:
        """Resolve A records."""
        resolver = dns.resolver.Resolver()
        resolver.nameservers = random.sample(
            self.dns_resolvers, min(3, len(self.dns_resolvers))
        )
        resolver.timeout = 3
        resolver.lifetime = 5

        try:
            answers = resolver.resolve(fqdn, "A")
            return [str(rdata) for rdata in answers]
        except Exception:
            return []

    def _resolve_cname(self, fqdn: str) -> List[str]:
        """Resolve CNAME records."""
        resolver = dns.resolver.Resolver()
        resolver.nameservers = random.sample(
            self.dns_resolvers, min(3, len(self.dns_resolvers))
        )
        resolver.timeout = 3
        resolver.lifetime = 5

        try:
            answers = resolver.resolve(fqdn, "CNAME")
            return [str(rdata).rstrip(".") for rdata in answers]
        except Exception:
            return []
