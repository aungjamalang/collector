"""
Output module - handles saving results in multiple formats.
Supports: plain text, JSON, CSV, and HTML report.
"""

import json
import csv
from datetime import datetime
from typing import List, Dict, Set, Optional
from pathlib import Path

from .resolver import ResolvedSubdomain


class OutputHandler:
    """Manages output of results in multiple formats."""

    def __init__(self, domain: str, output_dir: str = "."):
        self.domain = domain
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    def save_text(self, subdomains: Set[str], filename: Optional[str] = None) -> str:
        """Save subdomains as plain text, one per line."""
        if not filename:
            filename = f"{self.domain}_subdomains_{self.timestamp}.txt"
        filepath = self.output_dir / filename
        sorted_subs = sorted(subdomains)
        with open(filepath, "w") as f:
            f.write("\n".join(sorted_subs))
            f.write("\n")
        return str(filepath)

    def save_json(
        self,
        subdomains: Set[str],
        resolved: Optional[List[ResolvedSubdomain]] = None,
        source_stats: Optional[Dict[str, int]] = None,
        filename: Optional[str] = None,
    ) -> str:
        """Save comprehensive results as JSON."""
        if not filename:
            filename = f"{self.domain}_subdomains_{self.timestamp}.json"
        filepath = self.output_dir / filename

        data = {
            "domain": self.domain,
            "timestamp": datetime.now().isoformat(),
            "total_subdomains": len(subdomains),
            "subdomains": sorted(subdomains),
        }

        if source_stats:
            data["sources"] = source_stats

        if resolved:
            data["resolved"] = [
                {
                    "subdomain": r.subdomain,
                    "ips": r.ips,
                    "cnames": r.cnames,
                    "is_alive": r.is_alive,
                }
                for r in resolved
            ]

        with open(filepath, "w") as f:
            json.dump(data, f, indent=2)
        return str(filepath)

    def save_csv(
        self,
        resolved: List[ResolvedSubdomain],
        filename: Optional[str] = None,
    ) -> str:
        """Save resolved subdomains as CSV."""
        if not filename:
            filename = f"{self.domain}_subdomains_{self.timestamp}.csv"
        filepath = self.output_dir / filename

        with open(filepath, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Subdomain", "IPs", "CNAMEs", "Alive"])
            for r in sorted(resolved, key=lambda x: x.subdomain):
                writer.writerow([
                    r.subdomain,
                    "; ".join(r.ips),
                    "; ".join(r.cnames),
                    r.is_alive,
                ])
        return str(filepath)

    def save_html_report(
        self,
        subdomains: Set[str],
        resolved: Optional[List[ResolvedSubdomain]] = None,
        source_stats: Optional[Dict[str, int]] = None,
        errors: Optional[Dict[str, str]] = None,
        filename: Optional[str] = None,
    ) -> str:
        """Generate an HTML report of the scan results."""
        if not filename:
            filename = f"{self.domain}_report_{self.timestamp}.html"
        filepath = self.output_dir / filename

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SubCollector Report - {self.domain}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0d1117; color: #c9d1d9; padding: 2rem; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        h1 {{ color: #58a6ff; margin-bottom: 0.5rem; font-size: 2rem; }}
        h2 {{ color: #58a6ff; margin: 1.5rem 0 1rem; border-bottom: 1px solid #21262d; padding-bottom: 0.5rem; }}
        .meta {{ color: #8b949e; margin-bottom: 2rem; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}
        .stat-card {{ background: #161b22; border: 1px solid #21262d; border-radius: 8px; padding: 1.5rem; text-align: center; }}
        .stat-card .number {{ font-size: 2.5rem; font-weight: bold; color: #39d353; }}
        .stat-card .label {{ color: #8b949e; margin-top: 0.5rem; }}
        .sources-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 0.5rem; }}
        .source-item {{ background: #161b22; border: 1px solid #21262d; border-radius: 4px; padding: 0.75rem 1rem; display: flex; justify-content: space-between; align-items: center; }}
        .source-item .count {{ color: #39d353; font-weight: bold; }}
        .source-item.error {{ border-color: #f85149; }}
        .source-item.error .count {{ color: #f85149; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
        th, td {{ padding: 0.75rem; text-align: left; border-bottom: 1px solid #21262d; }}
        th {{ background: #161b22; color: #58a6ff; position: sticky; top: 0; }}
        tr:hover {{ background: #161b22; }}
        .alive {{ color: #39d353; }}
        .dead {{ color: #f85149; }}
        .search-box {{ width: 100%; padding: 0.75rem; margin: 1rem 0; background: #0d1117; border: 1px solid #21262d; border-radius: 4px; color: #c9d1d9; font-size: 1rem; }}
        .search-box:focus {{ outline: none; border-color: #58a6ff; }}
        .footer {{ margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #21262d; color: #8b949e; text-align: center; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>SubCollector Report</h1>
        <p class="meta">Target: <strong>{self.domain}</strong> | Scanned: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>

        <div class="stats">
            <div class="stat-card">
                <div class="number">{len(subdomains)}</div>
                <div class="label">Total Subdomains</div>
            </div>
            <div class="stat-card">
                <div class="number">{len([r for r in (resolved or []) if r.is_alive])}</div>
                <div class="label">Alive Hosts</div>
            </div>
            <div class="stat-card">
                <div class="number">{len(source_stats) if source_stats else 0}</div>
                <div class="label">Sources Used</div>
            </div>
            <div class="stat-card">
                <div class="number">{len(set().union(*[set(r.ips) for r in (resolved or []) if r.ips]))}</div>
                <div class="label">Unique IPs</div>
            </div>
        </div>
"""

        if source_stats:
            html += """
        <h2>Sources</h2>
        <div class="sources-grid">
"""
            for source, count in sorted(source_stats.items(), key=lambda x: x[1], reverse=True):
                error_class = ""
                if errors and source in errors:
                    error_class = " error"
                html += f'            <div class="source-item{error_class}"><span>{source}</span><span class="count">{count}</span></div>\n'
            html += "        </div>\n"

        html += """
        <h2>Subdomains</h2>
        <input type="text" class="search-box" id="search" placeholder="Filter subdomains..." onkeyup="filterTable()">
        <table id="subdomains-table">
            <thead>
                <tr>
                    <th>#</th>
                    <th>Subdomain</th>
                    <th>IP Addresses</th>
                    <th>CNAME</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
"""

        if resolved:
            for i, r in enumerate(sorted(resolved, key=lambda x: x.subdomain), 1):
                status_class = "alive" if r.is_alive else "dead"
                status_text = "ALIVE" if r.is_alive else "DEAD"
                html += f"""                <tr>
                    <td>{i}</td>
                    <td>{r.subdomain}</td>
                    <td>{', '.join(r.ips)}</td>
                    <td>{', '.join(r.cnames)}</td>
                    <td class="{status_class}">{status_text}</td>
                </tr>
"""
        else:
            for i, sub in enumerate(sorted(subdomains), 1):
                html += f"""                <tr>
                    <td>{i}</td>
                    <td>{sub}</td>
                    <td>-</td>
                    <td>-</td>
                    <td>-</td>
                </tr>
"""

        html += """            </tbody>
        </table>

        <div class="footer">
            <p>Generated by SubCollector v1.0.0 | The Ultimate Subdomain Collector</p>
        </div>
    </div>

    <script>
        function filterTable() {
            const input = document.getElementById('search').value.toLowerCase();
            const rows = document.querySelectorAll('#subdomains-table tbody tr');
            rows.forEach(row => {
                const text = row.textContent.toLowerCase();
                row.style.display = text.includes(input) ? '' : 'none';
            });
        }
    </script>
</body>
</html>"""

        with open(filepath, "w") as f:
            f.write(html)
        return str(filepath)
