# SubCollector - The Ultimate Subdomain Collector

A comprehensive, high-performance subdomain enumeration tool that combines **15+ passive and active sources** to discover all subdomains for a given target domain.

Built with Python asyncio for maximum speed and efficiency.

## Features

### Passive Enumeration (No Target Interaction)
| Source | API Key Required | Description |
|--------|:---:|---|
| **crt.sh** | No | Certificate Transparency logs |
| **HackerTarget** | No | Free subdomain lookup API |
| **AlienVault OTX** | No | Open Threat Exchange passive DNS |
| **Wayback Machine** | No | Historical URL archive |
| **RapidDNS** | No | DNS database (8B+ records) |
| **Anubis** | No | Subdomain enumeration API |
| **CertSpotter** | No | Certificate monitoring |
| **ThreatMiner** | No | Threat intelligence data |
| **BufferOver** | No | DNS records database |
| **Omnisint/Crobat** | No | Rapid subdomain API |
| **URLScan.io** | Optional | Web page scanning service |
| **DNSDumpster** | No | DNS recon tool |
| **VirusTotal** | Yes | Comprehensive threat intelligence |
| **SecurityTrails** | Yes | Extensive DNS intelligence |
| **Shodan** | Yes | Internet-wide scanning |
| **Censys** | Yes | Certificate & host scanning |
| **BinaryEdge** | Yes | Internet scanning platform |
| **FullHunt** | Yes | Attack surface management |
| **GitHub** | Yes | Code search for subdomains |
| **Netlas** | Yes | Internet intelligence search |
| **BeVigil** | Yes | Mobile app OSINT |

### Active Enumeration
- **DNS Brute Force** - Dictionary-based subdomain discovery with built-in wordlist (500+ entries)
- **Zone Transfer (AXFR)** - Attempts DNS zone transfers on all nameservers
- **Permutation Scanning** - Generates and tests variations of discovered subdomains
- **Recursive Enumeration** - Discovers sub-subdomains of found subdomains

### Additional Features
- **Wildcard Detection** - Automatically detects and filters wildcard DNS
- **DNS Resolution** - Resolves all discovered subdomains (A, AAAA, CNAME)
- **Multiple Output Formats** - TXT, JSON, CSV, HTML report
- **Beautiful HTML Reports** - Interactive, searchable report with statistics
- **Concurrent Processing** - Async architecture for maximum speed
- **Custom Wordlists** - Support for user-provided wordlists
- **Silent Mode** - Pipeline-friendly output (just subdomains)
- **Multi-target Support** - Scan multiple domains from a file

## Installation

```bash
# Clone the repository
git clone https://github.com/aungjamalang/collector.git
cd collector

# Install dependencies
pip install -r requirements.txt

# Install as package (optional)
pip install -e .
```

## Quick Start

```bash
# Basic passive scan
python -m subcollector -d example.com

# Full scan with all methods
python -m subcollector -d example.com --all

# Active scan with brute force
python -m subcollector -d example.com --active --brute-force

# With custom wordlist
python -m subcollector -d example.com --brute-force -w wordlists/common.txt

# Resolve all subdomains and get only alive ones
python -m subcollector -d example.com --resolve --alive-only

# Generate all output formats
python -m subcollector -d example.com -o results/ --format all

# Silent mode (for piping to other tools)
python -m subcollector -d example.com --silent | httpx

# Scan multiple domains
python -m subcollector -dL targets.txt --all -o results/
```

## Usage

```
usage: subcollector [-h] [-d DOMAIN] [-dL DOMAIN_LIST] [--passive] [--active]
                    [--brute-force] [--permutations] [--recursive]
                    [--zone-transfer] [--all] [-w WORDLIST] [--resolve]
                    [--alive-only] [--filter-wildcards] [-o OUTPUT]
                    [--format {txt,json,csv,html,all}] [--silent] [--no-color]
                    [-t THREADS] [--timeout TIMEOUT] [--retries RETRIES]
                    [--show-sources] [--show-config]

Options:
  -d, --domain          Target domain to enumerate
  -dL, --domain-list    File containing list of domains
  --passive             Passive enumeration only (default)
  --active              Include active enumeration
  --brute-force         Enable DNS brute force
  --permutations        Permutation scanning on discovered subdomains
  --recursive           Recursive subdomain enumeration
  --zone-transfer       Attempt DNS zone transfer
  --all                 Enable ALL enumeration methods
  -w, --wordlist        Custom wordlist file for brute force
  --resolve             Resolve all discovered subdomains
  --alive-only          Only show alive subdomains
  -o, --output          Output directory (default: current)
  --format              Output format: txt, json, csv, html, all
  --silent              Only print subdomains (pipeline friendly)
  -t, --threads         Concurrent threads (default: 100)
  --timeout             Request timeout in seconds (default: 30)
  --show-sources        Show available sources and exit
  --show-config         Show current configuration
```

## Configuration

### API Keys

API keys can be set via environment variables or config file (`~/.subcollector/config.json`):

```bash
# Environment variables
export VIRUSTOTAL_API_KEY="your_key"
export SECURITYTRAILS_API_KEY="your_key"
export SHODAN_API_KEY="your_key"
export CENSYS_API_ID="your_id"
export CENSYS_API_SECRET="your_secret"
export URLSCAN_API_KEY="your_key"
export BINARYEDGE_API_KEY="your_key"
export CHAOS_API_KEY="your_key"
export GITHUB_TOKEN="your_token"
export FULLHUNT_API_KEY="your_key"
export NETLAS_API_KEY="your_key"
export BEVIGIL_API_KEY="your_key"
```

Or create `~/.subcollector/config.json`:
```json
{
  "virustotal_api_key": "your_key",
  "securitytrails_api_key": "your_key",
  "shodan_api_key": "your_key",
  "censys_api_id": "your_id",
  "censys_api_secret": "your_secret"
}
```

### Check Configuration

```bash
# Show which sources are available
python -m subcollector --show-sources

# Show full configuration
python -m subcollector --show-config
```

## Output Examples

### Text Output
```
admin.example.com
api.example.com
blog.example.com
cdn.example.com
dev.example.com
mail.example.com
...
```

### JSON Output
```json
{
  "domain": "example.com",
  "timestamp": "2025-01-15T10:30:00",
  "total_subdomains": 156,
  "subdomains": ["admin.example.com", "api.example.com", ...],
  "sources": {
    "crt.sh": 89,
    "HackerTarget": 23,
    "AlienVault OTX": 45,
    ...
  },
  "resolved": [
    {"subdomain": "api.example.com", "ips": ["93.184.216.34"], "cnames": [], "is_alive": true}
  ]
}
```

### HTML Report
Beautiful dark-themed interactive report with:
- Summary statistics
- Source breakdown
- Searchable subdomain table
- IP and CNAME information
- Alive/dead status indicators

## Piping with Other Tools

SubCollector's silent mode works perfectly with other security tools:

```bash
# Check alive hosts with httpx
python -m subcollector -d example.com --silent | httpx -silent

# Scan for vulnerabilities with nuclei
python -m subcollector -d example.com --silent | nuclei -t cves/

# Screenshot with gowitness
python -m subcollector -d example.com --silent | gowitness file -

# Port scan with nmap
python -m subcollector -d example.com --silent | nmap -iL -

# Find takeover candidates
python -m subcollector -d example.com --silent | subjack -w -
```

## Architecture

```
subcollector/
├── __init__.py          # Package initialization
├── main.py              # CLI entry point & orchestration
├── config.py            # Configuration management
├── resolver.py          # DNS resolution & wildcard detection
├── output.py            # Multi-format output handler
└── sources/
    ├── __init__.py      # Source package
    ├── passive.py       # 15+ passive enumeration sources
    └── active.py        # DNS brute force, zone transfer, permutations
```

## Performance Tips

1. **Use API keys** - More sources = more subdomains discovered
2. **Increase threads** - `-t 200` for faster brute force on good connections
3. **Custom wordlists** - Use comprehensive wordlists like SecLists or n0kovo
4. **Enable permutations** - Finds variations the passive sources miss
5. **Use --all** - Maximum coverage with all methods enabled

## Legal Disclaimer

This tool is intended for **authorized security testing and research only**. 
Always ensure you have proper authorization before scanning any domain.
Unauthorized scanning may violate laws and regulations.

## Credits & Sources

Inspired by and built upon techniques from:
- [Subfinder](https://github.com/projectdiscovery/subfinder) by ProjectDiscovery
- [Amass](https://github.com/owasp-amass/amass) by OWASP
- [Sublist3r](https://github.com/aboul3la/Sublist3r)
- [Assetfinder](https://github.com/tomnomnom/assetfinder)

## License

MIT License - See LICENSE file for details.
