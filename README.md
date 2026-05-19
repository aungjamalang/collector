# SubCollector v2.0 - The Ultimate Subdomain Collector

The most comprehensive subdomain enumeration tool available. Combines **25+ passive sources**, **9 active techniques**, **post-discovery analysis**, **intelligence gathering**, and **workflow automation** in a single async Python tool.

---

## Features at a Glance

| Category | Count | Highlights |
|----------|:-----:|------------|
| Passive Sources | 23+ | crt.sh, VirusTotal, SecurityTrails, Shodan, Censys, Wayback, CommonCrawl... |
| Active Techniques | 9 | Brute force, NSEC walk, vHost fuzz, JS scrape, permutations... |
| Analysis | 6 | Takeover detection, HTTP probe, tech fingerprint, port scan, WAF, screenshots |
| Intelligence | 5 | ASN mapping, CDN detection, cloud provider ID, change tracking, scope |
| Workflow | 6 | Notifications, SQLite DB, plugins, resume/checkpoint, scheduler, rate limit |

---

## Installation

```bash
git clone https://github.com/aungjamalang/collector.git
cd collector
pip install -r requirements.txt
pip install -e .  # Optional: install as package
```

---

## Quick Start

```bash
# Basic passive scan
subcollector -d example.com

# Full enumeration (all sources + active)
subcollector -d example.com --all

# Full analysis pipeline
subcollector -d example.com --all --full-analysis --intelligence

# Silent mode for piping
subcollector -d example.com --silent | httpx -silent

# With notifications
subcollector -d example.com --all --notify --slack-webhook https://hooks.slack.com/...
```

---

## Passive Sources (23+)

### Free (No API Key Required)
| Source | Description |
|--------|-------------|
| crt.sh | Certificate Transparency logs |
| HackerTarget | Free subdomain lookup API |
| AlienVault OTX | Open Threat Exchange passive DNS |
| Wayback Machine | Web Archive historical URLs |
| RapidDNS | 8 billion+ DNS records |
| Anubis | Subdomain enumeration API |
| CertSpotter | Certificate monitoring |
| ThreatMiner | Threat intelligence data |
| BufferOver | DNS records database |
| Omnisint/Crobat | Rapid subdomain API |
| URLScan.io | Web scanning service |
| DNSDumpster | DNS recon tool |
| CommonCrawl | Billions of crawled URLs |
| Google Dorking | Search engine scraping |
| Bing Search | Microsoft search engine |
| DuckDuckGo | Privacy search engine |
| ASN/BGP Discovery | Reverse DNS on IP ranges |
| DNSRepo | DNS repository |
| Digitorus | Synapsint subdomain lookup |
| Riddler | Domain search |
| Archive.org | Additional archive search |

### API Key Required
| Source | Description |
|--------|-------------|
| VirusTotal | Comprehensive threat intel |
| SecurityTrails | Extensive DNS intelligence |
| Shodan | Internet-wide scanning |
| Censys | Certificate & host scanning |
| BinaryEdge | Internet scanning platform |
| FullHunt | Attack surface management |
| GitHub | Code search for subdomains |
| Netlas | Internet intelligence |
| BeVigil | Mobile app OSINT |
| ZoomEye | Cyberspace search engine |
| Hunter.io | Email & domain intelligence |

---

## Active Techniques (9)

| Technique | Flag | Description |
|-----------|------|-------------|
| DNS Brute Force | `--brute-force` | Dictionary attack with 500+ built-in words |
| Zone Transfer | `--zone-transfer` | AXFR attempts on nameservers |
| NSEC Walking | `--nsec-walk` | DNSSEC zone enumeration |
| vHost Fuzzing | `--vhost` | Host header brute force on shared IPs |
| JS Scraping | `--js-scrape` | Extract subdomains from JavaScript |
| SPF/TXT Mining | `--spf-mine` | Parse DNS TXT/SPF/SRV records |
| Reverse IP | `--reverse-ip` | Find co-hosted domains |
| Permutations | `--permutations` | Generate & test subdomain variations |
| Recursive | `--recursive` | Enumerate sub-subdomains |

---

## Post-Discovery Analysis

| Module | Flag | Description |
|--------|------|-------------|
| HTTP Probing | `--probe` | Status codes, titles, redirects, response time |
| Takeover Detection | `--takeover` | 30+ service fingerprints (AWS S3, GitHub, Heroku, Azure...) |
| Port Scanning | `--ports` | 30 common ports (SSH, HTTP, DB, etc.) |
| WAF Detection | `--waf` | 15+ WAFs (Cloudflare, AWS WAF, Imperva, ModSec...) |
| Tech Fingerprint | `--probe` | 25+ technologies (Nginx, React, WordPress...) |
| Screenshots | `--screenshots` | HTML snapshots of alive hosts |

Use `--full-analysis` to enable all analysis modules at once.

---

## Intelligence Features

| Module | Flag | Description |
|--------|------|-------------|
| ASN Mapping | `--asn` | Map subdomains to Autonomous Systems |
| CDN Detection | `--cdn` | Identify 12 CDN providers |
| Cloud Detection | `--cloud` | AWS/Azure/GCP/DO/Heroku/Netlify/Vercel... |
| Change Tracking | `--track-changes` | Compare with previous scans (new/removed) |
| Scope Validation | `--scope file.json` | Auto-exclude out-of-scope domains |

Use `--intelligence` to enable all intelligence modules at once.

---

## Workflow & Automation

### Notifications
```bash
# Slack
subcollector -d example.com --notify --slack-webhook https://hooks.slack.com/services/...

# Discord
subcollector -d example.com --notify --discord-webhook https://discord.com/api/webhooks/...

# Telegram
subcollector -d example.com --notify --telegram-token BOT_TOKEN --telegram-chat CHAT_ID
```

### Database Persistence
```bash
# Store results in SQLite
subcollector -d example.com --db scans.db

# View statistics
subcollector -d example.com --db scans.db --stats
```

### Resume Interrupted Scans
```bash
# Scan gets interrupted (Ctrl+C)
subcollector -d example.com --all

# Resume where you left off
subcollector -d example.com --all --resume
```

### Plugin System
```bash
# Create a custom plugin
subcollector --create-plugin my_source

# Run with plugins enabled
subcollector -d example.com --plugins

# List installed plugins
subcollector --show-plugins
```

### Rate Limiting
Built-in per-source rate limiting with 27 preconfigured limits. Prevents API bans automatically.

---

## Full Usage Reference

```
subcollector [-h] [-d DOMAIN] [-dL FILE] [OPTIONS]

Target:
  -d, --domain          Target domain
  -dL, --domain-list    File with domains list

Scan Modes:
  --passive             Passive only (default)
  --active              Include active methods
  --brute-force         DNS brute force
  --permutations        Permutation scanning
  --recursive           Recursive enumeration
  --zone-transfer       DNS zone transfer
  --nsec-walk           DNSSEC NSEC walking
  --vhost               Virtual host fuzzing
  --js-scrape           JavaScript scraping
  --spf-mine            SPF/TXT/SRV mining
  --reverse-ip          Reverse IP lookup
  --all                 ALL enumeration methods

Analysis:
  --probe               HTTP probing + tech detection
  --takeover            Subdomain takeover check
  --ports               Port scanning
  --waf                 WAF detection
  --screenshots         Capture screenshots
  --full-analysis       All analysis modules

Intelligence:
  --intelligence        All intelligence modules
  --asn                 ASN mapping
  --cdn                 CDN detection
  --cloud               Cloud provider detection
  --track-changes       Track changes vs previous
  --scope FILE          Scope validation (JSON)

Workflow:
  --notify              Enable notifications
  --slack-webhook URL   Slack webhook
  --discord-webhook URL Discord webhook
  --telegram-token TOK  Telegram bot token
  --telegram-chat ID    Telegram chat ID
  --resume              Resume interrupted scan
  --db PATH             SQLite database path
  --plugins             Load custom plugins
  --create-plugin NAME  Create plugin template
  --schedule HOURS      Recurring scan interval

Output:
  -o, --output DIR      Output directory
  --format FORMAT       txt, json, csv, html, all
  --silent              Only print subdomains
  -w, --wordlist FILE   Custom wordlist

Performance:
  -t, --threads N       Concurrency (default: 100)
  --timeout N           Timeout seconds (default: 30)
  --retries N           Retry count (default: 3)

Info:
  --show-sources        List available sources
  --show-config         Show configuration
  --show-plugins        List installed plugins
  --stats               Show scan statistics
```

---

## Configuration

### API Keys (Environment Variables)
```bash
export VIRUSTOTAL_API_KEY="..."
export SECURITYTRAILS_API_KEY="..."
export SHODAN_API_KEY="..."
export CENSYS_API_ID="..."
export CENSYS_API_SECRET="..."
export URLSCAN_API_KEY="..."
export BINARYEDGE_API_KEY="..."
export GITHUB_TOKEN="..."
export FULLHUNT_API_KEY="..."
export NETLAS_API_KEY="..."
export BEVIGIL_API_KEY="..."
export ZOOMEYE_API_KEY="..."
export HUNTER_API_KEY="..."
export SLACK_WEBHOOK="..."
export DISCORD_WEBHOOK="..."
export TELEGRAM_BOT_TOKEN="..."
export TELEGRAM_CHAT_ID="..."
```

### Config File (`~/.subcollector/config.json`)
```json
{
  "virustotal_api_key": "...",
  "securitytrails_api_key": "...",
  "shodan_api_key": "...",
  "timeout": 30,
  "brute_force_threads": 100
}
```

---

## Pipeline Integration

```bash
# Alive hosts with httpx
subcollector -d example.com --silent | httpx -silent

# Vulnerability scanning with nuclei
subcollector -d example.com --silent | nuclei -t cves/

# Full recon pipeline
subcollector -d example.com --all --silent | \
  httpx -silent -status-code -title | \
  tee alive.txt

# Port scan specific hosts
subcollector -d example.com --silent | naabu -p 80,443,8080

# Subdomain takeover check
subcollector -d example.com --silent | subjack -w -
```

---

## Architecture

```
subcollector/
├── __init__.py          # Package info
├── __main__.py          # Module entry point
├── main.py              # CLI + 6-phase orchestration
├── config.py            # Configuration management
├── resolver.py          # DNS resolution + wildcard detection
├── output.py            # Multi-format output (TXT/JSON/CSV/HTML)
├── analyzer.py          # Takeover, probe, ports, WAF, tech, screenshots
├── intelligence.py      # ASN, CDN, cloud, changes, scope
├── workflow.py          # Notifications, DB, plugins, checkpoint, rate limit
└── sources/
    ├── __init__.py
    ├── passive.py       # 23+ passive enumeration sources
    └── active.py        # 9 active enumeration techniques
```

---

## Legal Disclaimer

This tool is for **authorized security testing and research only**.
Always ensure proper authorization before scanning any domain.

## License

MIT License - See LICENSE file.
