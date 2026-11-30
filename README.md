<div align="center">

```text
 __  ______  ___  _     ___
 \ \/ / ___|/ _ \| |   |_ _|
  \  /\___ \ | | | |    | |
  /  \ ___) | |_| | |___ | |
 /_/\_\____/ \__\_\_____|___|
```

# XSQLI / XNONAME

**Modular Object-Oriented Web Security & SQL Injection Auditing Suite**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Rich](https://img.shields.io/badge/UI-Rich%20CLI-00D7FF?style=flat-square)
![Version](https://img.shields.io/badge/Version-2.0.0-brightgreen?style=flat-square)

</div>

---

## Overview

**XSQLI (XNONAME)** is a modular, object-oriented Python framework for authorized web security testing, SQL injection auditing, discovery, and reconnaissance. Built with a clean separation between HTTP transport, payload registries, scanning modules, reporting, and presentation, it offers both:

- **Interactive Command Matrix UI** powered by `rich` with clean terminal clearing, an `XSQLI` banner, and a real-time clock that adapts automatically to your terminal's local timezone (e.g., `WIB`, `WITA`, `UTC`).
- **Non-Interactive CLI Mode** via `main.py` for scripted or single-target execution.

---

## Key Features

- **SQL Injection Auditing**: UNION-based + DIOS extraction, Error-based (`extractvalue` / `updatexml` / `rand`), POST form & Base64-encoded parameter testing, and targeted table/column dumping.
- **Discovery & Crawling**: Automated dork generation & search-engine scanning, admin/login panel finder, SQLi login bypass testing, and link crawling with XSS/LFI probing.
- **Utilities & Recon**: Hash identification, digest generation, wordlist cracking, DNS resolution, HTTP fingerprinting, Reverse IP lookup, and Smart Auto target detection.
- **Structured Reporting**: Deduplicated per-host `.txt` artifacts, `*_report.json`, and self-contained CSP-hardened `*_report.html` web reports saved under `output/<host>/` with restrictive permissions.
- **Secure-by-Default Transport**: SSL certificate verification enabled by default, bounded response reads, proxy URL validation & credential masking, and path-traversal-safe output paths.

---

## Module Matrix

| ID | Category | Module | Description |
| :--- | :--- | :--- | :--- |
| `01` | SQL Injection | **SQLi Union Audit** | Single URL or file batch UNION + DIOS extraction |
| `02` | SQL Injection | **SQLi Error Audit** | Error-based extraction (`extractvalue` / `updatexml` / `rand`) |
| `03` | SQL Injection | **SQLi POST / Base64** | POST form parameter or Base64-encoded parameter SQLi |
| `11` | SQL Injection | **SQLi Table Dumper** | Dump specific table & columns via `UNION SELECT` |
| `04` | Discovery | **Dork Generator** | Generate randomized dork lists by keyword & extension |
| `05` | Discovery | **Dork Scanner** | Query search engines and check parameterized URLs |
| `06` | Discovery | **Admin Finder** | Probe target for exposed admin/login endpoints |
| `07` | Discovery | **Login Bypass** | Test login form endpoints for SQLi auth bypass |
| `08` | Discovery | **Crawler & Fuzzer** | Crawl parameterized links and probe XSS / LFI |
| `09` | Utilities | **Hash Toolkit** | Identify hash type, generate digests, or crack via wordlist |
| `10` | Utilities | **Recon & Reverse IP** | DNS resolution, HTTP fingerprint, and Reverse IP |
| `12` | Utilities | **Smart Auto Audit** | Auto-detect target (URL/domain/IP/hash/dork/file) & run |
| `99` | Utilities | **Runtime Settings** | Configure timeout, max columns, proxy, and output dir |

---

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/<your-username>/XSQLI.git
   cd XSQLI
   ```

2. Install dependencies (`requests>=2.31.0`, `rich>=13.7.0`):
   ```bash
   pip install -r requirements.txt
   ```

---

## Usage

### Interactive Mode (Command Matrix)

Launch the interactive dashboard:

```bash
python3 main.py
```

### Non-Interactive CLI Mode

View all available options:

```bash
python3 main.py --help
```

Examples:

```bash
# SQLi Union / Error audit
python3 main.py -m sqli -t "http://target.tld/item.php?id=1" --mode union

# Admin panel discovery
python3 main.py -m admin -t "https://target.tld"

# Web crawler & XSS/LFI fuzzer
python3 main.py -m crawl -t "http://target.tld/index.php?page=1"

# Dork scanner
python3 main.py -m dork -t "inurl:product.php?id=" --pages 2

# Host recon & Reverse IP lookup
python3 main.py -m recon -t "example.com"

# Hash identification / generation / cracking
python3 main.py -m hash -t "5d41402abc4b2a76b9719d911017c592" --mode identify
```

#### CLI Arguments

| Flag | Description |
| :--- | :--- |
| `-m, --module` | Module to run (`auto`, `sqli`, `admin`, `login`, `crawl`, `dork`, `recon`, `hash`) |
| `-t, --target` | Target URL, domain, IP, dork, hash, or file path |
| `--mode` | Sub-mode (`auto`/`union`/`error` for `sqli`; `auto`/`identify`/`generate`/`crack` for `hash`) |
| `-w, --wordlist` | Wordlist path for `admin` or `hash` cracking |
| `--pages` | Pages per search engine for `dork` scanner (default: `1`) |
| `--timeout` | HTTP request timeout in seconds |
| `--proxy` | Proxy URL (e.g., `http://127.0.0.1:8080`) |
| `-o, --output-dir` | Custom output directory for reports |

---

## Project Structure

```text
XSQLI/
├── main.py                      # CLI / Interactive entrypoint
├── requirements.txt             # Python dependencies (requests, rich)
└── xnoname/
    ├── __init__.py              # Package metadata (__version__, __author__)
    ├── config.py                # AppConfig dataclass & runtime defaults
    ├── app.py                   # XNonameApp controller & argparse CLI
    ├── core/
    │   ├── base.py              # BaseModule ABC, Finding, ScanResult, Severity
    │   ├── http_client.py       # HttpClient & normalized HttpResponse
    │   ├── payloads.py          # PayloadRegistry & TamperProfile
    │   ├── reporter.py          # ResultReporter (per-host text, JSON, & HTML reports)
    │   └── smart.py             # Smart input classification & form field extraction
    ├── data/
    │   ├── admin_panels.txt     # Admin/login path wordlist
    │   ├── country_tlds.txt     # Country TLD list for dorking
    │   ├── dork_params.txt      # Dork query parameter list
    │   └── union_tampers.txt    # Extra UNION SELECT tamper styles
    ├── ui/
    │   ├── theme.py             # XNONAME_THEME Rich color palette
    │   └── console.py           # XConsole (XSQLI banner, clock, Command Matrix)
    └── modules/
        ├── sqli.py              # SQLiModule, UnionSQLiScanner, ErrorSQLiScanner
        ├── dorker.py            # DorkGenerator, DorkScanner
        ├── admin_finder.py      # AdminFinderModule, LoginBypassModule
        ├── crawler.py           # CrawlerScanner (link discovery, XSS, LFI)
        ├── hash_tools.py        # HashToolkit (identify, generate, wordlist crack)
        └── recon.py             # ReverseIPLookup (DNS, HTTP headers, Reverse IP)
```

---

## Disclaimer

> **For Authorized Security Testing & Educational Use Only.**
> Only run XSQLI against systems you own or have explicit written permission to assess. The authors and contributors assume no liability for misuse.
