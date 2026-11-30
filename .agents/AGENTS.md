# XSQLI / XNONAME — Architecture & AI Developer Guide

## Overview
**XSQLI / XNONAME** (`v2.0.0`) is a modular, Object-Oriented Python web security and SQL injection auditing suite. It replaces the legacy `psqli.sh` Bash script (which has been removed) with a clean separation between transport, payload registries, presentation, reporting, and scanning logic.

It provides two execution modes via `main.py`:
1. **Interactive Command Matrix UI**: Rich-powered terminal dashboard (`xnoname.ui.XConsole`) featuring an `XSQLI` ASCII banner, real-time local-timezone clock (`datetime.now().astimezone()`), clean terminal clearing, categorized module grid, and interactive prompts.
2. **Non-Interactive CLI Mode**: `argparse`-driven single-module execution (`-m`, `-t`, `--mode`, `-w`, `--pages`, `--timeout`, `--proxy`, `-o`).

---

## Repository Structure

```text
XSQLI/
├── .gitignore                   # Python, virtualenv, cache, output/, and editor ignores
├── README.md                    # Public GitHub documentation (English)
├── main.py                      # Entrypoint calling xnoname.app.main()
├── requirements.txt             # Dependencies: requests>=2.31.0, rich>=13.7.0
├── .agents/
│   └── AGENTS.md                # Architecture & AI contributor guide (this file)
└── xnoname/
    ├── __init__.py              # Package metadata (__version__ = "2.0.0", __author__)
    ├── config.py                # AppConfig dataclass & runtime defaults
    ├── app.py                   # XNonameApp controller, MENU_SECTIONS, & argparse CLI
    ├── core/
    │   ├── base.py              # BaseModule ABC, Finding, ScanResult, Severity
    │   ├── http_client.py       # HttpClient & normalized HttpResponse
    │   ├── payloads.py          # PayloadRegistry & TamperProfile
    │   └── reporter.py          # ResultReporter (per-host text + JSON reports)
    ├── data/
    │   ├── admin_panels.txt     # Admin/login path wordlist
    │   ├── country_tlds.txt     # Country site: TLD list
    │   ├── dork_params.txt      # Dork query parameter list
    │   └── union_tampers.txt    # Extra UNION SELECT tamper styles
    ├── ui/
    │   ├── theme.py             # XNONAME_THEME Rich color palette
    │   └── console.py           # XConsole (clear, XSQLI_BANNER, local clock, tables)
    └── modules/
        ├── __init__.py          # Exports all feature modules and helpers
        ├── sqli.py              # SQLiModule, UnionSQLiScanner, ErrorSQLiScanner, ParameterSplitter
        ├── dorker.py            # DorkGenerator, DorkScanner
        ├── admin_finder.py      # AdminFinderModule, LoginBypassModule
        ├── crawler.py           # CrawlerScanner (link discovery, XSS, LFI)
        ├── hash_tools.py        # HashToolkit (identify, generate, wordlist crack)
        └── recon.py             # ReverseIPLookup (DNS, HTTP headers, Reverse IP)
```

---

## Runtime Configuration (`xnoname/config.py`)

`AppConfig` is a dataclass holding shared runtime settings:
- `timeout: int = 15`
- `max_columns: int = 50`
- `order_start: int = 1`
- `lfi_depth: int = 5`
- `output_dir: Path = Path("output")`
- `proxy: Optional[str] = None`
- `verify_ssl: bool = False`
- `debug: bool = False`
- `user_agents`: rotated from `DEFAULT_USER_AGENTS`
- `default_headers`: standard browser `Accept`, `Accept-Language`, `Connection`
- `ensure_output_dir(target_host=None) -> Path`: creates `output/` or `output/<target_host>/`

When runtime settings are updated interactively (`99` in Command Matrix), `XNonameApp._handle_settings` rebuilds `self.http = HttpClient(self.config)` and propagates the new `http` instance to `sqli`, `dork_gen`, `dork_scan`, `admin_finder`, `login_bypass`, `crawler`, and `recon`.

---

## Core OOP Contracts (`xnoname/core/`)

### `BaseModule` (`xnoname/core/base.py`)
Every feature module inherits from `BaseModule` and receives shared dependencies via constructor injection:
- `self.config: AppConfig`
- `self.http: HttpClient`
- `self.reporter: ResultReporter`
- `self.ui: XConsole`

Each module defines `name`, `description`, and implements:
```python
def run(self, **kwargs: Any) -> ScanResult: ...
```
Returning a `ScanResult` containing `Finding` items (`category`, `target`, `detail`, `severity`, `payload`, `metadata`) allows uniform rendering (`XConsole.render_result`) and persistence (`ResultReporter.save_scan_result`).

### `HttpClient` (`xnoname/core/http_client.py`)
Wraps `requests.Session` with automatic User-Agent rotation, optional HTTP/SOCKS proxy, configurable timeout, SSL verification toggle, and exception-safe `HttpResponse` objects.

### `PayloadRegistry` (`xnoname/core/payloads.py`)
Centralized registry for:
- `SQL_ERROR_PATTERNS`
- `TAMPER_PROFILES` (`TamperProfile` instances)
- `DIOS_TEMPLATES`, `SCHEMA_QUERIES`, `ERROR_BASED_PAYLOADS`
- `LOGIN_BYPASS_PAYLOADS`, `XSS_PROBES`, `LFI_PROBES`
- `DEFAULT_ADMIN_PATHS`, `DEFAULT_DORK_PARAMS`, `DEFAULT_COUNTRY_TLDS`

### `ResultReporter` (`xnoname/core/reporter.py`)
Writes deduplicated line artifacts (`*.txt`) and structured `*_report.json` files under `output/<host>/`.

---

## UI & Presentation Layer (`xnoname/ui/`)

### `XConsole` (`xnoname/ui/console.py`)
Decoupled Rich renderer using `XNONAME_THEME` (`xnoname/ui/theme.py`):
- `clear()`: Writes `\033[3J\033[H\033[2J` when `self.console.is_terminal` is `True` (clearing screen + scrollback cleanly), otherwise falls back to `self.console.clear()`.
- `_format_local_datetime()`: Uses `datetime.now().astimezone()` to render day, date, month, year, time, and the user's active terminal timezone (e.g. `WIB (UTC+0700)`, `WITA (UTC+0800)`, `UTC (UTC+0000)`).
- `render_header()`: Renders the `XSQLI_BANNER` ASCII art, live local timestamp, and active `AppConfig` summary inside a `Panel`.
- `render_menu(sections)`: Renders the categorized `Command Matrix` table.
- `render_result(result)` / `render_kv_table(title, rows)`: Uniform output tables for findings and key-value data.

---

## Controller & Menu Mapping (`xnoname/app.py`)

`XNonameApp` wires all modules, `MENU_SECTIONS`, and `self._actions`:
- **SQL Injection**: `01` Union Audit, `02` Error Audit, `03` POST / Base64, `11` Table Dumper
- **Discovery**: `04` Dork Generator, `05` Dork Scanner, `06` Admin Finder, `07` Login Bypass, `08` Crawler & Fuzzer
- **Utilities**: `09` Hash Toolkit, `10` Recon & Reverse IP, `99` Runtime Settings, `00` Exit

In `run_interactive()`:
1. Calls `self.ui.clear()`, `self.ui.render_header()`, and `self.ui.render_menu(self.MENU_SECTIONS)` on each loop iteration.
2. When a valid module ID is chosen, calls `self.ui.clear()` and `self.ui.render_header()` again before invoking the module handler so every module runs on a clean terminal with an updated timestamp.

---

## Adding or Modifying a Module

1. Create or edit `xnoname/modules/<your_module>.py` and subclass `BaseModule`.
2. Implement `name`, `description`, and `run(self, **kwargs) -> ScanResult`.
3. Export the class in `xnoname/modules/__init__.py`.
4. Register it in `XNonameApp.__init__`, `MENU_SECTIONS`, and `_actions` inside `xnoname/app.py` (and in `_handle_settings` if it uses `self.http`, and in `run_cli` / `build_parser` if exposed via CLI).

---

## Running & Verifying

### Interactive Mode (Command Matrix UI)
```bash
python3 main.py
```

### Non-Interactive CLI Mode
```bash
python3 main.py --help
python3 main.py -m sqli -t "http://target.tld/item.php?id=1" --mode union
python3 main.py -m admin -t "https://target.tld"
python3 main.py -m crawl -t "http://target.tld/index.php?page=1"
python3 main.py -m dork -t "inurl:product.php?id=" --pages 2
python3 main.py -m recon -t "example.com"
python3 main.py -m hash -t "5d41402abc4b2a76b9719d911017c592" --mode identify
```

### Quick Smoke Checks (after UI/controller edits)
```bash
python3 main.py --help
python3 -c "from xnoname.config import AppConfig; from xnoname.ui.console import XConsole; XConsole(AppConfig()).render_header()"
```
