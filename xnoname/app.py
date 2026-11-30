"""Main OOP application controller and CLI entrypoint for XNONAME."""

import argparse
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from xnoname.config import AppConfig
from xnoname.core import HttpClient, ResultReporter, ScanResult
from xnoname.modules import (
    AdminFinderModule,
    CrawlerScanner,
    DorkGenerator,
    DorkScanner,
    HashToolkit,
    LoginBypassModule,
    ReverseIPLookup,
    SQLiModule,
)
from xnoname.ui import XConsole


class XNonameApp:
    """Coordinates configuration, HTTP client, modules, and Rich UI presentation."""

    MENU_SECTIONS: Sequence[Tuple[str, List[Tuple[str, str, str]]]] = (
        (
            "SQL Injection",
            [
                ("01", "SQLi Union Audit", "Single URL or file batch UNION + DIOS extraction"),
                ("02", "SQLi Error Audit", "Error-based extraction (extractvalue/updatexml/rand)"),
                ("03", "SQLi POST / Base64", "POST form parameter or Base64-encoded parameter SQLi"),
                ("11", "SQLi Table Dumper", "Dump specific table & columns via UNION SELECT"),
            ],
        ),
        (
            "Discovery",
            [
                ("04", "Dork Generator", "Generate randomized dork lists by keyword & extension"),
                ("05", "Dork Scanner", "Query search engines and check parameterized URLs"),
                ("06", "Admin Finder", "Probe target for exposed admin/login endpoints"),
                ("07", "Login Bypass", "Test login form endpoints for SQLi auth bypass"),
                ("08", "Crawler & Fuzzer", "Crawl parameterized links and probe XSS / LFI"),
            ],
        ),
        (
            "Utilities",
            [
                ("09", "Hash Toolkit", "Identify hash type, generate digests, or crack via wordlist"),
                ("10", "Recon & Reverse IP", "DNS resolution, HTTP fingerprint, and Reverse IP"),
                ("99", "Runtime Settings", "Configure timeout, max columns, proxy, and output dir"),
                ("00", "Exit", "Quit XNONAME"),
            ],
        ),
    )

    def __init__(self, config: Optional[AppConfig] = None) -> None:
        self.config = config or AppConfig()
        self.http = HttpClient(self.config)
        self.reporter = ResultReporter(self.config)
        self.ui = XConsole(self.config)

        self.sqli = SQLiModule(self.config, self.http, self.reporter, self.ui)
        self.dork_gen = DorkGenerator(self.config, self.http, self.reporter, self.ui)
        self.dork_scan = DorkScanner(self.config, self.http, self.reporter, self.ui)
        self.admin_finder = AdminFinderModule(self.config, self.http, self.reporter, self.ui)
        self.login_bypass = LoginBypassModule(self.config, self.http, self.reporter, self.ui)
        self.crawler = CrawlerScanner(self.config, self.http, self.reporter, self.ui)
        self.hash_tools = HashToolkit(self.config, self.http, self.reporter, self.ui)
        self.recon = ReverseIPLookup(self.config, self.http, self.reporter, self.ui)

        self._actions: Dict[str, Callable[[], None]] = {
            "01": self._handle_sqli_union,
            "1": self._handle_sqli_union,
            "02": self._handle_sqli_error,
            "2": self._handle_sqli_error,
            "03": self._handle_sqli_post_b64,
            "3": self._handle_sqli_post_b64,
            "04": self._handle_dork_gen,
            "4": self._handle_dork_gen,
            "05": self._handle_dork_scan,
            "5": self._handle_dork_scan,
            "06": self._handle_admin_finder,
            "6": self._handle_admin_finder,
            "07": self._handle_login_bypass,
            "7": self._handle_login_bypass,
            "08": self._handle_crawler,
            "8": self._handle_crawler,
            "09": self._handle_hash_tools,
            "9": self._handle_hash_tools,
            "10": self._handle_recon,
            "11": self._handle_sqli_dump,
            "99": self._handle_settings,
        }

    def _run_and_render(self, label: str, fn: Callable[[], ScanResult]) -> None:
        with self.ui.status(f"Running {label}..."):
            result = fn()
        self.ui.render_result(result)

    def _load_targets_from_input(self, raw_input: str) -> Tuple[str, Optional[List[str]]]:
        cleaned = raw_input.strip()
        if not cleaned:
            return "", None
        candidate = Path(cleaned)
        if candidate.is_file():
            lines = [
                line.strip()
                for line in candidate.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip()
            ]
            return "", lines
        return cleaned, None

    def _handle_sqli_union(self) -> None:
        raw = self.ui.ask(
            "Target URL or URL list file (e.g. http://testphp.vulnweb.com/artists.php?artist=1)"
        )
        target, targets = self._load_targets_from_input(raw)
        if not target and not targets:
            self.ui.error("Target URL or file path cannot be empty.")
            return
        auto_dump = self.ui.confirm("Auto-dump email/user/pass columns if schema found?", default=False)
        self._run_and_render(
            "SQLi Union Audit",
            lambda: self.sqli.run(target=target, targets=targets, mode="union", auto_dump=auto_dump),
        )

    def _handle_sqli_error(self) -> None:
        raw = self.ui.ask(
            "Target URL or URL list file (e.g. http://testphp.vulnweb.com/artists.php?artist=1)"
        )
        target, targets = self._load_targets_from_input(raw)
        if not target and not targets:
            self.ui.error("Target URL or file path cannot be empty.")
            return
        self._run_and_render(
            "SQLi Error Audit",
            lambda: self.sqli.run(target=target, targets=targets, mode="error"),
        )

    def _handle_sqli_post_b64(self) -> None:
        url = self.ui.ask("Target URL (e.g. http://testphp.vulnweb.com/search.php)").strip()
        if not url:
            self.ui.error("Target URL cannot be empty.")
            return
        method = self.ui.ask("HTTP method (GET/POST)", default="POST").upper()
        encode_b64 = self.ui.confirm("Encode payload as Base64?", default=False)
        post_data: Optional[Dict[str, str]] = None
        post_param: Optional[str] = None
        if method == "POST":
            raw_data = self.ui.ask("POST body key=val pairs (comma-separated, e.g. searchFor=test,goButton=go)")
            post_data = {}
            for pair in raw_data.split(","):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    post_data[k.strip()] = v.strip()
            post_param = self.ui.ask("Parameter name to test (e.g. searchFor)")
        self._run_and_render(
            f"SQLi {method}",
            lambda: self.sqli.run(
                target=url,
                mode="union",
                method=method,
                post_data=post_data,
                post_param=post_param,
                encode_b64=encode_b64,
            ),
        )

    def _handle_dork_gen(self) -> None:
        kw_raw = self.ui.ask("Keywords (comma-separated)", default="product,news,article")
        ext_raw = self.ui.ask("Extensions (comma-separated)", default=".php,.aspx")
        count = int(self.ui.ask("Number of dorks (1-800)", default="25"))
        keywords = [k.strip() for k in kw_raw.split(",") if k.strip()]
        extensions = [e.strip() for e in ext_raw.split(",") if e.strip()]
        self._run_and_render(
            "Dork Generator",
            lambda: self.dork_gen.run(keywords=keywords, extensions=extensions, count=count),
        )

    def _handle_dork_scan(self) -> None:
        dork = self.ui.ask("Dork query (e.g. inurl:artists.php?artist=)").strip()
        pages = int(self.ui.ask("Pages per engine", default="1"))
        check_sqli = self.ui.confirm("Probe discovered parameterized URLs for SQL errors?", default=True)
        auto_exploit = self.ui.confirm("Auto-run SQLi Union audit on SQLi candidates?", default=False) if check_sqli else False
        with self.ui.status("Running Dork Scanner..."):
            result = self.dork_scan.run(dork=dork, pages=pages, check_sqli=check_sqli)
        self.ui.render_result(result)
        if auto_exploit:
            candidates = [f.target for f in result.findings if f.category == "dork_sqli_candidate"]
            if candidates:
                self._run_and_render(
                    "Auto SQLi Union Audit",
                    lambda: self.sqli.run(targets=candidates, mode="union"),
                )

    def _handle_admin_finder(self) -> None:
        target = self.ui.ask("Base target URL (e.g. http://testphp.vulnweb.com)").strip()
        wl = self.ui.ask("Custom wordlist path (leave blank for built-in)", default="")
        self._run_and_render(
            "Admin Finder",
            lambda: self.admin_finder.run(target=target, wordlist_path=wl or None),
        )

    def _handle_login_bypass(self) -> None:
        target = self.ui.ask("Login form action URL (e.g. http://testphp.vulnweb.com/userinfo.php)").strip()
        user_field = self.ui.ask("Username field name", default="username")
        pass_field = self.ui.ask("Password field name", default="password")
        indicator = self.ui.ask("Success text indicator (optional)", default="")
        self._run_and_render(
            "Login Bypass",
            lambda: self.login_bypass.run(
                target=target,
                user_field=user_field,
                pass_field=pass_field,
                success_indicator=indicator or None,
            ),
        )

    def _handle_crawler(self) -> None:
        target = self.ui.ask("Target URL to crawl (e.g. http://testphp.vulnweb.com/index.php)").strip()
        check_xss = self.ui.confirm("Probe for reflected XSS?", default=True)
        check_lfi = self.ui.confirm("Probe for LFI?", default=True)
        auto_sqli = self.ui.confirm("Also run SQLi Union audit on crawled parameterized links?", default=False)
        with self.ui.status("Running Crawler & Fuzzer..."):
            result = self.crawler.run(target=target, check_xss=check_xss, check_lfi=check_lfi)
        self.ui.render_result(result)
        if auto_sqli:
            host = self.reporter.extract_host(target)
            links_file = self.config.output_dir / host / "crawled_links.txt"
            if links_file.is_file():
                links = [l.strip() for l in links_file.read_text(encoding="utf-8").splitlines() if l.strip()]
                if links:
                    self._run_and_render("Crawled Links SQLi Audit", lambda: self.sqli.run(targets=links, mode="union"))

    def _handle_hash_tools(self) -> None:
        action = self.ui.ask("Action (identify / generate / crack)", default="identify").lower()
        value = self.ui.ask("Hash or plaintext value (e.g. 5d41402abc4b2a76b9719d911017c592)").strip()
        algo = "md5"
        wl = None
        if action in ("generate", "crack"):
            algo = self.ui.ask("Algorithm (md5 / sha1 / sha256 / sha512)", default="md5")
        if action == "crack":
            wl = self.ui.ask("Wordlist file path")
        self._run_and_render(
            f"Hash Toolkit ({action})",
            lambda: self.hash_tools.run(action=action, value=value, algorithm=algo, wordlist_path=wl),
        )

    def _handle_sqli_dump(self) -> None:
        url = self.ui.ask("Target URL (e.g. http://testphp.vulnweb.com/artists.php?artist=1)").strip()
        if not url:
            self.ui.error("Target URL cannot be empty.")
            return
        table = self.ui.ask("Table name to dump (e.g. users)").strip()
        cols_raw = self.ui.ask("Columns (comma-separated, e.g. uname,pass,email)").strip()
        cols = [c.strip() for c in cols_raw.split(",") if c.strip()]
        if not table or not cols:
            self.ui.error("Table name and at least one column are required.")
            return
        self._run_and_render(
            f"SQLi Table Dump ({table})",
            lambda: self.sqli.run(target=url, mode="union", dump_table=table, dump_columns=cols),
        )

    def _handle_recon(self) -> None:
        target = self.ui.ask("Target domain, URL, or IP (e.g. testphp.vulnweb.com)").strip()
        with self.ui.status("Running Host Recon..."):
            result = self.recon.run(target=target)
        self.ui.render_result(result)
        host = self.recon.normalize_host(target)
        rev_file = self.config.output_dir / host / "reverse_ip_domains.txt"
        if rev_file.is_file() and self.ui.confirm("Crawl & SQLi-check discovered co-hosted domains?", default=False):
            domains = [d.strip() for d in rev_file.read_text(encoding="utf-8").splitlines() if d.strip()][:10]
            all_links: List[str] = []
            for dom in domains:
                crawl_res = self.crawler.run(target=f"http://{dom}", check_xss=False, check_lfi=False, max_links=10)
                if crawl_res.success:
                    dom_links = self.config.output_dir / dom / "crawled_links.txt"
                    if dom_links.is_file():
                        all_links.extend(l.strip() for l in dom_links.read_text(encoding="utf-8").splitlines() if l.strip())
            if all_links:
                self._run_and_render("Reverse IP SQLi Audit", lambda: self.sqli.run(targets=list(dict.fromkeys(all_links)), mode="union"))
            else:
                self.ui.warning("No parameterized links found on co-hosted domains.")

    def _handle_settings(self) -> None:
        self.ui.render_kv_table(
            "Current Runtime Configuration",
            [
                ("timeout", f"{self.config.timeout}s"),
                ("max_columns", str(self.config.max_columns)),
                ("lfi_depth", str(self.config.lfi_depth)),
                ("proxy", self.config.proxy or "direct"),
                ("output_dir", str(self.config.output_dir)),
            ],
        )
        self.config.timeout = int(self.ui.ask("HTTP timeout (seconds)", default=str(self.config.timeout)))
        self.config.max_columns = int(self.ui.ask("Max ORDER BY columns", default=str(self.config.max_columns)))
        proxy_in = self.ui.ask("HTTP/SOCKS proxy URL (blank for direct)", default=self.config.proxy or "")
        self.config.proxy = proxy_in or None
        self.http = HttpClient(self.config)
        for mod in (
            self.sqli,
            self.dork_gen,
            self.dork_scan,
            self.admin_finder,
            self.login_bypass,
            self.crawler,
            self.recon,
        ):
            mod.http = self.http
        self.ui.success("Configuration updated.")

    def run_interactive(self) -> None:
        """Start the interactive Rich Command Matrix loop."""
        try:
            while True:
                self.ui.clear()
                self.ui.render_header()
                self.ui.render_menu(self.MENU_SECTIONS)
                choice = self.ui.ask("Select module ID", default="00").strip()
                if choice in ("00", "0", "exit", "quit", "q"):
                    self.ui.info("Closing XNONAME.")
                    break

                handler = self._actions.get(choice)
                if not handler:
                    self.ui.error(f"Invalid selection: {choice}")
                else:
                    self.ui.clear()
                    self.ui.render_header()
                    try:
                        handler()
                    except KeyboardInterrupt:
                        self.ui.warning("Operation interrupted by user.")
                    except Exception as exc:  # pragma: no cover - interactive guard
                        self.ui.error(f"Unexpected error: {exc}")

                self.ui.ask("Press Enter to return to Command Matrix", default="")
        except (KeyboardInterrupt, EOFError):
            self.ui.console.print()
            self.ui.info("Interrupted. Closing XNONAME.")

    def run_cli(self, args: argparse.Namespace) -> int:
        """Execute a single module non-interactively from CLI flags."""
        if args.timeout:
            self.config.timeout = args.timeout
        if args.proxy:
            self.config.proxy = args.proxy
        if args.output_dir:
            self.config.output_dir = Path(args.output_dir)
        self.http = HttpClient(self.config)

        mod = args.module
        if mod == "sqli":
            result = self.sqli.run(target=args.target or "", mode=args.mode)
        elif mod == "admin":
            result = self.admin_finder.run(target=args.target or "", wordlist_path=args.wordlist)
        elif mod == "crawl":
            result = self.crawler.run(target=args.target or "")
        elif mod == "dork":
            result = self.dork_scan.run(dork=args.target or "", pages=args.pages)
        elif mod == "recon":
            result = self.recon.run(target=args.target or "")
        elif mod == "hash":
            result = self.hash_tools.run(
                action=args.mode if args.mode in ("identify", "generate", "crack") else "identify",
                value=args.target or "",
                wordlist_path=args.wordlist,
            )
        else:
            self.ui.error(f"Unknown module: {mod}")
            return 1

        self.ui.render_result(result)
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xnoname",
        description="XNONAME - Modular OOP Web Security & SQLi Auditing Suite",
    )
    parser.add_argument("-m", "--module", choices=["sqli", "admin", "crawl", "dork", "recon", "hash"])
    parser.add_argument("-t", "--target", help="Target URL, domain, dork, or hash value")
    parser.add_argument("--mode", default="union", help="Sub-mode (e.g. union/error for sqli; identify/generate/crack for hash)")
    parser.add_argument("-w", "--wordlist", help="Wordlist path for admin finder or hash cracking")
    parser.add_argument("--pages", type=int, default=1, help="Pages per search engine for dork scanner")
    parser.add_argument("--timeout", type=int, help="HTTP timeout in seconds")
    parser.add_argument("--proxy", help="Proxy URL (e.g. http://127.0.0.1:8080)")
    parser.add_argument("-o", "--output-dir", help="Output directory for reports")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    app = XNonameApp()
    try:
        if args.module:
            return app.run_cli(args)
        app.run_interactive()
        return 0
    except (KeyboardInterrupt, EOFError):
        app.ui.console.print()
        app.ui.info("Closing XNONAME.")
        return 0
