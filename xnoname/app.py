"""Main OOP application controller and CLI entrypoint for XNONAME."""

import argparse
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from xnoname.config import AppConfig, mask_proxy_url, validate_proxy_url
from xnoname.core import HttpClient, ResultReporter, ScanResult, classify_input, extract_form_fields, normalize_url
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
                ("12", "Smart Auto Audit", "Auto-detect target (URL/domain/IP/hash/dork/file) & run"),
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
            "12": self._handle_smart_auto,
            "auto": self._handle_smart_auto,
            "99": self._handle_settings,
        }

    def _rebuild_http_client(self) -> None:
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

    def _ask_int(self, prompt_text: str, default: int, minimum: int = 1) -> int:
        raw = self.ui.ask(prompt_text, default=str(default)).strip()
        try:
            return max(minimum, int(raw))
        except ValueError:
            self.ui.warning(f"Invalid number '{raw}', using default {default}.")
            return default

    def _show_html_report_hint(self) -> None:
        if self.reporter.last_html_path:
            self.ui.console.print()
            self.ui.success(f"HTML report saved: {self.reporter.last_html_path}")

    def _run_and_render(self, label: str, fn: Callable[[], ScanResult]) -> None:
        self.ui.console.print()
        with self.ui.status(f"Running {label}..."):
            result = fn()
        self.ui.render_result(result)
        self._show_html_report_hint()

    def _load_targets_from_input(self, raw_input: str, max_targets: int = 10000) -> Tuple[str, Optional[List[str]]]:
        cleaned = raw_input.strip()
        if not cleaned:
            return "", None
        candidate = Path(cleaned)
        try:
            if candidate.is_file():
                lines: List[str] = []
                with candidate.open("r", encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        item = line.strip()
                        if item:
                            lines.append(item)
                            if len(lines) >= max_targets:
                                break
                return "", lines
        except OSError:
            pass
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
        raw_url = self.ui.ask("Target URL (e.g. http://testphp.vulnweb.com/search.php)").strip()
        url = normalize_url(raw_url)
        if not url:
            self.ui.error("Target URL cannot be empty.")
            return
        method = self.ui.ask("HTTP method (GET/POST)", default="POST").strip().upper()
        if method not in ("GET", "POST"):
            self.ui.error(f"Unsupported HTTP method '{method}'. Only GET and POST are allowed.")
            return
        encode_b64 = self.ui.confirm("Encode payload as Base64?", default=False)
        post_data: Optional[Dict[str, str]] = None
        post_param: Optional[str] = None
        if method == "POST":
            raw_data = self.ui.ask(
                "POST body key=val pairs (comma-separated, blank = auto-detect form)",
                default="",
            )
            post_data = {}
            for pair in raw_data.split(","):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    if k.strip():
                        post_data[k.strip()] = v.strip()
            if not post_data:
                page = self.http.get(url)
                if not page.error and page.text:
                    u_f, p_f = extract_form_fields(page.text)
                    for fname in (u_f, p_f):
                        if fname:
                            post_data[fname] = "test"
                    if post_data:
                        self.ui.info(f"Auto-detected POST fields: {', '.join(post_data.keys())}")
            if not post_data:
                self.ui.error("No POST parameters provided or detected.")
                return
            default_param = next(iter(post_data))
            post_param = self.ui.ask("Parameter name to test", default=default_param).strip() or default_param
        self._run_and_render(
            f"SQLi {method}",
            lambda: self.sqli.run(
                target=url,
                mode="auto",
                method=method,
                post_data=post_data,
                post_param=post_param,
                encode_b64=encode_b64,
            ),
        )

    def _handle_dork_gen(self) -> None:
        kw_raw = self.ui.ask("Keywords (comma-separated)", default="product,news,article")
        ext_raw = self.ui.ask("Extensions (comma-separated)", default=".php,.aspx")
        count = self._ask_int("Number of dorks (1-800)", default=25, minimum=1)
        keywords = [k.strip() for k in kw_raw.split(",") if k.strip()]
        extensions = [e.strip() for e in ext_raw.split(",") if e.strip()]
        self._run_and_render(
            "Dork Generator",
            lambda: self.dork_gen.run(keywords=keywords, extensions=extensions, count=count),
        )

    def _handle_dork_scan(self) -> None:
        raw_dork = self.ui.ask("Dork query or dork list file (e.g. inurl:artists.php?artist=)").strip()
        if not raw_dork:
            self.ui.error("Dork query or file is required.")
            return
        pages = self._ask_int("Pages per engine", default=1, minimum=1)
        check_sqli = self.ui.confirm("Probe discovered parameterized URLs for SQL errors?", default=True)
        auto_exploit = self.ui.confirm("Auto-run SQLi Union audit on SQLi candidates?", default=False) if check_sqli else False
        auto_dump = self.ui.confirm("Auto-dump email/user/pass columns on exploited sites?", default=False) if auto_exploit else False

        dork_path = Path(raw_dork)
        dorks = (
            [line.strip() for line in dork_path.read_text(encoding="utf-8", errors="ignore").splitlines() if line.strip()]
            if dork_path.is_file()
            else [raw_dork]
        )
        candidates: List[str] = []
        for dork in dorks:
            with self.ui.status(f"Running Dork Scanner: {dork}"):
                result = self.dork_scan.run(dork=dork, pages=pages, check_sqli=check_sqli)
            self.ui.render_result(result)
            candidates.extend(f.target for f in result.findings if f.category == "dork_sqli_candidate")
        self._show_html_report_hint()
        if auto_exploit and candidates:
            unique_candidates = list(dict.fromkeys(candidates))
            self._run_and_render(
                "Auto SQLi Union Audit",
                lambda: self.sqli.run(targets=unique_candidates, mode="union", auto_dump=auto_dump),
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
        user_field = self.ui.ask("Username field name (blank = auto-detect)", default="")
        pass_field = self.ui.ask("Password field name (blank = auto-detect)", default="")
        indicator = self.ui.ask("Success text indicator (optional)", default="")
        self._run_and_render(
            "Login Bypass",
            lambda: self.login_bypass.run(
                target=target,
                user_field=user_field or None,
                pass_field=pass_field or None,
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
        self._show_html_report_hint()
        if auto_sqli:
            host = self.reporter.extract_host(target)
            links_file = self.config.ensure_output_dir(host) / "crawled_links.txt"
            if links_file.is_file():
                links = [l.strip() for l in links_file.read_text(encoding="utf-8").splitlines() if l.strip()]
                if links:
                    self._run_and_render("Crawled Links SQLi Audit", lambda: self.sqli.run(targets=links, mode="union"))

    def _handle_hash_tools(self) -> None:
        action = self.ui.ask("Action (auto / identify / generate / crack)", default="auto").lower()
        value = self.ui.ask("Hash or plaintext value (e.g. 5d41402abc4b2a76b9719d911017c592)").strip()
        algo = "auto"
        wl = None
        if action in ("generate", "crack"):
            algo = self.ui.ask("Algorithm (auto / md5 / sha1 / sha256 / sha512)", default="auto")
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
        self._show_html_report_hint()
        host = self.reporter.extract_host(self.recon.normalize_host(target))
        rev_file = self.config.ensure_output_dir(host) / "reverse_ip_domains.txt"
        if rev_file.is_file() and self.ui.confirm("Crawl & SQLi-check discovered co-hosted domains?", default=False):
            domains = [d.strip() for d in rev_file.read_text(encoding="utf-8").splitlines() if d.strip()][:10]
            all_links: List[str] = []
            for dom in domains:
                crawl_res = self.crawler.run(target=f"http://{dom}", check_xss=False, check_lfi=False, max_links=10)
                if crawl_res.success:
                    dom_host = self.reporter.extract_host(dom)
                    dom_links = self.config.ensure_output_dir(dom_host) / "crawled_links.txt"
                    if dom_links.is_file():
                        all_links.extend(l.strip() for l in dom_links.read_text(encoding="utf-8").splitlines() if l.strip())
            if all_links:
                self._run_and_render("Reverse IP SQLi Audit", lambda: self.sqli.run(targets=list(dict.fromkeys(all_links)), mode="union"))
            else:
                self.ui.warning("No parameterized links found on co-hosted domains.")

    def _run_smart_auto(
        self,
        raw_input: str,
        wordlist: Optional[str] = None,
        pages: int = 1,
    ) -> None:
        kind, normalized = classify_input(raw_input)
        if kind == "empty":
            self.ui.error("Input cannot be empty.")
            return

        self.ui.info(f"Smart Auto detected: [{kind.upper()}] -> {normalized}")

        if kind == "file":
            _, targets = self._load_targets_from_input(normalized)
            if not targets:
                self.ui.error(f"No valid targets found in file: {normalized}")
                return
            self._run_and_render(
                f"Smart SQLi Batch ({len(targets)} targets)",
                lambda: self.sqli.run(targets=targets, mode="auto"),
            )
            return

        if kind == "dork":
            self._run_and_render(
                "Smart Dork Scanner",
                lambda: self.dork_scan.run(dork=normalized, pages=pages, check_sqli=True),
            )
            return

        if kind == "hash":
            self._run_and_render(
                "Smart Hash Toolkit",
                lambda: self.hash_tools.run(action="auto", value=normalized, wordlist_path=wordlist),
            )
            return

        if kind == "sqli_url":
            self._run_and_render(
                "Smart SQLi Auto Audit",
                lambda: self.sqli.run(target=normalized, mode="auto"),
            )
            return

        if kind == "login_url":
            self._run_and_render(
                "Smart Login Bypass",
                lambda: self.login_bypass.run(target=normalized),
            )
            return

        if kind == "web_url":
            self._run_and_render(
                "Smart Crawler & Fuzzer",
                lambda: self.crawler.run(target=normalized, check_xss=True, check_lfi=True),
            )
            host = self.reporter.extract_host(normalized)
            links_file = self.config.ensure_output_dir(host) / "crawled_links.txt"
            if links_file.is_file():
                links = [l.strip() for l in links_file.read_text(encoding="utf-8").splitlines() if l.strip()]
                if links:
                    self._run_and_render(
                        "Smart SQLi on Crawled Links",
                        lambda: self.sqli.run(targets=links, mode="auto"),
                    )
            return

        if kind in ("ip", "domain"):
            self._run_and_render(
                "Smart Host Recon",
                lambda: self.recon.run(target=normalized),
            )
            self._run_and_render(
                "Smart Admin Finder",
                lambda: self.admin_finder.run(target=normalized, wordlist_path=wordlist),
            )
            self._run_and_render(
                "Smart Crawler & Fuzzer",
                lambda: self.crawler.run(target=normalize_url(normalized), check_xss=True, check_lfi=True),
            )
            return

        if "," in normalized:
            keywords = [k.strip() for k in normalized.split(",") if k.strip()]
            self._run_and_render(
                "Smart Dork Generator",
                lambda: self.dork_gen.run(keywords=keywords, count=25),
            )
        else:
            self._run_and_render(
                "Smart Hash Generator",
                lambda: self.hash_tools.run(action="generate", value=normalized, algorithm="auto"),
            )

    def _handle_smart_auto(self, prefill: Optional[str] = None) -> None:
        raw = prefill if prefill is not None else self.ui.ask(
            "Enter any target (URL, domain, IP, hash, dork, or file path)"
        )
        self._run_smart_auto(raw)

    def _handle_settings(self) -> None:
        self.ui.render_kv_table(
            "Current Runtime Configuration",
            [
                ("timeout", f"{self.config.timeout}s"),
                ("max_columns", str(self.config.max_columns)),
                ("lfi_depth", str(self.config.lfi_depth)),
                ("proxy", mask_proxy_url(self.config.proxy)),
                ("output_dir", str(self.config.output_dir)),
            ],
        )
        self.config.timeout = self._ask_int("HTTP timeout (seconds)", default=self.config.timeout, minimum=1)
        self.config.max_columns = self._ask_int("Max ORDER BY columns", default=self.config.max_columns, minimum=1)
        proxy_in = self.ui.ask("HTTP/SOCKS proxy URL (blank for direct)", default=self.config.proxy or "")
        try:
            self.config.proxy = validate_proxy_url(proxy_in)
        except ValueError as exc:
            self.ui.error(str(exc))
            return
        self._rebuild_http_client()
        self.ui.success("Configuration updated.")

    def _run_module_loop(self, runner: Callable[[], None], allow_repeat: bool = True) -> None:
        while True:
            self.ui.clear()
            self.ui.render_header()
            try:
                runner()
            except KeyboardInterrupt:
                self.ui.warning("Operation interrupted by user.")
            except Exception as exc:  # pragma: no cover - interactive guard
                self.ui.error(f"Unexpected error: {exc}")

            self.ui.console.print()
            if not allow_repeat:
                self.ui.ask("Press Enter to return to Command Matrix", default="")
                return
            if not self.ui.confirm("Repeat this module? (No to return to Command Matrix)", default=False):
                return

    def run_interactive(self) -> None:
        """Start the interactive Rich Command Matrix loop."""
        try:
            while True:
                self.ui.clear()
                self.ui.render_header()
                self.ui.render_menu(self.MENU_SECTIONS)
                choice = self.ui.ask("Select module ID (or paste target for Smart Auto)", default="00").strip()
                if choice.lower() in ("00", "0", "exit", "quit", "q"):
                    self.ui.info("Closing XNONAME.")
                    break

                handler = self._actions.get(choice.lower())
                if handler:
                    self._run_module_loop(handler, allow_repeat=(choice.lower() != "99"))
                else:
                    kind, _ = classify_input(choice)
                    if kind not in ("empty", "text"):
                        self._run_module_loop(lambda c=choice: self._handle_smart_auto(c), allow_repeat=True)
                    else:
                        self.ui.error(f"Invalid selection: {choice}")
                        self.ui.ask("Press Enter to return to Command Matrix", default="")
        except (KeyboardInterrupt, EOFError):
            self.ui.console.print()
            self.ui.info("Interrupted. Closing XNONAME.")

    def run_cli(self, args: argparse.Namespace) -> int:
        """Execute a single module non-interactively from CLI flags."""
        if args.timeout:
            self.config.timeout = max(1, args.timeout)
        if args.proxy:
            try:
                self.config.proxy = validate_proxy_url(args.proxy)
            except ValueError as exc:
                self.ui.error(str(exc))
                return 1
        if args.output_dir:
            self.config.output_dir = Path(args.output_dir)
        self._rebuild_http_client()

        mod = args.module or "auto"
        target_val = args.target or ""
        if mod == "auto":
            self._run_smart_auto(target_val, wordlist=args.wordlist, pages=max(1, args.pages))
            return 0
        if mod == "sqli":
            sqli_mode = args.mode if args.mode in ("auto", "union", "error") else "auto"
            target, targets = self._load_targets_from_input(target_val)
            result = self.sqli.run(target=target, targets=targets, mode=sqli_mode)
        elif mod == "admin":
            result = self.admin_finder.run(target=target_val, wordlist_path=args.wordlist)
        elif mod == "login":
            result = self.login_bypass.run(target=target_val)
        elif mod == "crawl":
            result = self.crawler.run(target=target_val)
        elif mod == "dork":
            result = self.dork_scan.run(dork=target_val, pages=max(1, args.pages))
        elif mod == "recon":
            result = self.recon.run(target=target_val)
        elif mod == "hash":
            hash_action = args.mode if args.mode in ("auto", "identify", "generate", "crack") else "auto"
            result = self.hash_tools.run(
                action=hash_action,
                value=target_val,
                wordlist_path=args.wordlist,
            )
        else:
            self.ui.error(f"Unknown module: {mod}")
            return 1

        self.ui.render_result(result)
        self._show_html_report_hint()
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xnoname",
        description="XNONAME - Modular OOP Web Security & SQLi Auditing Suite",
    )
    parser.add_argument(
        "-m",
        "--module",
        choices=["auto", "sqli", "admin", "login", "crawl", "dork", "recon", "hash"],
    )
    parser.add_argument("-t", "--target", help="Target URL, domain, IP, dork, hash, or file path")
    parser.add_argument(
        "--mode",
        default="auto",
        help="Sub-mode (auto/union/error for sqli; auto/identify/generate/crack for hash)",
    )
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
        if args.module or args.target:
            return app.run_cli(args)
        app.run_interactive()
        return 0
    except (KeyboardInterrupt, EOFError):
        app.ui.console.print()
        app.ui.info("Closing XNONAME.")
        return 0
