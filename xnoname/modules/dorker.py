"""Dork generation and search-engine dork scanning modules for XNONAME."""

import random
import re
from typing import Any, List, Optional, Set
from urllib.parse import quote_plus, unquote, urlparse

from xnoname.core.base import BaseModule, Finding, ScanResult, Severity
from xnoname.core.payloads import PayloadRegistry


class DorkGenerator(BaseModule):
    """Generates targeted search dorks from keywords, extensions, parameters, and TLDs."""

    name = "dork_generator"
    description = "Generate structured search dorks and save them to output"

    def run(
        self,
        keywords: Optional[List[str]] = None,
        extensions: Optional[List[str]] = None,
        count: int = 25,
        **kwargs: Any,
    ) -> ScanResult:
        kw_list = keywords or ["product", "news", "article", "view", "item"]
        ext_list = extensions or [".php", ".asp", ".aspx"]
        limit = max(1, min(count, 800))

        result = ScanResult(module_name=self.name, target=",".join(kw_list))
        generated: Set[str] = set()

        dork_params = PayloadRegistry.get_dork_params()
        country_tlds = PayloadRegistry.get_country_tlds()

        attempts = 0
        while len(generated) < limit and attempts < limit * 5:
            attempts += 1
            kw = random.choice(kw_list).strip()
            ext = random.choice(ext_list).strip()
            param = random.choice(dork_params)
            tld = random.choice(country_tlds)
            dork = f"inurl:{kw}{ext}{param} {tld}"
            generated.add(dork)

        sorted_dorks = sorted(generated)
        out_path = self.reporter.save_lines("generated_dorks.txt", sorted_dorks)
        for dork in sorted_dorks:
            result.add_finding(
                Finding(
                    category="dork_generated",
                    target=str(out_path),
                    detail=dork,
                    severity=Severity.INFO,
                )
            )
        self.reporter.save_scan_result(result)
        return result


class DorkScanner(BaseModule):
    """Queries public search engines for dork results and optionally checks SQL error signatures."""

    name = "dork_scanner"
    description = "Search Bing/DuckDuckGo HTML for dork targets and filter parameterized URLs"

    EXCLUDED_HOSTS = (
        "facebook.com",
        "google.com",
        "twitter.com",
        "x.com",
        "microsoft.com",
        "bing.com",
        "youtube.com",
        "instagram.com",
        "duckduckgo.com",
    )
    URL_REGEX = re.compile(r'href=["\'](https?://[^"\'\s<>]+)["\']', re.IGNORECASE)

    def _extract_urls(self, html: str) -> List[str]:
        urls: List[str] = []
        for raw_url in self.URL_REGEX.findall(html):
            clean = unquote(raw_url).split("&amp;")[0]
            host = urlparse(clean).netloc.lower()
            if not host or any(bad in host for bad in self.EXCLUDED_HOSTS):
                continue
            urls.append(clean)
        return list(dict.fromkeys(urls))

    def _query_engines(self, dork: str, pages: int) -> List[str]:
        collected: List[str] = []
        encoded = quote_plus(dork)
        capped_pages = max(1, min(pages, 20))
        for page in range(1, capped_pages + 1):
            offset = (page - 1) * 10 + 1
            endpoints = [
                f"https://www.bing.com/search?q={encoded}&first={offset}",
                f"https://html.duckduckgo.com/html/?q={encoded}",
            ]
            for endpoint in endpoints:
                resp = self.http.get(endpoint)
                if not resp.error and resp.text:
                    collected.extend(self._extract_urls(resp.text))
        return list(dict.fromkeys(collected))

    def run(
        self,
        dork: str = "",
        pages: int = 1,
        check_sqli: bool = True,
        **kwargs: Any,
    ) -> ScanResult:
        result = ScanResult(module_name=self.name, target=dork)
        if not dork:
            result.errors.append("Dork query is required.")
            self.reporter.save_scan_result(result)
            return result

        urls = self._query_engines(dork, max(1, pages))
        if not urls:
            result.errors.append("No external URLs extracted from search engines.")
            self.reporter.save_scan_result(result)
            return result

        self.reporter.save_lines("dork_urls.txt", urls)
        vuln_urls: List[str] = []

        for url in urls:
            if not check_sqli or "=" not in url:
                result.add_finding(
                    Finding(
                        category="dork_url",
                        target=url,
                        detail="Discovered via dork",
                        severity=Severity.INFO,
                    )
                )
                continue

            probe = self.http.get(f"{url}'")
            err = PayloadRegistry.detect_sql_error(probe.text) if not probe.error else None
            if err:
                vuln_urls.append(url)
                result.add_finding(
                    Finding(
                        category="dork_sqli_candidate",
                        target=url,
                        detail=f"SQL error matched ({err})",
                        severity=Severity.HIGH,
                        payload="'",
                    )
                )
            else:
                result.add_finding(
                    Finding(
                        category="dork_url",
                        target=url,
                        detail="Parameterized URL (no SQL error on quote)",
                        severity=Severity.INFO,
                    )
                )

        if vuln_urls:
            self.reporter.save_lines("vuln_sqli.txt", vuln_urls)
        self.reporter.save_scan_result(result)
        return result
