"""Web crawler and parameter fuzzer (XSS & LFI) module for XNONAME."""

import re
from typing import Any, List, Set
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from xnoname.core.base import BaseModule, Finding, ScanResult, Severity
from xnoname.core.payloads import PayloadRegistry
from xnoname.core.smart import normalize_url


class CrawlerScanner(BaseModule):
    """Crawls a target page for parameterized links and tests them for LFI and reflected XSS."""

    name = "crawler"
    description = "Crawl parameterized links and probe for LFI & reflected XSS"

    HREF_PATTERN = re.compile(r'href=["\']([^"\'#]+)["\']', re.IGNORECASE)

    def _collect_links(self, base_url: str, max_links: int = 50) -> List[str]:
        resp = self.http.get(base_url)
        if resp.error or not resp.text:
            return []

        base_host = urlparse(base_url).netloc
        discovered: Set[str] = set()
        for raw_href in self.HREF_PATTERN.findall(resp.text):
            full_url = urljoin(base_url, raw_href.strip())
            parsed = urlparse(full_url)
            if parsed.scheme in ("http", "https") and parsed.netloc == base_host and parsed.query:
                discovered.add(full_url)
            if len(discovered) >= max_links:
                break

        if urlparse(base_url).query:
            discovered.add(base_url)
        return sorted(discovered)

    @staticmethod
    def _inject_param_value(url: str, param_index: int, new_value: str) -> str:
        parsed = urlparse(url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        if not pairs or param_index >= len(pairs):
            return url
        updated = [(k, new_value if idx == param_index else v) for idx, (k, v) in enumerate(pairs)]
        return urlunparse(parsed._replace(query=urlencode(updated)))

    def _probe_xss(self, url: str, result: ScanResult) -> None:
        pairs = parse_qsl(urlparse(url).query, keep_blank_values=True)
        for idx, (param, _) in enumerate(pairs):
            for probe in PayloadRegistry.XSS_PROBES:
                test_url = self._inject_param_value(url, idx, probe)
                resp = self.http.get(test_url)
                if not resp.error and probe in resp.text:
                    result.add_finding(
                        Finding(
                            category="xss_reflected",
                            target=test_url,
                            detail=f"Reflected XSS probe in parameter '{param}'",
                            severity=Severity.HIGH,
                            payload=probe,
                        )
                    )
                    break

    def _probe_lfi(self, url: str, result: ScanResult) -> None:
        pairs = parse_qsl(urlparse(url).query, keep_blank_values=True)
        traversal = "../" * max(1, self.config.lfi_depth)
        for idx, (param, _) in enumerate(pairs):
            for target_file in PayloadRegistry.LFI_PROBES:
                if target_file.startswith(("php://", "....//", "..%2f", "%2e%2e")):
                    payload = target_file
                else:
                    payload = f"{traversal}{target_file}"
                test_url = self._inject_param_value(url, idx, payload)
                resp = self.http.get(test_url)
                if resp.error:
                    continue
                if any(
                    sig in resp.text
                    for sig in ("root:x:0:0:", "[extensions]", "[boot loader]", "PD9waHA")
                ) or ("127.0.0.1" in resp.text and "localhost" in resp.text):
                    result.add_finding(
                        Finding(
                            category="lfi",
                            target=test_url,
                            detail=f"Local file disclosure signature in parameter '{param}'",
                            severity=Severity.CRITICAL,
                            payload=payload,
                        )
                    )
                    break

    def run(
        self,
        target: str = "",
        check_xss: bool = True,
        check_lfi: bool = True,
        max_links: int = 30,
        **kwargs: Any,
    ) -> ScanResult:
        raw_target = target.strip()
        norm_target = normalize_url(raw_target)
        result = ScanResult(module_name=self.name, target=norm_target or raw_target)
        if not norm_target:
            result.errors.append("Target URL is required.")
            self.reporter.save_scan_result(result)
            return result

        links = self._collect_links(norm_target, max_links=max_links)
        if not links and not raw_target.startswith(("http://", "https://")):
            https_target = normalize_url(raw_target, default_scheme="https")
            links = self._collect_links(https_target, max_links=max_links)
            if links:
                norm_target = https_target
                result.target = https_target

        if not links:
            result.errors.append("No parameterized URLs discovered on target.")
            self.reporter.save_scan_result(result)
            return result

        host = self.reporter.extract_host(norm_target)
        self.reporter.save_lines("crawled_links.txt", links, host=host)
        result.add_finding(
            Finding(
                category="crawl_summary",
                target=norm_target,
                detail=f"Discovered {len(links)} parameterized URL(s)",
                severity=Severity.INFO,
            )
        )

        for link in links:
            if check_xss:
                self._probe_xss(link, result)
            if check_lfi:
                self._probe_lfi(link, result)

        self.reporter.save_scan_result(result)
        return result
