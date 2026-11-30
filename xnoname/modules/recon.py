"""Network and host reconnaissance module (DNS, headers, Reverse IP) for XNONAME."""

import re
import socket
from typing import Any, List
from urllib.parse import urlparse

from xnoname.core.base import BaseModule, Finding, ScanResult, Severity


VALID_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")


class ReverseIPLookup(BaseModule):
    """Performs DNS resolution, HTTP header fingerprinting, and Reverse IP domain lookup."""

    name = "recon"
    description = "Resolve host IP, inspect server headers, and run Reverse IP lookup"

    @staticmethod
    def normalize_host(target: str) -> str:
        if "://" in target:
            return urlparse(target).netloc.split(":")[0]
        return target.split("/")[0].split(":")[0]

    def run(self, target: str = "", **kwargs: Any) -> ScanResult:
        result = ScanResult(module_name=self.name, target=target)
        host = self.normalize_host(target)
        if not host:
            result.errors.append("Target domain or IP is required.")
            self.reporter.save_scan_result(result)
            return result

        try:
            ip_addr = socket.gethostbyname(host)
            result.add_finding(
                Finding(
                    category="dns_resolution",
                    target=host,
                    detail=f"Resolved IP: {ip_addr}",
                    severity=Severity.INFO,
                )
            )
        except socket.gaierror as exc:
            result.errors.append(f"DNS resolution failed for {host}: {exc}")
            ip_addr = host

        probe_url = target if target.startswith(("http://", "https://")) else f"http://{host}"
        http_resp = self.http.get(probe_url)
        if not http_resp.error:
            server = http_resp.headers.get("Server", "unknown")
            powered = http_resp.headers.get("X-Powered-By", "unknown")
            result.add_finding(
                Finding(
                    category="http_fingerprint",
                    target=probe_url,
                    detail=f"HTTP {http_resp.status_code} | Server: {server} | X-Powered-By: {powered}",
                    severity=Severity.INFO,
                )
            )

        api_resp = self.http.get("https://api.hackertarget.com/reverseiplookup/", params={"q": ip_addr})
        if not api_resp.error and api_resp.text and "error" not in api_resp.text.lower():
            domains: List[str] = [
                line.strip()
                for line in api_resp.text.splitlines()
                if line.strip() and "API count exceeded" not in line and VALID_DOMAIN_RE.match(line.strip())
            ]
            if domains:
                self.reporter.save_lines("reverse_ip_domains.txt", domains, host=host)
                result.add_finding(
                    Finding(
                        category="reverse_ip",
                        target=ip_addr,
                        detail=f"Found {len(domains)} co-hosted domain(s) (saved to reverse_ip_domains.txt)",
                        severity=Severity.INFO,
                    )
                )
            else:
                result.errors.append(f"Reverse IP returned no domains: {api_resp.text.strip()[:120]}")
        elif api_resp.error:
            result.errors.append(f"Reverse IP lookup error: {api_resp.error}")

        self.reporter.save_scan_result(result)
        return result
