"""Admin panel discovery and login bypass probing modules for XNONAME."""

from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from xnoname.core.base import BaseModule, Finding, ScanResult, Severity
from xnoname.core.payloads import PayloadRegistry


class AdminFinderModule(BaseModule):
    """Discovers exposed administrative and authentication endpoints."""

    name = "admin_finder"
    description = "Probe target base URL for common or custom admin/login paths"

    def run(
        self,
        target: str = "",
        wordlist_path: Optional[str] = None,
        extra_paths: Optional[List[str]] = None,
        **kwargs: Any,
    ) -> ScanResult:
        result = ScanResult(module_name=self.name, target=target)
        if not target:
            result.errors.append("Target URL is required.")
            return result

        base_url = target if target.startswith(("http://", "https://")) else f"http://{target}"
        if not base_url.endswith("/"):
            base_url += "/"

        paths = list(PayloadRegistry.get_admin_paths())
        if extra_paths:
            paths.extend(extra_paths)
        if wordlist_path:
            wl = Path(wordlist_path)
            if wl.is_file():
                paths.extend(
                    line.strip().lstrip("/")
                    for line in wl.read_text(encoding="utf-8", errors="ignore").splitlines()
                    if line.strip()
                )
            else:
                result.errors.append(f"Wordlist not found: {wordlist_path}")

        unique_paths = list(dict.fromkeys(paths))
        found_urls: List[str] = []

        for rel_path in unique_paths:
            probe_url = urljoin(base_url, rel_path.lstrip("/"))
            resp = self.http.get(probe_url, allow_redirects=False)
            if resp.error:
                continue
            if resp.status_code in (200, 301, 302, 401, 403):
                sev = Severity.MEDIUM if resp.status_code == 200 else Severity.INFO
                detail = f"HTTP {resp.status_code} ({resp.elapsed_ms} ms)"
                result.add_finding(
                    Finding(
                        category="admin_endpoint",
                        target=probe_url,
                        detail=detail,
                        severity=sev,
                    )
                )
                found_urls.append(probe_url)

        if found_urls:
            host = self.reporter.extract_host(base_url)
            self.reporter.save_lines("admin_panels.txt", found_urls, host=host)
        self.reporter.save_scan_result(result)
        return result


class LoginBypassModule(BaseModule):
    """Tests HTML login forms/endpoints against classic SQLi authentication bypass payloads."""

    name = "login_bypass"
    description = "Test authentication endpoints with SQLi login bypass payloads"

    def run(
        self,
        target: str = "",
        user_field: str = "username",
        pass_field: str = "password",
        extra_fields: Optional[Dict[str, str]] = None,
        success_indicator: Optional[str] = None,
        **kwargs: Any,
    ) -> ScanResult:
        result = ScanResult(module_name=self.name, target=target)
        if not target:
            result.errors.append("Target login URL is required.")
            return result

        baseline = self.http.post(
            target,
            data={user_field: "xnoname_invalid", pass_field: "xnoname_invalid", **(extra_fields or {})},
            allow_redirects=False,
        )
        if baseline.error:
            result.errors.append(f"Baseline request failed: {baseline.error}")
            return result

        for payload in PayloadRegistry.LOGIN_BYPASS_PAYLOADS:
            form_data = {
                user_field: payload,
                pass_field: payload,
                **(extra_fields or {}),
            }
            resp = self.http.post(target, data=form_data, allow_redirects=False)
            if resp.error:
                continue

            sql_err = PayloadRegistry.detect_sql_error(resp.text)
            if sql_err:
                result.add_finding(
                    Finding(
                        category="login_sql_error",
                        target=target,
                        detail=f"SQL error triggered ({sql_err})",
                        severity=Severity.HIGH,
                        payload=payload,
                    )
                )
                continue

            redirected = resp.status_code in (301, 302, 303, 307) and resp.status_code != baseline.status_code
            matched_marker = bool(success_indicator and success_indicator.lower() in resp.text.lower())
            if redirected or matched_marker:
                result.add_finding(
                    Finding(
                        category="login_bypass_candidate",
                        target=target,
                        detail=f"Anomalous auth response: HTTP {resp.status_code} (baseline {baseline.status_code})",
                        severity=Severity.CRITICAL,
                        payload=payload,
                    )
                )

        self.reporter.save_scan_result(result)
        return result
