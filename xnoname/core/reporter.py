"""Structured file reporting for XNONAME scan results."""

import json
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import urlparse

from xnoname.config import AppConfig
from xnoname.core.base import Finding, ScanResult


class ResultReporter:
    """Persists findings to per-host text and JSONL artifacts."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config

    @staticmethod
    def extract_host(url_or_host: str) -> str:
        parsed = urlparse(url_or_host if "://" in url_or_host else f"http://{url_or_host}")
        host = parsed.netloc or parsed.path.split("/")[0]
        return host.replace(":", "_") or "unknown_host"

    def save_lines(self, filename: str, lines: Iterable[str], host: Optional[str] = None) -> Path:
        out_dir = self.config.ensure_output_dir(host)
        target_file = out_dir / filename
        unique_lines = list(dict.fromkeys(line.strip() for line in lines if line.strip()))
        with target_file.open("a", encoding="utf-8") as fh:
            for line in unique_lines:
                fh.write(f"{line}\n")
        return target_file

    def save_scan_result(self, result: ScanResult) -> Path:
        host = self.extract_host(result.target)
        out_dir = self.config.ensure_output_dir(host)
        report_file = out_dir / f"{result.module_name}_report.json"
        payload = {
            "module": result.module_name,
            "target": result.target,
            "success": result.success,
            "started_at": result.started_at,
            "errors": result.errors,
            "findings": [
                {
                    "category": f.category,
                    "severity": f.severity.value,
                    "target": f.target,
                    "detail": f.detail,
                    "payload": f.payload,
                    "metadata": f.metadata,
                }
                for f in result.findings
            ],
        }
        report_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return report_file

    def append_finding_line(self, filename: str, finding: Finding) -> Path:
        host = self.extract_host(finding.target)
        line = f"[{finding.severity.value}] {finding.target} | {finding.detail}"
        if finding.payload:
            line += f" | payload={finding.payload}"
        return self.save_lines(filename, [line], host=host)
