"""Structured JSON, text, and HTML web reporting for XNONAME scan results."""

from datetime import datetime
import html
import json
import os
from pathlib import Path
import re
from typing import Iterable, Optional
from urllib.parse import urlparse

from xnoname.config import AppConfig
from xnoname.core.base import Finding, ScanResult, Severity


class ResultReporter:
    """Persists findings to per-host text, JSON, and HTML web report artifacts."""

    SEVERITY_ORDER = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.last_html_path: Optional[Path] = None

    @staticmethod
    def extract_host(url_or_host: str) -> str:
        raw = (url_or_host or "").strip()
        if not raw:
            return "unknown_host"
        candidate = raw if "://" in raw else f"http://{raw}"
        host = ""
        try:
            parsed = urlparse(candidate)
            host = parsed.netloc or parsed.path.split("/")[0]
        except ValueError:
            host = raw.split("/")[0]
        safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", host).strip("._-")
        return safe[:64] or "unknown_host"

    @staticmethod
    def _safe_filename(filename: str, fallback: str = "report.txt") -> str:
        name = Path((filename or "").strip()).name
        safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", name).strip("._-")
        return safe[:128] or fallback

    @classmethod
    def _resolve_output_path(cls, out_dir: Path, filename: str, fallback: str = "report.txt") -> Path:
        root = out_dir.resolve()
        safe_name = cls._safe_filename(filename, fallback=fallback)
        candidate = (root / safe_name).resolve()
        if not candidate.is_relative_to(root):
            candidate = root / fallback
        return candidate

    @staticmethod
    def _restrict_file_permissions(path: Path) -> None:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def save_lines(self, filename: str, lines: Iterable[str], host: Optional[str] = None) -> Path:
        out_dir = self.config.ensure_output_dir(host)
        target_file = self._resolve_output_path(out_dir, filename, fallback="output.txt")
        unique_lines = list(dict.fromkeys(line.strip() for line in lines if line.strip()))
        with target_file.open("a", encoding="utf-8") as fh:
            for line in unique_lines:
                fh.write(f"{line}\n")
        self._restrict_file_permissions(target_file)
        return target_file

    def save_scan_result(self, result: ScanResult) -> Path:
        host = self.extract_host(result.target)
        out_dir = self.config.ensure_output_dir(host)
        safe_mod = self._safe_filename(result.module_name, fallback="scan")
        report_file = self._resolve_output_path(out_dir, f"{safe_mod}_report.json", fallback="scan_report.json")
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
        self._restrict_file_permissions(report_file)
        self.last_html_path = self.save_html_report(result, host=host)
        return report_file

    def save_html_report(self, result: ScanResult, host: Optional[str] = None) -> Path:
        """Render a clean, self-contained HTML web report with a styled findings table."""
        resolved_host = host or self.extract_host(result.target)
        out_dir = self.config.ensure_output_dir(resolved_host)
        safe_mod = self._safe_filename(result.module_name, fallback="scan")
        html_file = self._resolve_output_path(out_dir, f"{safe_mod}_report.html", fallback="scan_report.html")

        now_local = datetime.now().astimezone()
        tz_label = now_local.strftime("%Z").strip() or f"UTC{now_local.strftime('%z')}"
        generated_at = now_local.strftime(f"%A, %d %B %Y %H:%M:%S {tz_label}")

        crit_high = sum(
            1 for f in result.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)
        )
        med_low_info = len(result.findings) - crit_high
        status_label = "FINDINGS DETECTED" if result.findings else "NO FINDINGS"
        status_class = "status-warn" if result.findings else "status-ok"

        sorted_findings = sorted(
            result.findings,
            key=lambda item: self.SEVERITY_ORDER.get(item.severity, 99),
        )

        if sorted_findings:
            rows_html = "\n".join(
                f"""                <tr>
                    <td><span class="badge sev-{html.escape(f.severity.value.lower())}">{html.escape(f.severity.value)}</span></td>
                    <td class="mono">{html.escape(f.category)}</td>
                    <td class="wrap">{html.escape(f.target)}</td>
                    <td class="wrap">{html.escape(f.detail)}</td>
                    <td class="mono wrap">{html.escape(f.payload or "-")}</td>
                </tr>"""
                for f in sorted_findings
            )
        else:
            rows_html = """                <tr>
                    <td colspan="5" class="empty">No findings recorded for this scan.</td>
                </tr>"""

        errors_block = ""
        if result.errors:
            err_items = "\n".join(
                f"                <li>{html.escape(err)}</li>" for err in result.errors
            )
            errors_block = f"""
        <section class="card errors-card">
            <h2>Notes &amp; Errors ({len(result.errors)})</h2>
            <ul>
{err_items}
            </ul>
        </section>"""

        doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
    <title>XSQLI Report — {html.escape(result.module_name)}</title>
    <style>
        :root {{
            --bg: #0b1120;
            --card: #111827;
            --border: #1f2937;
            --text: #e5e7eb;
            --muted: #9ca3af;
            --accent: #22d3ee;
            --crit: #ef4444;
            --high: #f97316;
            --med: #eab308;
            --low: #38bdf8;
            --info: #64748b;
            --ok: #10b981;
        }}
        * {{ box-sizing: border-box; }}
        body {{
            margin: 0;
            padding: 28px 20px 48px;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.5;
        }}
        .container {{
            max-width: 1140px;
            margin: 0 auto;
        }}
        .header {{
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 16px;
            padding: 22px 24px;
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 12px;
            margin-bottom: 18px;
        }}
        .brand {{
            font-size: 13px;
            font-weight: 700;
            letter-spacing: 0.1em;
            color: var(--accent);
            text-transform: uppercase;
        }}
        h1 {{
            margin: 4px 0 6px;
            font-size: 22px;
            font-weight: 700;
        }}
        .meta {{
            font-size: 13px;
            color: var(--muted);
            word-break: break-all;
        }}
        .status-pill {{
            padding: 6px 14px;
            border-radius: 999px;
            font-size: 12px;
            font-weight: 700;
            letter-spacing: 0.04em;
        }}
        .status-ok {{ background: rgba(16, 185, 129, 0.15); color: var(--ok); border: 1px solid rgba(16, 185, 129, 0.35); }}
        .status-warn {{ background: rgba(34, 211, 238, 0.14); color: var(--accent); border: 1px solid rgba(34, 211, 238, 0.35); }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 14px;
            margin-bottom: 18px;
        }}
        .stat {{
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 16px 18px;
        }}
        .stat-label {{
            font-size: 12px;
            color: var(--muted);
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}
        .stat-val {{
            margin-top: 6px;
            font-size: 26px;
            font-weight: 700;
        }}
        .card {{
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 12px;
            overflow: hidden;
            margin-bottom: 18px;
        }}
        .card h2 {{
            margin: 0;
            padding: 16px 20px;
            font-size: 15px;
            border-bottom: 1px solid var(--border);
            color: var(--text);
        }}
        .table-wrap {{
            overflow-x: auto;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 13.5px;
        }}
        th {{
            text-align: left;
            padding: 12px 16px;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--muted);
            background: rgba(255, 255, 255, 0.02);
            border-bottom: 1px solid var(--border);
        }}
        td {{
            padding: 12px 16px;
            border-bottom: 1px solid var(--border);
            vertical-align: top;
        }}
        tbody tr:hover {{
            background: rgba(34, 211, 238, 0.04);
        }}
        tbody tr:last-child td {{
            border-bottom: none;
        }}
        .mono {{
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 12.5px;
        }}
        .wrap {{
            word-break: break-word;
            max-width: 340px;
        }}
        .badge {{
            display: inline-block;
            padding: 3px 9px;
            border-radius: 6px;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.04em;
        }}
        .sev-critical {{ background: rgba(239, 68, 68, 0.16); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.4); }}
        .sev-high {{ background: rgba(249, 115, 22, 0.16); color: #fdba74; border: 1px solid rgba(249, 115, 22, 0.4); }}
        .sev-medium {{ background: rgba(234, 179, 8, 0.16); color: #fde047; border: 1px solid rgba(234, 179, 8, 0.4); }}
        .sev-low {{ background: rgba(56, 189, 248, 0.16); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.4); }}
        .sev-info {{ background: rgba(100, 116, 139, 0.2); color: #cbd5e1; border: 1px solid rgba(100, 116, 139, 0.4); }}
        .empty {{
            text-align: center;
            color: var(--muted);
            padding: 28px;
        }}
        .errors-card ul {{
            margin: 0;
            padding: 14px 24px 18px 36px;
            color: #fca5a5;
            font-size: 13px;
        }}
        footer {{
            text-align: center;
            font-size: 12px;
            color: var(--muted);
            margin-top: 22px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header class="header">
            <div>
                <div class="brand">XSQLI / XNONAME Security Report</div>
                <h1>Module: {html.escape(result.module_name)}</h1>
                <div class="meta">Target: <strong>{html.escape(result.target)}</strong> &nbsp;|&nbsp; Generated: {html.escape(generated_at)}</div>
            </div>
            <span class="status-pill {status_class}">{status_label}</span>
        </header>

        <section class="stats">
            <div class="stat">
                <div class="stat-label">Total Findings</div>
                <div class="stat-val">{len(result.findings)}</div>
            </div>
            <div class="stat">
                <div class="stat-label">Critical / High</div>
                <div class="stat-val" style="color: var(--high);">{crit_high}</div>
            </div>
            <div class="stat">
                <div class="stat-label">Medium / Low / Info</div>
                <div class="stat-val" style="color: var(--accent);">{med_low_info}</div>
            </div>
            <div class="stat">
                <div class="stat-label">Errors / Notices</div>
                <div class="stat-val" style="color: var(--muted);">{len(result.errors)}</div>
            </div>
        </section>

        <section class="card">
            <h2>Findings Table</h2>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Severity</th>
                            <th>Category</th>
                            <th>Target</th>
                            <th>Detail</th>
                            <th>Payload</th>
                        </tr>
                    </thead>
                    <tbody>
{rows_html}
                    </tbody>
                </table>
            </div>
        </section>
{errors_block}
        <footer>Generated by XSQLI / XNONAME v2.0.0</footer>
    </div>
</body>
</html>
"""
        html_file.write_text(doc, encoding="utf-8")
        self._restrict_file_permissions(html_file)
        return html_file

    def append_finding_line(self, filename: str, finding: Finding) -> Path:
        host = self.extract_host(finding.target)
        line = f"[{finding.severity.value}] {finding.target} | {finding.detail}"
        if finding.payload:
            line += f" | payload={finding.payload}"
        return self.save_lines(filename, [line], host=host)
