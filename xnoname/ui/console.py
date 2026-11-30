"""Rich-based console renderer for XNONAME (distinct modern dashboard UI)."""

from datetime import datetime
import sys
from typing import Iterable, List, Optional, Sequence, Tuple

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from xnoname import __version__
from xnoname.config import AppConfig, mask_proxy_url
from xnoname.core.base import Finding, ScanResult
from xnoname.ui.theme import XNONAME_THEME

XSQLI_BANNER = r"""
 __  ______  ___  _     ___
 \ \/ / ___|/ _ \| |   |_ _|
  \  /\___ \ | | | |    | |
  /  \ ___) | |_| | |___ | |
 /_/\_\____/ \__\_\_____|___|
""".strip("\n")


class XConsole:
    """Reusable presentation layer decoupled from scanning/module logic."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.console = Console(theme=XNONAME_THEME)

    def clear(self) -> None:
        if self.console.is_terminal:
            sys.stdout.write("\033[3J\033[H\033[2J")
            sys.stdout.flush()
        else:
            self.console.clear()

    @staticmethod
    def _format_local_datetime() -> str:
        """Return realtime day, date, month, year, time, and terminal local timezone."""
        now = datetime.now().astimezone()
        tz_name = now.strftime("%Z").strip()
        tz_offset = now.strftime("%z")
        tz_display = f"{tz_name} (UTC{tz_offset})" if tz_name else f"UTC{tz_offset}"
        return now.strftime(f"%A, %d %B %Y | %H:%M:%S {tz_display}")

    def render_header(self) -> None:
        title = Text.assemble(
            ("XSQLI", "brand"),
            (" / XNONAME", "muted"),
            ("  v" + __version__, "muted"),
            ("  |  ", "muted"),
            ("Modular OOP Web Security Suite", "info"),
        )
        realtime_str = escape(self._format_local_datetime())
        banner_text = Text(XSQLI_BANNER, style="brand")
        masked_proxy = escape(mask_proxy_url(self.config.proxy))
        safe_output_dir = escape(str(self.config.output_dir))
        meta = (
            f"\n[muted]Time:[/muted] [accent]{realtime_str}[/accent]\n"
            f"[muted]Timeout:[/muted] [key]{self.config.timeout}s[/key]   "
            f"[muted]Max Cols:[/muted] [key]{self.config.max_columns}[/key]   "
            f"[muted]Proxy:[/muted] [key]{masked_proxy}[/key]   "
            f"[muted]Output:[/muted] [key]{safe_output_dir}[/key]"
        )
        body = Text.assemble(banner_text, "\n", Text.from_markup(meta))
        panel = Panel(
            body,
            title=title,
            title_align="left",
            border_style="bright_cyan",
            box=box.ROUNDED,
            padding=(0, 2),
        )
        self.console.print(panel)
        self.console.print()

    def render_menu(self, sections: Sequence[Tuple[str, List[Tuple[str, str, str]]]]) -> None:
        """Render a categorized multi-column command grid."""
        grid = Table(
            box=box.SIMPLE_HEAVY,
            border_style="dim cyan",
            header_style="brand",
            show_lines=False,
            expand=True,
        )
        grid.add_column("ID", style="accent", width=6, justify="center")
        grid.add_column("Category", style="info", width=16)
        grid.add_column("Module", style="key")
        grid.add_column("Capability", style="muted")

        for category, items in sections:
            for item_id, name, desc in items:
                grid.add_row(f"[{item_id}]", category, name, desc)

        self.console.print(Panel(grid, title="[brand]Command Matrix[/brand]", border_style="cyan", box=box.ROUNDED))

    def info(self, message: str) -> None:
        self.console.print(f"[info][*][/info] {escape(str(message))}")

    def success(self, message: str) -> None:
        self.console.print(f"[success][+][/success] {escape(str(message))}")

    def warning(self, message: str) -> None:
        self.console.print(f"[warning][!][/warning] {escape(str(message))}")

    def error(self, message: str) -> None:
        self.console.print(f"[error][-][/error] {escape(str(message))}")

    def ask(self, prompt_text: str, default: Optional[str] = None) -> str:
        safe_prompt = escape(prompt_text)
        if default is not None:
            return Prompt.ask(f"[accent]>[/accent] {safe_prompt}", default=default, console=self.console)
        return Prompt.ask(f"[accent]>[/accent] {safe_prompt}", console=self.console)

    def confirm(self, prompt_text: str, default: bool = False) -> bool:
        return Confirm.ask(f"[accent]?[/accent] {escape(prompt_text)}", default=default, console=self.console)

    def status(self, message: str):
        return self.console.status(f"[info]{escape(message)}[/info]", spinner="dots")

    def render_result(self, result: ScanResult) -> None:
        """Display a structured findings table for a ScanResult."""
        self.console.print()
        if not result.findings:
            self.warning(f"No findings recorded for {result.target} ({result.module_name}).")
        else:
            table = Table(
                title=f"Results: {result.module_name} -> {result.target}",
                box=box.ROUNDED,
                border_style="green" if result.success else "yellow",
                expand=True,
            )
            table.add_column("Severity", style="accent", width=10)
            table.add_column("Category", style="info", width=18)
            table.add_column("Target", style="key", overflow="fold")
            table.add_column("Detail", style="white", overflow="fold")

            for finding in result.findings:
                table.add_row(
                    finding.severity.value,
                    finding.category,
                    finding.target,
                    finding.detail,
                )
            self.console.print(table)

        if result.errors:
            self.console.print()
            for err in result.errors:
                self.error(err)

    def render_kv_table(self, title: str, rows: Iterable[Tuple[str, str]]) -> None:
        table = Table(title=title, box=box.ROUNDED, border_style="cyan", expand=True)
        table.add_column("Key", style="info", width=22)
        table.add_column("Value", style="key", overflow="fold")
        for k, v in rows:
            table.add_row(k, v)
        self.console.print(table)
