"""Configuration management for XNONAME."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional


DEFAULT_USER_AGENTS: List[str] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
]


@dataclass
class AppConfig:
    """Central runtime configuration for all XNONAME modules."""

    timeout: int = 15
    max_columns: int = 50
    order_start: int = 1
    lfi_depth: int = 5
    output_dir: Path = field(default_factory=lambda: Path("output"))
    proxy: Optional[str] = None
    verify_ssl: bool = False
    debug: bool = False
    user_agents: List[str] = field(default_factory=lambda: list(DEFAULT_USER_AGENTS))
    default_headers: Dict[str, str] = field(
        default_factory=lambda: {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Connection": "keep-alive",
        }
    )

    def ensure_output_dir(self, target_host: Optional[str] = None) -> Path:
        """Create and return the output directory (optionally scoped to a host)."""
        base = self.output_dir / target_host if target_host else self.output_dir
        base.mkdir(parents=True, exist_ok=True)
        return base
