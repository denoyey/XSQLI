"""Configuration management for XNONAME."""

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Dict, List, Optional
from urllib.parse import urlparse, urlunparse


ALLOWED_PROXY_SCHEMES = ("http", "https", "socks4", "socks4a", "socks5", "socks5h")


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_proxy_url(proxy: Optional[str]) -> Optional[str]:
    """Validate proxy URL scheme and host; return cleaned URL or raise ValueError."""
    if not proxy:
        return None
    cleaned = proxy.strip()
    if not cleaned:
        return None
    if _has_control_chars(cleaned):
        raise ValueError("Proxy URL contains invalid control characters.")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ALLOWED_PROXY_SCHEMES or not parsed.netloc:
        raise ValueError(
            f"Unsupported or invalid proxy URL '{cleaned}'. Allowed schemes: {', '.join(ALLOWED_PROXY_SCHEMES)}"
        )
    return cleaned


def mask_proxy_url(proxy: Optional[str]) -> str:
    """Return a display-safe proxy string with any embedded credentials masked."""
    if not proxy:
        return "direct"
    try:
        parsed = urlparse(proxy)
        if parsed.username or parsed.password:
            host_port = parsed.hostname or ""
            if parsed.port:
                host_port = f"{host_port}:{parsed.port}"
            masked_netloc = f"***:***@{host_port}" if host_port else "***:***"
            return urlunparse(parsed._replace(netloc=masked_netloc))
    except ValueError:
        return "***"
    return proxy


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
    verify_ssl: bool = True
    max_response_bytes: int = 5 * 1024 * 1024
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
        """Create and return the output directory (optionally scoped to a sanitized host)."""
        root = self.output_dir.resolve()
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not target_host:
            return root
        safe_host = re.sub(r"[^a-zA-Z0-9._-]+", "_", target_host).strip("._-")[:64] or "unknown_host"
        scoped = (root / safe_host).resolve()
        if not scoped.is_relative_to(root):
            scoped = root / "unknown_host"
        scoped.mkdir(parents=True, exist_ok=True, mode=0o700)
        return scoped
