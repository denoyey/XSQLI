"""Smart input classification and auto-detection helpers for XNONAME."""

import ipaddress
from pathlib import Path
import re
from typing import Optional, Tuple
from urllib.parse import urlparse


DORK_OPERATORS_RE = re.compile(
    r"\b(?:inurl|allinurl|intitle|allintitle|intext|site|filetype|ext|inanchor):",
    re.IGNORECASE,
)

HASH_PATTERNS: Tuple[Tuple[str, Optional[str], re.Pattern[str]], ...] = (
    ("MD5", "md5", re.compile(r"^[a-fA-F0-9]{32}$")),
    ("SHA-1", "sha1", re.compile(r"^[a-fA-F0-9]{40}$")),
    ("MySQL 4.1+", None, re.compile(r"^\*[a-fA-F0-9]{40}$")),
    ("SHA-256", "sha256", re.compile(r"^[a-fA-F0-9]{64}$")),
    ("SHA-512", "sha512", re.compile(r"^[a-fA-F0-9]{128}$")),
    ("bcrypt", None, re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$")),
    ("MD5-Crypt", None, re.compile(r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$")),
    ("SHA-512-Crypt", None, re.compile(r"^\$6\$.+")),
)

DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}(?::\d{1,5})?(?:/.*)?$"
)

LOGIN_HINT_RE = re.compile(r"/(?:login|signin|sign-in|auth|wp-login|admin(?:/login)?)(?:\b|\.|$)", re.IGNORECASE)
INPUT_TAG_RE = re.compile(r"<input\b([^>]+)>", re.IGNORECASE)
ATTR_NAME_RE = re.compile(r"""\bname\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
ATTR_TYPE_RE = re.compile(r"""\btype\s*=\s*["']([^"']+)["']""", re.IGNORECASE)


def normalize_url(raw: str, default_scheme: str = "http") -> str:
    """Ensure a URL has an HTTP/HTTPS scheme."""
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if cleaned.startswith(("http://", "https://")):
        return cleaned
    return f"{default_scheme}://{cleaned.lstrip('/')}"


def detect_hash_algo(digest: str) -> Optional[str]:
    """Infer crackable hash algorithm name ('md5', 'sha1', 'sha256', 'sha512') if unambiguous."""
    cleaned = digest.strip()
    for _, algo, pattern in HASH_PATTERNS:
        if pattern.match(cleaned):
            return algo
    return None


def is_hash_like(value: str) -> bool:
    cleaned = value.strip()
    return any(pattern.match(cleaned) for _, _, pattern in HASH_PATTERNS)


def extract_form_fields(html: str) -> Tuple[Optional[str], Optional[str]]:
    """Auto-detect likely username and password <input> field names from HTML."""
    user_field: Optional[str] = None
    pass_field: Optional[str] = None

    for attrs in INPUT_TAG_RE.findall(html or ""):
        name_m = ATTR_NAME_RE.search(attrs)
        if not name_m:
            continue
        field_name = name_m.group(1).strip()
        type_m = ATTR_TYPE_RE.search(attrs)
        field_type = type_m.group(1).strip().lower() if type_m else "text"

        if field_type == "password" and not pass_field:
            pass_field = field_name
        elif field_type in ("text", "email") and not user_field:
            if any(k in field_name.lower() for k in ("user", "email", "mail", "login", "name", "id", "uid")):
                user_field = field_name
            elif user_field is None:
                user_field = field_name

    return user_field, pass_field


def classify_input(raw: str) -> Tuple[str, str]:
    """Classify arbitrary user input into a semantic target type and normalized value."""
    cleaned = raw.strip()
    if not cleaned:
        return "empty", ""

    try:
        if Path(cleaned).is_file():
            return "file", cleaned
    except OSError:
        pass

    if DORK_OPERATORS_RE.search(cleaned):
        return "dork", cleaned

    if is_hash_like(cleaned):
        return "hash", cleaned

    if cleaned.startswith(("http://", "https://")):
        parsed = urlparse(cleaned)
        if parsed.query and "=" in parsed.query:
            return "sqli_url", cleaned
        if LOGIN_HINT_RE.search(parsed.path or ""):
            return "login_url", cleaned
        return "web_url", cleaned

    if "?" in cleaned and "=" in cleaned and " " not in cleaned:
        return "sqli_url", normalize_url(cleaned)

    host_part = cleaned.split("/")[0].split(":")[0]
    try:
        ipaddress.ip_address(host_part)
        return "ip", host_part
    except ValueError:
        pass

    if DOMAIN_RE.match(cleaned) and " " not in cleaned:
        if LOGIN_HINT_RE.search(cleaned):
            return "login_url", normalize_url(cleaned)
        if "/" in cleaned:
            return "web_url", normalize_url(cleaned)
        return "domain", host_part

    return "text", cleaned
