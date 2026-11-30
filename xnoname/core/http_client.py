"""Reusable HTTP client wrapper with UA rotation, proxy, and safe defaults."""

from dataclasses import dataclass
import importlib
import random
from typing import Any, Dict, Optional
from urllib.parse import urlparse
import warnings

import requests
from requests.exceptions import RequestException
import urllib3

from xnoname.config import AppConfig, validate_proxy_url


@dataclass
class HttpResponse:
    """Normalized HTTP response returned by HttpClient."""

    url: str
    status_code: int
    text: str
    headers: Dict[str, str]
    elapsed_ms: float
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status_code < 400


class HttpClient:
    """Thread-safe reusable HTTP client built on requests.Session."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self._session = requests.Session()
        if not config.verify_ssl:
            warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
        validated_proxy = validate_proxy_url(config.proxy)
        if validated_proxy:
            self._session.proxies.update({"http": validated_proxy, "https": validated_proxy})

    @staticmethod
    def _validate_http_url(url: str) -> Optional[str]:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
            return "Invalid URL: contains control characters."
        try:
            parsed = urlparse(url)
        except ValueError as exc:
            return f"Invalid URL: {exc}"
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return f"Unsupported or invalid URL scheme for '{url}' (only http/https allowed)."
        return None

    def _build_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = dict(self.config.default_headers)
        headers["User-Agent"] = random.choice(self.config.user_agents)
        if extra:
            headers.update(extra)
        return headers

    @staticmethod
    def _detect_encoding(raw: bytes, declared_encoding: Optional[str]) -> str:
        if declared_encoding:
            return declared_encoding
        try:
            charset_normalizer = importlib.import_module("charset_normalizer")
            best = charset_normalizer.from_bytes(raw[:65536]).best()
            if best and best.encoding:
                return str(best.encoding)
        except Exception:
            pass
        try:
            chardet = importlib.import_module("chardet")
            detected = chardet.detect(raw[:65536]).get("encoding")
            if detected:
                return str(detected)
        except Exception:
            pass
        return "utf-8"

    def _read_bounded_text(self, resp: requests.Response) -> str:
        limit = max(1024, self.config.max_response_bytes)
        declared_encoding = resp.encoding
        chunks = []
        total = 0
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                continue
            remaining = limit - total
            if remaining <= 0:
                break
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        encoding = self._detect_encoding(raw, declared_encoding)
        try:
            return raw.decode(encoding, errors="replace")
        except LookupError:
            return raw.decode("utf-8", errors="replace")

    def request(
        self,
        method: str,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        data: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
    ) -> HttpResponse:
        """Perform an HTTP request and return a normalized HttpResponse."""
        url_err = self._validate_http_url(url)
        if url_err:
            return HttpResponse(
                url=url,
                status_code=0,
                text="",
                headers={},
                elapsed_ms=0.0,
                error=url_err,
            )
        try:
            with self._session.request(
                method=method.upper(),
                url=url,
                params=params,
                data=data,
                headers=self._build_headers(headers),
                timeout=self.config.timeout,
                verify=self.config.verify_ssl,
                allow_redirects=allow_redirects,
                stream=True,
            ) as resp:
                final_url = str(resp.url)
                final_err = self._validate_http_url(final_url)
                if final_err:
                    return HttpResponse(
                        url=final_url,
                        status_code=0,
                        text="",
                        headers={},
                        elapsed_ms=0.0,
                        error=final_err,
                    )
                text = self._read_bounded_text(resp)
                return HttpResponse(
                    url=final_url,
                    status_code=resp.status_code,
                    text=text,
                    headers=dict(resp.headers),
                    elapsed_ms=round(resp.elapsed.total_seconds() * 1000, 2),
                )
        except RequestException as exc:
            return HttpResponse(
                url=url,
                status_code=0,
                text="",
                headers={},
                elapsed_ms=0.0,
                error=str(exc),
            )

    def get(self, url: str, **kwargs: Any) -> HttpResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, data: Optional[Any] = None, **kwargs: Any) -> HttpResponse:
        return self.request("POST", url, data=data, **kwargs)
