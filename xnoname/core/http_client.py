"""Reusable HTTP client wrapper with UA rotation, proxy, and safe defaults."""

from dataclasses import dataclass
import random
from typing import Any, Dict, Optional
import warnings

import requests
from requests.exceptions import RequestException
import urllib3

from xnoname.config import AppConfig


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
        if config.proxy:
            self._session.proxies.update({"http": config.proxy, "https": config.proxy})

    def _build_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = dict(self.config.default_headers)
        headers["User-Agent"] = random.choice(self.config.user_agents)
        if extra:
            headers.update(extra)
        return headers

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
        try:
            resp = self._session.request(
                method=method.upper(),
                url=url,
                params=params,
                data=data,
                headers=self._build_headers(headers),
                timeout=self.config.timeout,
                verify=self.config.verify_ssl,
                allow_redirects=allow_redirects,
            )
            return HttpResponse(
                url=str(resp.url),
                status_code=resp.status_code,
                text=resp.text,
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
