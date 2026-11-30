"""Core infrastructure package for XNONAME."""

from .base import BaseModule, Finding, ScanResult, Severity
from .http_client import HttpClient, HttpResponse
from .payloads import PayloadRegistry, TamperProfile
from .reporter import ResultReporter
from .smart import classify_input, detect_hash_algo, extract_form_fields, normalize_url

__all__ = [
    "BaseModule",
    "Finding",
    "HttpClient",
    "HttpResponse",
    "PayloadRegistry",
    "ResultReporter",
    "ScanResult",
    "Severity",
    "TamperProfile",
    "classify_input",
    "detect_hash_algo",
    "extract_form_fields",
    "normalize_url",
]
