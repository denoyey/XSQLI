"""Abstract base classes and shared data models."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from xnoname.config import AppConfig


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class Finding:
    """Represents a single discovered security observation or artifact."""

    category: str
    target: str
    detail: str
    severity: Severity = Severity.INFO
    payload: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    """Aggregated outcome produced by a module execution."""

    module_name: str
    target: str
    success: bool = False
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)
        self.success = True


class BaseModule(ABC):
    """Contract that every XNONAME feature module must implement."""

    name: str = "base"
    description: str = "Base module"

    def __init__(self, config: AppConfig, http_client: Any, reporter: Any, ui: Any) -> None:
        self.config = config
        self.http = http_client
        self.reporter = reporter
        self.ui = ui

    @abstractmethod
    def run(self, **kwargs: Any) -> ScanResult:
        """Execute the module with module-specific keyword arguments."""
