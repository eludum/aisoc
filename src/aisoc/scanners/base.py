"""Scanner contract.

A scanner runs on a schedule and returns:

* ``findings`` — the complete set of problems it currently sees. Findings from a previous
  run of the same scanner that are absent now are marked resolved, so a scanner must only
  return a partial set if it sets ``complete=False`` (e.g. after a partial failure).
* ``alerts`` — point-in-time events worth paging on *now* (a new cluster-admin binding,
  a port that just opened, a login from an unknown address). They go through the same
  correlation and policy pipeline as webhook alerts.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ..ingest import RawAlert

if TYPE_CHECKING:
    from ..config import Settings
    from ..db import Database
    from ..sources import Kubernetes, Loki, Prometheus


@dataclass
class FindingData:
    key: str
    title: str
    severity: str  # critical | high | medium | low | info
    category: str = "security"
    resource: str = ""
    description: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation_hint: str = ""
    target_repo: str = ""

    def __post_init__(self) -> None:
        if len(self.key) > 290:
            self.key = self.key[:250] + "#" + hashlib.sha256(self.key.encode()).hexdigest()[:16]


@dataclass
class ScanResult:
    findings: list[FindingData] = field(default_factory=list)
    alerts: list[RawAlert] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    complete: bool = True


@dataclass
class ScanContext:
    settings: Settings
    db: Database
    kube: Kubernetes
    prom: Prometheus
    loki: Loki
    options: dict[str, Any]

    def state(self, scanner: str, name: str) -> str | None:
        return self.db.get_kv(f"scanner:{scanner}:{name}")

    def set_state(self, scanner: str, name: str, value: str) -> None:
        self.db.set_kv(f"scanner:{scanner}:{name}", value)


class Scanner:
    name: str = "base"
    description: str = ""
    default_interval_minutes: int = 360

    def scan(self, ctx: ScanContext) -> ScanResult:  # pragma: no cover - interface
        raise NotImplementedError


def security_alert(scanner: str, name: str, summary: str, severity: str = "critical",
                   **labels: Any) -> RawAlert:
    return RawAlert(source=f"scanner:{scanner}", name=name, status="firing",
                    severity=severity, summary=summary, labels=labels, category="security")
