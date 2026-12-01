"""Webhook adapters. Each one turns a vendor payload into a list of `RawAlert`s."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass
class RawAlert:
    source: str
    name: str
    status: str  # firing | resolved
    severity: str = ""
    summary: str = ""
    labels: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    fingerprint: str = ""
    category: str = "general"

    def __post_init__(self) -> None:
        self.labels = {str(k): str(v) for k, v in (self.labels or {}).items()}
        if not self.fingerprint:
            ident = json.dumps({"n": self.name, "l": self.labels}, sort_keys=True)
            self.fingerprint = hashlib.sha256(ident.encode()).hexdigest()[:32]


def parse_time(value: Any) -> datetime | None:
    """Parse RFC3339 timestamps (Alertmanager, Falco). Zero time means 'not set'."""
    if not value or not isinstance(value, str) or value.startswith("0001-01-01"):
        return None
    v = value.strip().replace("Z", "+00:00")
    # Python accepts at most 6 fractional digits; Go emits up to 9.
    if "." in v:
        head, _, tail = v.partition(".")
        frac = ""
        rest = ""
        for i, ch in enumerate(tail):
            if not ch.isdigit():
                rest = tail[i:]
                break
            frac += ch
        v = f"{head}.{frac[:6]}{rest}" if frac else f"{head}{rest}"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
