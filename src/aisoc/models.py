"""Persistent data model.

Two kinds of problems flow through aisoc:

* **Alerts → Incidents.** Something is happening *now* (a pod crash-loops, an endpoint is
  down, someone logged in from a new address). Alerts arrive from Alertmanager, Falco and
  other webhooks; related alerts are grouped into one Incident.
* **Findings.** Something is *wrong but quiet* (a critical CVE in a running image, a
  privileged pod, a weak DMARC policy). Scanners produce findings on a schedule; a finding
  stays open until a later scan no longer sees it.

Both can be analysed by the LLM and handed to the remediation worker, which proposes a fix
as a pull request. Nothing is ever applied without a human merging that PR.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSON, list[Any]: JSON}


class TZDateTime(TypeDecorator):
    """DateTime that is always stored as UTC and always comes back timezone-aware.

    SQLite has no timezone support and silently drops tzinfo; comparing a naive value
    read back from SQLite with an aware `utcnow()` would raise.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):  # type: ignore[override]
        if value is not None:
            if value.tzinfo is None:
                value = value.replace(tzinfo=UTC)
            value = value.astimezone(UTC)
        return value

    def process_result_value(self, value, dialect):  # type: ignore[override]
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    # open | acknowledged | resolved
    criticality: Mapped[str] = mapped_column(String(2), default="P3")
    category: Mapped[str] = mapped_column(String(40), default="general")
    entities: Mapped[list[Any]] = mapped_column(JSON, default=list)  # ["node=a", "app=b"]
    is_storm: Mapped[int] = mapped_column(Integer, default=0)
    opened_at: Mapped[datetime] = mapped_column(TZDateTime(), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(TZDateTime(), default=utcnow, index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    all_resolved_since: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    # Highest criticality we already notified for; escalation re-notifies.
    notified_criticality: Mapped[str | None] = mapped_column(String(2), nullable=True)
    last_notified_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    # Alert ids already included in a notification (for "new alerts joined" updates).
    notified_alert_ids: Mapped[list[Any]] = mapped_column(JSON, default=list)
    analysis: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    analysis_status: Mapped[str] = mapped_column(String(20), default="pending")
    # pending | running | done | skipped | failed

    alerts: Mapped[list[Alert]] = relationship(back_populates="incident", order_by="Alert.id")

    @property
    def firing_count(self) -> int:
        return sum(1 for a in self.alerts if a.status == "firing")


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (UniqueConstraint("source", "fingerprint", name="uq_alert_fp"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(String(40))
    fingerprint: Mapped[str] = mapped_column(String(128))
    name: Mapped[str] = mapped_column(String(200), index=True)
    status: Mapped[str] = mapped_column(String(20), default="firing")  # firing | resolved
    severity: Mapped[str] = mapped_column(String(20), default="")
    criticality: Mapped[str] = mapped_column(String(2), default="P3")
    category: Mapped[str] = mapped_column(String(40), default="general")
    summary: Mapped[str] = mapped_column(Text, default="")
    labels: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    annotations: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    starts_at: Mapped[datetime] = mapped_column(TZDateTime(), default=utcnow)
    ends_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    last_seen: Mapped[datetime] = mapped_column(TZDateTime(), default=utcnow)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True)

    incident: Mapped[Incident | None] = relationship(back_populates="alerts")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Stable identity: the same problem on the same resource always gets the same key, so
    # repeated scans update one row instead of piling up duplicates.
    key: Mapped[str] = mapped_column(String(300), unique=True)
    scanner: Mapped[str] = mapped_column(String(60), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10), default="medium", index=True)
    category: Mapped[str] = mapped_column(String(40), default="security")
    resource: Mapped[str] = mapped_column(String(300), default="")
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    remediation_hint: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    # open | queued | pr_open | resolved | accepted (risk accepted / won't fix)
    target_repo: Mapped[str] = mapped_column(String(100), default="")
    pr_url: Mapped[str] = mapped_column(String(300), default="")
    first_seen: Mapped[datetime] = mapped_column(TZDateTime(), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(TZDateTime(), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    notified: Mapped[int] = mapped_column(Integer, default=0)


class Remediation(Base):
    __tablename__ = "remediations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_type: Mapped[str] = mapped_column(String(10))  # incident | finding
    subject_id: Mapped[int] = mapped_column(Integer, index=True)
    repo: Mapped[str] = mapped_column(String(100), default="")
    branch: Mapped[str] = mapped_column(String(200), default="")
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    # queued | running | pr_opened | no_change | failed | skipped
    pr_url: Mapped[str] = mapped_column(String(300), default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    log: Mapped[str] = mapped_column(Text, default="")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(TZDateTime(), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)


class Notification(Base):
    __tablename__ = "notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel: Mapped[str] = mapped_column(String(20))
    subject: Mapped[str] = mapped_column(String(300))
    priority: Mapped[int] = mapped_column(Integer, default=3)
    incident_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    finding_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ok: Mapped[int] = mapped_column(Integer, default=1)
    error: Mapped[str] = mapped_column(Text, default="")
    sent_at: Mapped[datetime] = mapped_column(TZDateTime(), default=utcnow, index=True)


class KV(Base):
    """Small key/value table for scheduler bookkeeping (last scan time, last watchdog ...)."""

    __tablename__ = "kv"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(TZDateTime(), default=utcnow, onupdate=utcnow)
