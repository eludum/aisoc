"""Alert → incident correlation.

Rules, in order:

1. **Dedupe.** An alert is identified by ``(source, fingerprint)``. A repeat updates the
   existing row (occurrence count, last_seen, status) instead of creating a new one.
2. **Sticky.** An alert that already belongs to an incident stays there, even after it
   resolves and fires again — as long as that incident is not closed.
3. **Storm.** If more than ``storm_threshold`` *distinct* alerts start within
   ``storm_window_seconds``, they all go into a single "alert storm" incident. A node or
   network outage produces dozens of alerts that share no labels; this keeps it to one page.
4. **Entities.** Otherwise the alert joins the most recently active open incident that
   shares any entity (``node=…``, ``namespace=…``, ``app=…`` …) and was active within
   ``window_minutes``.
5. Otherwise a new incident is opened.

An incident resolves once all its alerts have been resolved for ``resolve_grace_minutes``.
Point-in-time sources (Falco, CrowdSec, scanner alerts such as drift) never send
"resolved"; their alerts auto-resolve after the same grace period of silence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import CorrelationConfig
from .ingest import RawAlert
from .models import Alert, Incident, utcnow
from .policy import CRIT_ORDER, Policy, more_critical

POINT_IN_TIME_SOURCES = {"falco", "crowdsec"}


@dataclass
class IngestResult:
    accepted: int = 0
    ignored: int = 0
    touched_incidents: set[int] = field(default_factory=set)
    new_incidents: set[int] = field(default_factory=set)


def entities_for(labels: dict, entity_labels: list[str]) -> list[str]:
    ents = []
    for key in entity_labels:
        v = labels.get(key)
        if v:
            ents.append(f"{key}={v}")
    # `instance` is usually host:port; the host part is the useful entity.
    inst = labels.get("instance")
    if inst and "host" in entity_labels:
        host = inst.split("://")[-1].split("/")[0].rsplit(":", 1)[0]
        if host:
            ents.append(f"host={host}")
    return sorted(set(ents))


def _title_for(alert: Alert) -> str:
    bits = [alert.name]
    for k in ("namespace", "app", "node", "pod", "service"):
        if alert.labels.get(k):
            bits.append(f"{k}={alert.labels[k]}")
            break
    return " · ".join(bits)[:300]


class Correlator:
    def __init__(self, cfg: CorrelationConfig, policy: Policy) -> None:
        self.cfg = cfg
        self.policy = policy

    # ------------------------------------------------------------------ ingest
    def ingest(self, s: Session, raws: list[RawAlert], now: datetime | None = None) -> IngestResult:
        now = now or utcnow()
        res = IngestResult()
        for raw in raws:
            verdict = self.policy.classify(source=raw.source, name=raw.name,
                                           severity=raw.severity, labels=raw.labels,
                                           category=raw.category)
            if verdict.ignore:
                res.ignored += 1
                continue
            res.accepted += 1
            alert = s.scalar(select(Alert).where(Alert.source == raw.source,
                                                 Alert.fingerprint == raw.fingerprint))
            is_new = alert is None
            if alert is None:
                alert = Alert(source=raw.source, fingerprint=raw.fingerprint, name=raw.name,
                              starts_at=raw.starts_at or now, occurrences=0)
                s.add(alert)
            was_firing = (not is_new) and alert.status == "firing"
            alert.status = raw.status
            alert.severity = raw.severity
            alert.summary = raw.summary or alert.summary
            alert.labels = raw.labels
            alert.annotations = raw.annotations
            alert.criticality = verdict.criticality
            alert.category = verdict.category
            alert.last_seen = now
            if raw.status == "firing":
                alert.ends_at = None
                if not was_firing:
                    alert.occurrences += 1
                    if not is_new:
                        alert.starts_at = raw.starts_at or now
            else:
                alert.ends_at = raw.ends_at or now
            s.flush()

            if raw.status == "resolved" and alert.incident_id is None:
                continue  # resolved alert we never saw firing: nothing to do
            incident, created = self._place(s, alert, now)
            if incident is None:
                continue
            res.touched_incidents.add(incident.id)
            if created:
                res.new_incidents.add(incident.id)
        s.flush()
        for iid in res.touched_incidents:
            self.refresh_incident(s, s.get(Incident, iid), now)
        s.flush()
        return res

    # --------------------------------------------------------------- placement
    def _place(self, s: Session, alert: Alert, now: datetime) -> tuple[Incident | None, bool]:
        if alert.incident_id is not None:
            inc = s.get(Incident, alert.incident_id)
            if inc is not None and inc.status != "resolved":
                return inc, False
            if alert.status != "firing":
                return None, False
            alert.incident_id = None  # old incident closed; a new firing starts fresh

        storm = self._storm_incident(s, alert, now)
        if storm is not None:
            alert.incident_id = storm.id
            return storm, False

        ents = entities_for(alert.labels, self.cfg.entity_labels)
        alert_ents = set(ents)
        window_start = now - timedelta(minutes=self.cfg.window_minutes)
        candidates = s.scalars(
            select(Incident)
            .where(Incident.status != "resolved", Incident.updated_at >= window_start)
            .order_by(Incident.updated_at.desc())
        ).all()
        for inc in candidates:
            # Security events only merge with other security events: a crash-looping pod
            # must never hide an intrusion signal on the same namespace.
            if (inc.category == "security") != (alert.category == "security"):
                continue
            if alert_ents & set(inc.entities or []):
                alert.incident_id = inc.id
                inc.entities = sorted(set(inc.entities or []) | alert_ents)
                return inc, False

        inc = Incident(title=_title_for(alert), criticality=alert.criticality,
                       category=alert.category, entities=ents, opened_at=now, updated_at=now)
        s.add(inc)
        s.flush()
        alert.incident_id = inc.id
        return inc, True

    def _storm_incident(self, s: Session, alert: Alert, now: datetime) -> Incident | None:
        if alert.category == "security":
            return None
        since = now - timedelta(seconds=self.cfg.storm_window_seconds)
        existing = s.scalar(select(Incident).where(Incident.is_storm == 1,
                                                   Incident.status != "resolved"))
        if existing is not None and existing.updated_at >= since - timedelta(minutes=10):
            return existing
        recent = s.scalars(select(Alert).where(Alert.starts_at >= since,
                                               Alert.status == "firing",
                                               Alert.category != "security")).all()
        if len({a.fingerprint for a in recent}) <= self.cfg.storm_threshold:
            return None
        inc = Incident(title=f"Alert storm: {len(recent)} alerts in "
                             f"{self.cfg.storm_window_seconds}s",
                       criticality="P2", category="availability", is_storm=1,
                       entities=[], opened_at=now, updated_at=now)
        s.add(inc)
        s.flush()
        # Pull the storm's alerts (and empty out the small incidents they opened).
        moved_from: set[int] = set()
        for a in recent:
            if a.incident_id and a.incident_id != inc.id:
                moved_from.add(a.incident_id)
            a.incident_id = inc.id
        s.flush()
        for iid in moved_from:
            old = s.get(Incident, iid)
            if old is not None and not old.alerts:
                old.status = "resolved"
                old.resolved_at = now
                old.title = f"{old.title} (merged into storm #{inc.id})"
        return inc

    # ------------------------------------------------------------------ refresh
    def refresh_incident(self, s: Session, inc: Incident | None, now: datetime) -> None:
        if inc is None:
            return
        s.refresh(inc)
        alerts = inc.alerts
        if not alerts:
            return
        crit = None
        for a in alerts:
            if a.status == "firing":
                crit = more_critical(crit, a.criticality)
        # Criticality only escalates while the incident is open: a P1 that is now quiet
        # is still a P1 incident until it is resolved.
        if crit and CRIT_ORDER[crit] < CRIT_ORDER.get(inc.criticality, 9):
            inc.criticality = crit
        if any(a.category == "security" for a in alerts):
            inc.category = "security"
        inc.updated_at = now
        if inc.status == "resolved":
            return
        if any(a.status == "firing" for a in alerts):
            inc.all_resolved_since = None
        elif inc.all_resolved_since is None:
            inc.all_resolved_since = now

    def sweep(self, s: Session, now: datetime | None = None) -> list[int]:
        """Periodic housekeeping. Returns ids of incidents that resolved in this sweep."""
        now = now or utcnow()
        grace = timedelta(minutes=self.cfg.resolve_grace_minutes)
        # Point-in-time alerts expire after a quiet grace period.
        stale = s.scalars(select(Alert).where(
            Alert.status == "firing",
            Alert.source.in_(POINT_IN_TIME_SOURCES) | Alert.source.like("scanner:%"),
            Alert.last_seen < now - grace)).all()
        touched = set()
        for a in stale:
            a.status = "resolved"
            a.ends_at = now
            if a.incident_id:
                touched.add(a.incident_id)
        s.flush()
        for iid in touched:
            self.refresh_incident(s, s.get(Incident, iid), now)
        resolved = []
        for inc in s.scalars(select(Incident).where(Incident.status != "resolved",
                                                    Incident.all_resolved_since.is_not(None))):
            if inc.all_resolved_since <= now - grace:
                inc.status = "resolved"
                inc.resolved_at = now
                resolved.append(inc.id)
        s.flush()
        return resolved
