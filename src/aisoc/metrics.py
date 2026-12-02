"""Prometheus metrics exposed at /metrics, so aisoc can be monitored by the stack it watches."""

from prometheus_client import Counter, Gauge

ALERTS_INGESTED = Counter("aisoc_alerts_ingested_total", "Alerts accepted by ingest")
OPEN_INCIDENTS = Gauge("aisoc_open_incidents", "Incidents not yet resolved")
OPEN_FINDINGS = Gauge("aisoc_open_findings", "Findings open, queued or with a PR open")
SCANS = Counter("aisoc_scans_total", "Scanner runs", ["scanner", "result"])
ANALYSES = Counter("aisoc_analyses_total", "Completed LLM incident analyses")
REMEDIATIONS = Counter("aisoc_remediations_total", "Remediation jobs by outcome", ["status"])
NOTIFICATIONS = Counter("aisoc_notifications_total", "Notifications by channel and result",
                        ["channel", "result"])
RESPONDER_LAUNCHES = Counter("aisoc_responder_launches_total", "Break-glass responder launches")


# --------------------------------------------------------------------------- state
# Gauges computed from the database on every scrape, so Grafana can show what is open,
# what is in progress and what got done — per priority — without a database datasource.

SEVERITY_RANK = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}
FINDING_DONE_STATUSES = ("resolved", "accepted")
FINDING_RECENT_DAYS = 30
INCIDENT_RECENT_DAYS = 7
MAX_ROWS = 500


class StateCollector:
    """prometheus_client custom collector over the aisoc database.

    * ``aisoc_findings`` / ``aisoc_incidents`` / ``aisoc_remediation_jobs``: counts by state.
    * ``aisoc_finding_info`` / ``aisoc_incident_info``: one series per open (or recently
      closed) item, value = when it was first seen, so a table panel can list them.
    * ``aisoc_scanner_last_run_timestamp_seconds``: freshness per scanner.
    """

    def __init__(self, db) -> None:  # noqa: ANN001 - avoid importing db at module load
        self.db = db

    def describe(self):  # noqa: ANN201 - no up-front description: collected lazily
        return []

    def collect(self):  # noqa: ANN201
        from datetime import timedelta

        from prometheus_client.core import GaugeMetricFamily
        from sqlalchemy import func, or_, select

        from .models import Finding, Incident, Remediation, utcnow

        now = utcnow()
        findings = GaugeMetricFamily("aisoc_findings", "Findings by state",
                                     labels=["status", "severity", "scanner", "category"])
        incidents = GaugeMetricFamily("aisoc_incidents", "Incidents by state",
                                      labels=["status", "criticality", "category"])
        jobs = GaugeMetricFamily("aisoc_remediation_jobs", "Remediation jobs by status",
                                 labels=["status"])
        finfo = GaugeMetricFamily(
            "aisoc_finding_info",
            "Open and recently closed findings (value: first seen, unix seconds)",
            labels=["id", "title", "severity", "rank", "scanner", "category", "status",
                    "resource", "target_repo", "pr_url"])
        iinfo = GaugeMetricFamily(
            "aisoc_incident_info",
            "Open and recently resolved incidents (value: opened, unix seconds)",
            labels=["id", "title", "criticality", "category", "status", "analysis_status"])
        scans = GaugeMetricFamily("aisoc_scanner_last_run_timestamp_seconds",
                                  "Last time each scanner ran", labels=["scanner"])
        try:
            with self.db.session() as s:
                for status, sev, scanner, cat, n in s.execute(
                        select(Finding.status, Finding.severity, Finding.scanner,
                               Finding.category, func.count())
                        .group_by(Finding.status, Finding.severity, Finding.scanner,
                                  Finding.category)):
                    findings.add_metric([status, sev, scanner, cat], n)
                for status, crit, cat, n in s.execute(
                        select(Incident.status, Incident.criticality, Incident.category,
                               func.count())
                        .group_by(Incident.status, Incident.criticality, Incident.category)):
                    incidents.add_metric([status, crit, cat], n)
                for status, n in s.execute(select(Remediation.status, func.count())
                                           .group_by(Remediation.status)):
                    jobs.add_metric([status], n)

                f_cut = now - timedelta(days=FINDING_RECENT_DAYS)
                rows = s.scalars(
                    select(Finding)
                    .where(or_(Finding.status.notin_(FINDING_DONE_STATUSES),
                               Finding.resolved_at >= f_cut,
                               Finding.last_seen >= f_cut))
                    .order_by(Finding.id.desc()).limit(MAX_ROWS)).all()
                for f in rows:
                    if f.status in FINDING_DONE_STATUSES and not (
                            (f.resolved_at and f.resolved_at >= f_cut)
                            or f.last_seen >= f_cut):
                        continue
                    finfo.add_metric(
                        [str(f.id), f.title[:200], f.severity,
                         str(SEVERITY_RANK.get(f.severity, 9)), f.scanner, f.category,
                         f.status, (f.resource or "")[:200], f.target_repo or "",
                         f.pr_url or ""],
                        f.first_seen.timestamp())

                i_cut = now - timedelta(days=INCIDENT_RECENT_DAYS)
                for i in s.scalars(
                        select(Incident)
                        .where(or_(Incident.status != "resolved", Incident.resolved_at >= i_cut))
                        .order_by(Incident.id.desc()).limit(MAX_ROWS)).all():
                    iinfo.add_metric([str(i.id), i.title[:200], i.criticality, i.category,
                                      i.status, i.analysis_status], i.opened_at.timestamp())
        except Exception:  # noqa: BLE001 - a broken DB must not break /metrics
            import logging
            logging.getLogger(__name__).exception("state metrics collection failed")
            return
        for key, value in self.db.kv_items("scan:last:").items():
            from datetime import datetime
            try:
                scans.add_metric([key.removeprefix("scan:last:")],
                                 datetime.fromisoformat(value).timestamp())
            except ValueError:
                pass
        yield from (findings, incidents, jobs, finfo, iinfo, scans)


_registered = False


def register_state(db) -> None:  # noqa: ANN001
    """Register the state collector once per process (tests build several apps)."""
    global _registered
    if _registered:
        return
    from prometheus_client import REGISTRY
    REGISTRY.register(StateCollector(db))
    _registered = True
