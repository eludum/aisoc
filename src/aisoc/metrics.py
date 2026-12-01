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
