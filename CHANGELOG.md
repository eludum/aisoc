# Changelog

## 0.1.3 — 2026-12-02

* `remediation.discover`: add every active repository of a GitHub owner automatically,
  next to the explicit `repos` list — new repositories need no config change.
* github scanner: follows pagination; raises a finding two weeks before a fine-grained
  token expires.

## 0.1.2 — 2026-12-02

* **Grafana dashboard** shipped with the chart (`grafanaDashboard.enabled`): open incidents,
  findings to do by priority, what got fixed, trends, scanner freshness.
* New state metrics computed from the database on scrape: `aisoc_findings`,
  `aisoc_incidents`, `aisoc_remediation_jobs`, `aisoc_finding_info`, `aisoc_incident_info`,
  `aisoc_scanner_last_run_timestamp_seconds`.

## 0.1.1 — 2026-12-02

* P1 security pushes carry a one-tap **Launch responder** button
  (`responder.public_launch_url`).
* Falco events dedupe on rule + workload instead of volatile fields.

## 0.1.0 — 2026-12-02

First public release.

* Ingest: Alertmanager, Falco/falcosidekick, CrowdSec, generic webhooks.
* Correlation: fingerprint dedupe, entity grouping, alert-storm folding, security
  isolation, auto-resolve with grace.
* Deterministic policy with P1–P4 routes; ntfy push and rate-limited e-mail.
* LLM incident analysis (Claude Code CLI or Anthropic API).
* Remediation worker: fixes as pull requests, one at a time, scrubbed environment.
* Scanners: k8s-posture, k8s-drift, trivy-operator, tls, dns-email, exposure,
  image-freshness, prometheus-checks, loki-watch, headscale, github; manual findings.
* Break-glass responder (Claude Code Remote Control in-cluster) and `aisoc sentinel`.
* `trivy-image` scanner for images outside the cluster (client/server against
  trivy-operator's server).
* Incidents announce new distinct alerts ("+N NEW") at most every `update_minutes`.
* Scanner alerts (drift, new port, new node) auto-resolve like other point-in-time events.
* Additive schema upgrades on start.
* Weekly digest, Prometheus metrics, server-rendered UI, Helm chart.
