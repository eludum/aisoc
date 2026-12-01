# Changelog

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
* Weekly digest, Prometheus metrics, server-rendered UI, Helm chart.
