# Changelog

## 0.1.17 — 2026-12-18

* An accepted finding opens again when its severity gets worse. Before, accepting a "high"
  for an image also hid later critical CVEs in that image.
* trivy-operator scanner: hardening findings of Deployments no longer carry the ReplicaSet
  hash, so an accepted finding survives the next rollout, and reports of old ReplicaSets
  are skipped.
* Azure scanner: no "missing health probes" for the main container of an app with ingress;
  Azure adds default probes there.
* Chart: the sentinel pod sets a pod-level security context.

## 0.1.16 — 2026-12-18

* GitHub scanner: a read-only token no longer reports secret scanning as disabled when it
  is on (the repository settings are hidden from it; the alerts endpoint tells).
* GitHub scanner: `expect_dependabot: false` for setups where Renovate or another tool
  watches dependencies.

## 0.1.15 — 2026-12-18

* Image: Trivy 0.77.0 (fixes CVE-2026-116591 in `klauspost/compress`) and kubectl 1.36.8.

## 0.1.14 — 2026-12-18

* Fix worker: it can now look things up and test its own change before opening a PR. New
  read-only checks: existing image tags, CVE comparison between images, rendered Helm diff
  (reports changes without effect and unknown keys), GitHub release notes, PyPI/npm versions,
  web search and pages from listed domains. See `remediation.checks`.
* PRs list the checks that really ran, as logged by the tools, or warn that none did.
* Security: the worker no longer has any shell command (it had read-only git), cannot read or
  write outside its clone, and ignores settings and hooks in the cloned repository. The server's
  environment is no longer readable for other processes of the same user.
* The image contains `helm`.

## 0.1.13 — 2026-12-18

* Fix worker: a finding whose job ended without a PR waits `remediation.retry_after_days`
  (default 7) before it is queued again. Before, an unfixable critical finding went straight
  back to the front of the queue, so lower severities were never worked on.

## 0.1.12 — 2026-12-18

* **Responder credentials (action needed):** the pod no longer receives every key of
  `existingSecret`, only those in `responder.secretKeys` (default `AISOC_RESPONDER_TOKEN`).
  Add that key to the secret and set `config.responder.api_token: "${AISOC_RESPONDER_TOKEN}"`.
* The responder can read incidents and findings from the API with that read-only token, and
  its briefing says how. Before, a manually launched session could not see open incidents.

## 0.1.11 — 2026-12-18

* Responder: unset the image's `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, with which
  Remote Control refuses to start.

## 0.1.10 — 2026-12-18

* Responder: retry fetching the session and briefing at start. Where the NetworkPolicy
  controller admits a new pod's IP a few seconds late, the first request was refused, so
  "Fix it (auto)" silently started in ask mode without the incident.

## 0.1.9 — 2026-12-18

* Responder: fix a crash loop when only `CLAUDE_CODE_OAUTH_TOKEN` is set. Remote Control
  rejects inference-only tokens, so the session never showed up in the Claude app. The pod
  now waits for a one-time `responder login` and prefers that login over environment tokens.

## 0.1.8 — 2026-12-08

* Scanner events (drift, …) join Falco/CrowdSec: no "RESOLVED" push/e-mail when their
  incident expires on the quiet grace.

## 0.1.7 — 2026-12-08

* Incidents made only of point-in-time events (Falco, CrowdSec) no longer send a
  "RESOLVED" push/e-mail: they close when the quiet grace runs out, which is not news, and
  the extra message doubled every security page.

## 0.1.6 — 2026-12-02

* The fix worker waits for `remediation.github_token` (unless `dry_run`) instead of failing
  every job at `git clone`.

## 0.1.5 — 2026-12-02

* **`azure` scanner**: Azure Container Apps/Jobs get the same depth as the cluster —
  trivy on the exact running image (CVEs, baked-in secrets, misconfigurations), app
  configuration (plain-text secrets in env, insecure ingress, `latest`, probes, unready
  revisions, stale images), plus exposed PostgreSQL and storage accounts.
* Image secret scanning ignores public placeholder keys (Azurite, AWS example key).

## 0.1.4 — 2026-12-02

* **Repository approval**: discovered repositories stay *pending* until you approve them
  (signed one-click link in the e-mail, push, or the new *Repos* page). Undecided ones are
  re-sent every 24 h and pushed to the phone after 72 h. `GET /api/v1/repos/allowed`
  gives configured + approved repos (e.g. for Renovate).
* **Links in every notification**: aisoc UI, Grafana dashboard, Grafana Explore logs for
  the workload, runbook/dashboard annotations, fix PRs, finding details; HTML e-mail with
  buttons. Fix-PR and analysis notifications are e-mailed too, not only pushed.
* **Fix it (auto)**: with `responder.allow_auto`, P1 (configurable) notifications offer a
  second launch that runs the responder with permission prompts bypassed (bounded by its
  RBAC) and starts on the incident immediately — steer it from the Claude app.
  `responder.launch_criticalities` / `launch_security_only` choose which incidents get
  launch buttons. E-mail launch links open a confirm page (mail scanners pre-fetch links).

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
