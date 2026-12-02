# Integrations

aisoc's ingest endpoint is `POST /api/v1/ingest/<source>` with
`Authorization: Bearer <auth.ingest_token>` (or `?token=` for senders that cannot set
headers). Sources: `alertmanager`, `falco`, `crowdsec`, `generic`.

## Alertmanager (and the Loki/Mimir ruler)

Send everything to aisoc and let it group. Loki ruler alerts already flow through
Alertmanager, so they arrive the same way.

```yaml
route:
  receiver: aisoc
  group_by: ["..."]          # one notification per alert; aisoc does the grouping
  group_wait: 10s
  group_interval: 1m
  repeat_interval: 4h
  routes:
    # Keep the Watchdog flowing to aisoc: it is aisoc's proof the pipeline works.
    - matchers: [alertname="Watchdog"]
      receiver: aisoc
      repeat_interval: 5m
receivers:
  - name: aisoc
    webhook_configs:
      - url: http://aisoc.aisoc.svc:8080/api/v1/ingest/alertmanager
        send_resolved: true
        http_config:
          authorization:
            credentials_file: /etc/alertmanager/secrets/aisoc-ingest/token
```

With kube-prometheus-stack, mount the token with
`alertmanager.alertmanagerSpec.secrets: [aisoc-ingest]`.

**Keep a fallback.** If aisoc is down, the alerts have nowhere to go. Either keep a
minimal e-mail receiver for `AisocDown` (enable the chart's `prometheusRule`) or rely on
the sentinel.

## ntfy (phone push)

Run ntfy where your phone can reach it, with auth on:

```yaml
# server.yml
base-url: https://ntfy.example.com
auth-file: /var/lib/ntfy/user.db
auth-default-access: deny-all
behind-proxy: true
upstream-base-url: https://ntfy.sh     # instant iOS delivery; only a poll id leaves your server
```

```bash
ntfy user add --role=admin me                 # for the phone app
ntfy user add aisoc && ntfy access aisoc aisoc write-only
ntfy token add aisoc                          # → NTFY_TOKEN
```

On the phone: install ntfy, add your server, log in, subscribe to the `aisoc` topic. P1
uses ntfy priority 5 (bypasses Do Not Disturb on Android when allowed; on iOS enable
critical alerts for the app).

## Falco and falcosidekick

```yaml
# falco helm values
falcosidekick:
  enabled: true
  config:
    webhook:
      address: http://aisoc.aisoc.svc:8080/api/v1/ingest/falco?token=<ingest token>
      minimumpriority: notice
```

Falco events become `security` alerts with namespace/pod/node labels, so they correlate
with everything else about that workload but never merge into operational incidents.

### Falco Talon (automatic containment)

aisoc pages and explains; [Falco Talon](https://github.com/falco-talon/falco-talon) can
*act* on clear-cut events within seconds (label and isolate a pod with a NetworkPolicy,
terminate it). Point falcosidekick at both. Keep Talon's rules narrow (e.g. only crypto
miners and reverse shells) — anything ambiguous should go to a human via aisoc.

## CrowdSec

On internet-facing hosts, CrowdSec detects brute force and scans and its bouncers block
them. Forward its alerts with the `http` notification plugin:

```yaml
# /etc/crowdsec/notifications/http.yaml
type: http
name: aisoc
log_level: info
format: |
  {{ .|toJson }}
url: https://aisoc.example.com/api/v1/ingest/crowdsec?token=<ingest token>
method: POST
headers:
  Content-Type: application/json
```

and add `aisoc` to `notifications:` in `profiles.yaml`. Bans arrive as warnings (P2 via
the `security-sources` rule): the attack was blocked, but you want to know.

## SSH logins

Ship each node's journal to Loki and let `loki-watch` alert on the first login from an
unknown user/address pair. With Grafana Alloy:

```alloy
loki.source.journal "node" {
  path          = "/var/log/journal"
  matches       = "_SYSTEMD_UNIT=sshd.service"
  labels        = {job = "node-journal"}
  relabel_rules = loki.relabel.journal.rules
  forward_to    = [loki.write.default.receiver]
}
loki.relabel "journal" {
  forward_to = []
  rule { source_labels = ["__journal__hostname"] target_label = "node" }
}
```

(Mount `/var/log/journal` and `/etc/machine-id` into the Alloy DaemonSet.) Then the
`ssh-login` watch from `examples/aisoc.yaml` works as is.

## Honeytokens

A honeytoken is a credential nobody legitimate ever touches, so any use is an
intrusion signal with essentially no false positives.

1. Create a decoy Secret with a tempting name in a busy namespace, e.g.
   `kubectl -n default create secret generic aws-backup-credentials --from-literal=AWS_SECRET_ACCESS_KEY=…`
   (use a real canary credential, e.g. from canarytokens.org, so use *outside* the
   cluster also alerts).
2. Enable API server audit logging for Secret reads of that name and ship the audit log
   to Loki (`job="kube-audit"`).
3. Add a `loki-watch` entry with `always_alert: true` matching the secret name.

## Renovate

Dependency freshness (package.json, requirements, Dockerfile base images, Helm charts)
is Renovate's job and it already opens PRs. Run it self-hosted on a schedule (a
CronJob) or as the GitHub app; aisoc's `github` scanner surfaces what is still
vulnerable after Renovate's PRs, and `image-freshness` covers the running cluster.

## Grafana

The chart ships a dashboard (`deploy/helm/aisoc/dashboards/aisoc.json`) for the Grafana
sidecar that kube-prometheus-stack and the grafana chart run:

```yaml
serviceMonitor: {enabled: true, labels: {release: <your prometheus release>}}
grafanaDashboard: {enabled: true}   # label grafana_dashboard: "1"
```

Without Helm, import the JSON by hand. It shows open incidents (P1/P2 first), the findings
still to do sorted by severity (with the fix PR when one is open), what was fixed or
risk-accepted in the last 30 days, trends, and how fresh each scanner is.

It is fed by state gauges aisoc computes from its database on every scrape:

| Metric | Labels |
|---|---|
| `aisoc_findings` | status, severity, scanner, category (count) |
| `aisoc_incidents` | status, criticality, category (count) |
| `aisoc_remediation_jobs` | status (count) |
| `aisoc_finding_info` | one series per open or recently closed finding; value = first seen |
| `aisoc_incident_info` | one series per open or recently resolved incident; value = opened |
| `aisoc_scanner_last_run_timestamp_seconds` | scanner |

The per-item series are capped at 500 each; Grafana is for overview, the aisoc UI for
acting on items.

## Generic webhook

```json
POST /api/v1/ingest/generic
{"name": "BackupFailed", "severity": "critical", "summary": "nightly backup failed",
 "labels": {"host": "db-1", "app": "postgres"}, "category": "reliability",
 "status": "firing", "fingerprint": "optional-stable-id"}
```

A list of such objects, or `{"alerts": [...]}`, is also accepted.
