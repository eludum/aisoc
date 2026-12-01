# Deployment

## 1. Secrets

```bash
kubectl create namespace aisoc
kubectl -n aisoc create secret generic aisoc-env \
  --from-literal=AISOC_INGEST_TOKEN=$(openssl rand -hex 24) \
  --from-literal=AISOC_UI_PASSWORD=$(openssl rand -hex 16) \
  --from-literal=AISOC_LAUNCH_TOKEN=$(openssl rand -hex 24) \
  --from-literal=NTFY_TOKEN=tk_... \
  --from-literal=SMTP_PASSWORD=... \
  --from-literal=GITHUB_TOKEN=github_pat_... \
  --from-literal=CLAUDE_CODE_OAUTH_TOKEN=...      # `claude setup-token`
```

## 2. Values

```yaml
# my-values.yaml
existingSecret: aisoc-env
config:                       # this is aisoc.yaml — see examples/aisoc.yaml
  cluster_name: homelab
  database_url: sqlite:////data/aisoc.db
  auth: {ingest_token: "${AISOC_INGEST_TOKEN}", ui_username: admin, ui_password: "${AISOC_UI_PASSWORD}"}
  notify:
    ntfy: {url: https://ntfy.example.com, topic: aisoc, token: "${NTFY_TOKEN}"}
    email: {host: smtp.example.com, username: apikey, password: "${SMTP_PASSWORD}",
            sender: alerts@example.com, recipients: [ops@example.com]}
  llm: {provider: claude-cli}
  sources:
    kubernetes: {enabled: true}
    prometheus: {url: http://prometheus-operated.monitoring:9090}
    loki: {url: http://loki.monitoring:3100}
  scanners:
    k8s-posture: {}
    k8s-drift: {}
    trivy-operator: {}
responder: {enabled: true}
sentinel:
  enabled: true
  nodeSelector: {topology.kubernetes.io/zone: cloud}   # a different failure domain
  config: {targets: ["http://aisoc.aisoc:8080/healthz", "http://prometheus-operated.monitoring:9090/-/healthy"]}
serviceMonitor: {enabled: true}
prometheusRule: {enabled: true}
networkPolicy: {enabled: true, allowFromNamespaces: [monitoring, falco]}
```

```bash
helm install aisoc oci://ghcr.io/eludum/charts/aisoc -n aisoc -f my-values.yaml
kubectl -n aisoc port-forward svc/aisoc 8080   # UI at http://localhost:8080
kubectl -n aisoc exec deploy/aisoc -- aisoc notify-test --email
```

## 3. Wire the sources

Alertmanager, Falco, CrowdSec, ntfy: see [integrations.md](integrations.md).

## 4. Import your backlog (optional)

```bash
kubectl -n aisoc exec -i deploy/aisoc -- aisoc import /dev/stdin < backlog.yaml
```

## 5. Retire what aisoc replaces

Once a test alert reaches your phone and your inbox through aisoc, remove the direct
e-mail receivers from Alertmanager (keep one minimal fallback for `AisocDown`) and any
ad-hoc report CronJobs the weekly digest replaces.

## Upgrades

The database schema is created on start; new columns in alpha releases are additive.
Back up `/data/aisoc.db` (or your Postgres database) before upgrading.

## Running without Kubernetes

`aisoc serve` runs anywhere Python 3.12+ runs; disable `sources.kubernetes` and the
Kubernetes scanners. The container image works with plain Docker:

```bash
docker run -d -p 8080:8080 -v $PWD/aisoc.yaml:/config/aisoc.yaml -v aisoc:/data \
  -e AISOC_CONFIG=/config/aisoc.yaml ghcr.io/eludum/aisoc:latest
```
