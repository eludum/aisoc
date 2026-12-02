# aisoc

**A small, self-hosted AI security operations center for people who run their own
infrastructure.**

aisoc sits next to your existing monitoring stack (Prometheus, Alertmanager, Loki, Falco,
trivy-operator …). It turns their noise into a short list of incidents, decides what is
worth waking you up for, explains what is going on, and proposes fixes as pull requests
you approve. When something is actively on fire, it can start an AI incident responder
*inside* your cluster that you drive from your phone.

It is built for the team of one to five that runs a homelab-grade or small-business
Kubernetes cluster and does not have a SOC — and does not want a SIEM that needs its own
team.

```
 Alertmanager ─┐                          ┌─► phone push (ntfy) by criticality
 Falco ────────┤   ┌──────────────────┐   ├─► e-mail (rate-limited) + weekly digest
 CrowdSec ─────┼──►│ correlate → policy├──┤
 webhooks ─────┘   │   → analyse (LLM) │   ├─► pull request with a fix  (you merge = approve)
 scanners ────────►│   → remediate     │   └─► break-glass responder (Claude Code in-cluster)
 (CVE, posture,    └──────────────────┘
  drift, TLS, DNS, exposure, tailnet, GitHub, PromQL, log watches)
```

## What it does

| | |
|---|---|
| **Incident grouping** | Dedupes alerts by fingerprint and groups related ones (same node / namespace / app, close in time) into one incident. An outage that fires 40 alerts at once becomes one *alert storm* incident. Security events never merge with operational noise. |
| **Deterministic paging** | Criticality (P1–P4) comes from rules you can read and test, never from the LLM. P1 → loud push and a repeat until acknowledged; P2 → push; P3 → e-mail; P4 → weekly digest only. E-mail has a daily cap, so an outage cannot burn your provider quota. |
| **AI analysis** | Each incident gets a summary, probable cause, impact and next steps, built from the alerts plus pod status, events and logs. If the evidence looks like an attack, aisoc says so and raises the criticality one step. |
| **Fixes as pull requests** | Findings and incidents whose fix belongs in a repository go to a worker that runs Claude Code headless on a fresh clone, with file-editing tools only, and opens a PR with evidence and a verification plan. One at a time, most severe first. Nothing is ever merged or applied by aisoc. |
| **Scanners** | Container CVEs (via trivy-operator), Kubernetes posture, **drift detection** (new cluster-admin bindings, admission webhooks, public services, DaemonSets, ingress routes, nodes), TLS expiry, SPF/DMARC/CAA, exposed ports, outdated images and stale builds, tailnet nodes (headscale), GitHub security alerts, **Azure Container Apps** (deep scan of the running images and their config), arbitrary PromQL checks (backups, RAID …), and first-seen log watches (new SSH login sources, honeytoken reads). |
| **Break-glass responder** | A Claude Code session running inside the cluster with a containment-scoped service account, launched by aisoc (UI button, push action, or automatically on a P1 security incident) and driven from the Claude app via Remote Control. Every action asks for your approval. |
| **Dead-man's switches** | aisoc pages if Alertmanager's `Watchdog` stops arriving, and `aisoc sentinel` — a tiny second process on another node or site — pages if aisoc itself or your monitoring goes dark. |
| **Weekly digest** | One e-mail with the week's incidents, all open findings by category, what was fixed, and aisoc's own health. |
| **Grafana dashboard** | Shipped with the chart: open incidents, findings still to do by priority, what got fixed, trends and scanner freshness, from state metrics on `/metrics`. |

## What it deliberately does not do

* **It is not a log store or a SIEM query engine.** Keep Loki/Elastic for that; aisoc
  queries them.
* **It does not re-implement detectors that already exist.** Runtime detection is
  [Falco](https://falco.org)'s job, automatic per-event containment is
  [Falco Talon](https://github.com/falco-talon/falco-talon)'s, SSH/HTTP brute-force
  blocking is [CrowdSec](https://crowdsec.net)'s, CVE scanning is
  [trivy-operator](https://github.com/aquasecurity/trivy-operator)'s, dependency bumps
  are [Renovate](https://github.com/renovatebot/renovate)'s, phone push is
  [ntfy](https://ntfy.sh)'s. aisoc wires them together and adds the parts they lack.
* **It never lets the model act unsupervised.** Analysis output only becomes text; fixes
  only become pull requests; the responder asks before every mutating command.

## Quick start (Kubernetes)

```bash
kubectl create namespace aisoc
kubectl -n aisoc create secret generic aisoc-env \
  --from-literal=AISOC_INGEST_TOKEN=$(openssl rand -hex 24) \
  --from-literal=NTFY_TOKEN=tk_... \
  --from-literal=CLAUDE_CODE_OAUTH_TOKEN=$(claude setup-token)   # optional: AI features

helm install aisoc oci://ghcr.io/eludum/charts/aisoc -n aisoc \
  --set existingSecret=aisoc-env -f my-values.yaml
```

Then point Alertmanager at it:

```yaml
receivers:
  - name: aisoc
    webhook_configs:
      - url: http://aisoc.aisoc.svc:8080/api/v1/ingest/alertmanager
        http_config: {authorization: {credentials_file: /etc/alertmanager/secrets/aisoc/token}}
        send_resolved: true
        max_alerts: 0
route:
  receiver: aisoc
  group_by: ["..."]        # let aisoc do the grouping
  group_wait: 10s
  group_interval: 1m
  repeat_interval: 4h
```

See [docs/deployment.md](docs/deployment.md) for the full walk-through, including ntfy,
Falco, CrowdSec, the sentinel and the responder.

## Quick start (local)

```bash
uv sync
cp examples/aisoc.yaml aisoc.yaml      # edit
uv run aisoc -c aisoc.yaml serve       # http://localhost:8080
uv run aisoc -c aisoc.yaml scan tls dns-email
uv run aisoc -c aisoc.yaml notify-test --email
```

## Documentation

* [Architecture](docs/architecture.md) — data model, the pipeline, design decisions
* [Configuration](docs/configuration.md) — every option, with the default policy
* [Integrations](docs/integrations.md) — Alertmanager, Loki ruler, Falco/Talon, CrowdSec,
  ntfy, journald → Loki, honeytokens, Renovate
* [Scanners](docs/scanners.md) — what each scanner checks and its options
* [Responder](docs/responder.md) — the break-glass session, its permissions, playbooks
* [Security model](docs/security.md) — threat model, prompt injection, least privilege
* [Deployment](docs/deployment.md) — Helm values, upgrades, backups

## Status

Alpha. It runs a real cluster (the one it was written for), the core pipeline is
covered by tests, and the APIs may still change. Issues and pull requests are welcome —
see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE)
