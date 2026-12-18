# Scanners

Enable a scanner by listing it under `scanners:`; each accepts `interval_minutes` and
`options`. Run any scanner on demand with `aisoc scan <name>` or the UI's *Run* button.

| Scanner | Default interval | Finds | Alerts on |
|---|---|---|---|
| `k8s-posture` | 60 min | privileged / host-namespace workloads, mutable `:latest` tags, missing memory limits, namespaces without NetworkPolicy or Pod Security, extra cluster-admins, stale finished debug pods | — |
| `k8s-drift` | 5 min | — | new/changed cluster-admin/admin/edit bindings, mutating/validating webhooks, NodePort/LoadBalancer services, DaemonSets, ingresses/IngressRoutes, namespaces, nodes (added/removed) |
| `trivy-operator` | 60 min | fixable CVEs per image (worst first, with fixed versions), failed high/critical config-audit checks per workload, secrets baked into images | — |
| `tls` | 12 h | certificates expiring (≤ `warn_days`, critical ≤ `critical_days`), invalid certs, TLS 1.0/1.1 | — |
| `dns-email` | 24 h | missing/multiple/`+all` SPF, missing or `p=none` DMARC, missing CAA | — |
| `exposure` | 60 min | open ports on public IPs that are not allow-listed | a port that *just* opened |
| `image-freshness` | 24 h | newer upstream releases (same flavour suffix), stale builds of your own images | — |
| `prometheus-checks` | 30 min | any PromQL expression that returns rows (backups, RAID, SMART, replication …) | — |
| `loki-watch` | 2 min | — | first time a key is seen in a log query (SSH login sources, sudo users, honeytoken reads) |
| `headscale` | 5 min | nodes offline > `stale_days`, missing ACL policy | a new node joined the tailnet |
| `github` | 12 h | open critical/high Dependabot alerts, open secret-scanning alerts, Dependabot disabled on active repos, public repos without secret scanning, a token expiring within 14 days | — |
| `trivy-image` | 12 h | fixable CVEs in images that do not run in the cluster | — |
| `azure` | 12 h | per Container App/Job: CVEs, baked-in secrets and misconfigurations of the **exact running image**, plain-text secrets in env vars, HTTP on external ingress, `latest` tags, missing probes, unready latest revision, images older than `stale_days`; PostgreSQL open to the internet/all of Azure; storage with public blob access or old TLS | — |

## Options

### `k8s-posture`
`allow_privileged`, `allow_host_network`: lists of `namespace/Kind/name` (e.g.
`monitoring/DaemonSet/node-exporter`); `ignore_namespaces`; `target_repo` (where fixes go).

### `k8s-drift`
`kinds`: subset of `cluster-admin-binding, mutating-webhook, validating-webhook, service,
daemonset, ingress, ingressroute, namespace, node`. The first run records a baseline
silently. Drift is an *alert* (P1 for admin bindings and mutating webhooks, P1/P2 for the
rest via the default `security-critical` rule) because it is both what an attacker does
to persist and what you do on purpose — acknowledging it is the review.

### `trivy-operator`
`min_severity` (`HIGH`), `ignore_unfixed` (true), `config_audit` (true),
`image_repos: {"<regex on image>": "<repo name>"}`. Requires trivy-operator in the
cluster. Tip: check a CVE's `path` in the evidence — a vulnerability in a bundled tool
(npm, pip) is often fixed by deleting the tool from the runtime image.

### `tls`
`endpoints` (URLs or `host:port`), `warn_days` (21), `critical_days` (7).

### `dns-email`
`domains`, `require_dmarc` (`quarantine` or `reject`).

### `exposure`
`hosts: {ip: [allowed ports]}`, `extra_ports`. Scan from *outside* the network you are
checking (a cloud node) or the results are meaningless.

### `image-freshness`
`own_images` (prefixes treated as your builds), `max_build_age_days` (30),
`extra_images` (images not running in the cluster, e.g. on a PaaS), `ignore` (regexes),
`credentials: {registry: {username, password}}`, `insecure_registries`, `image_repos`.

### `prometheus-checks`
`checks: [{name, expr, severity, title, hint, category, repo}]`. `title` may use the
result's labels plus `{value}`, `{value_h}` (hours), `{value_d}` (days).

### `loki-watch`
`lookback_minutes` (10), `watches: [{name, query, regex, key, severity, title,
learn_days, always_alert}]`. Named groups in `regex` become labels and template fields.
See [integrations.md](integrations.md#ssh-logins) for shipping journald to Loki.

### `headscale`
`url`, `api_key` (`headscale apikeys create --expiration 365d`), `stale_days` (30).

### `github`
`owner`, `token` (classic PAT with `repo` + `security_events`, or fine-grained with
Dependabot alerts / secret scanning read), `repos` (optional list), `include_archived`,
`expect_dependabot` (default true; set false when another tool such as Renovate watches
dependencies, so disabled Dependabot alerts are not reported).

### `azure`

Covers apps you run for others on Azure Container Apps the same way as the cluster. One
read-only service principal per tenant:

```bash
az account set -s <subscription>
az ad sp create-for-rbac --name aisoc-reader --role Reader \
  --scopes /subscriptions/<subscription-id> --years 1
```

```yaml
azure:
  options:
    server: http://trivy-service.trivy-system:4954
    credentials: {ghcr.io: {username: ..., password: ...}}
    stale_days: 45
    tenants:
      - {name: client-a, tenant_id: ..., client_id: ..., client_secret: "${AZURE_A_SECRET}",
         subscriptions: [...], target_repos: {"org/app": app}}
```

Reader cannot read secret values and the scanner never stores them: a plain-text secret
finding names the variable, not its value. Subscription scope means newly deployed apps
are picked up without a config change. Public placeholder keys (the Azurite emulator key,
AWS's documented example key) are not reported as secrets.

## Manual findings

Not everything can be scanned (cloud IAM, a dead RAID battery, a decision you owe).
Import such items once and they behave like any other finding — they show up in the
digest and can be sent to the fixer — except that only you can resolve them:

```yaml
# backlog.yaml
- key: manual:azure-ci-sp-scope
  title: CI service principal is Contributor on the whole subscription
  severity: high
  category: access
  resource: azure/subscription/ci
  description: A leaked CI secret can delete every resource, including the database.
  remediation_hint: Switch the workflow to OIDC and scope the role to the app.
  target_repo: app
```

```bash
aisoc import backlog.yaml        # or POST /api/v1/findings/import
```

## Writing a scanner

Subclass `aisoc.scanners.base.Scanner`, implement `scan(ctx) -> ScanResult`, give it a
`name`, `description` and `default_interval_minutes`, and register it in
`aisoc/scanners/__init__.py`. Return the *complete* set of findings you see, or set
`complete=False` when a partial failure means absence proves nothing. Keys must be stable
across runs. Use `ctx.state()`/`ctx.set_state()` for baselines.
