# Configuration

aisoc reads one YAML file (`-c path` or `$AISOC_CONFIG`). Strings may reference
environment variables as `${NAME}` or `${NAME:-default}`; use this for every secret.
`AISOC_DATABASE_URL` overrides `database_url`. Print the effective configuration (secrets
masked) with `aisoc config`.

A complete, commented example lives in [`examples/aisoc.yaml`](../examples/aisoc.yaml).

## Top level

| Key | Default | |
|---|---|---|
| `cluster_name` | `cluster` | Shown in every notification title. |
| `database_url` | `sqlite:///./aisoc.db` | SQLAlchemy URL. Postgres: `postgresql+psycopg://…` (install the `postgres` extra). |
| `log_level` | `INFO` | |

## `auth`

| Key | |
|---|---|
| `ingest_token` | Required by `/api/v1/ingest/*` as `Authorization: Bearer …` or `?token=`. Empty = open (only behind a private network). |
| `ui_username`, `ui_password` | HTTP basic auth for the UI and API. Without them the UI is read-only and actions are refused. |

## `policy`

`rules` is an ordered list. Each rule has `name`, `match`, and any of `criticality`
(`P1`–`P4`), `category`, `ignore`. `match` fields are full-match, case-insensitive
regular expressions: `source`, `name`, `category`, `severity`, and `labels: {key: regex}`.
For a given alert the first matching rule that sets `category` wins for category, and
the first that sets `criticality` wins for criticality.

**Giving `rules` replaces the defaults.** The defaults are:

```yaml
rules:
  - {name: heartbeat, match: {name: "Watchdog|InfoInhibitor"}, ignore: true}
  - {name: security-critical, match: {category: security, severity: "critical|high"}, criticality: P1}
  - {name: security-sources, match: {source: "falco|crowdsec"}, category: security, criticality: P2}
  - {name: severity-critical, match: {severity: critical}, criticality: P2}
  - {name: severity-warning, match: {severity: warning}, criticality: P3}
  - {name: severity-info, match: {severity: "info|none"}, criticality: P4}
default_criticality: P3
```

`routes` maps each criticality to what happens:

| Key | P1 | P2 | P3 | P4 |
|---|---|---|---|---|
| `push` (ntfy) | yes | yes | no | no |
| `push_priority` | 5 | 4 | 3 | 3 |
| `email` | yes | yes | yes | no |
| `notify_resolved` | yes | yes | no | no |
| `repeat_minutes` (until acknowledged) | 60 | 0 | 0 | 0 |
| `analyze` | yes | yes | yes | no |
| `remediate` | yes | yes | yes | no |

Findings map to criticality by severity: critical → P2, high → P3, rest → P4. Critical
findings are pushed once when first seen; all findings appear in the weekly digest.

## `correlation`

| Key | Default | |
|---|---|---|
| `entity_labels` | `[node, host, namespace, app, service, deployment]` | Labels that tie alerts together. `host` is also derived from `instance`. |
| `window_minutes` | 15 | How long an incident stays "joinable" after its last activity. |
| `resolve_grace_minutes` | 5 | All alerts resolved this long → incident resolved. Also the expiry for point-in-time alerts. |
| `storm_threshold` | 8 | Distinct new alerts within the storm window that trigger a storm incident. |
| `storm_window_seconds` | 120 | |

## `notify`

`public_url` (aisoc UI base for links), `grafana_url` + `dashboard_uid` + `loki_datasource_uid` (dashboard and per-alert log links), `link_secret` (HMAC key for signed one-click links such as repository approval), `ntfy: {url, topic, token}`, `email: {host, port, starttls,
username, password, sender, recipients, daily_limit}`. `daily_limit` (default 60) caps
e-mails per rolling 24 h; the weekly digest bypasses it.

## `llm`

| Key | Default | |
|---|---|---|
| `provider` | `none` | `claude-cli` (Claude Code headless; auth via `CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY`), `anthropic` (Messages API with `api_key`), or `none`. |
| `model` | provider default | |
| `timeout_seconds` | 600 | |
| `max_analyses_per_hour` | 20 | |

## `remediation`

| Key | Default | |
|---|---|---|
| `enabled` | false | Needs `llm.provider: claude-cli` (the worker runs the `claude` binary). |
| `dry_run` | true | Prepare the patch, store it in the job log, do not push. |
| `github_token` | | Fine-grained PAT or GitHub App token with *Contents* and *Pull requests* write. Scope it to the listed repos, or to *All repositories* when using `discover`. |
| `repos` | `[]` | `{name, url, description, default_branch}`. The description is what the analyzer reads to pick a repository — make it specific. |
| `discover` | off | `{owner, active_days: 180, include_forks: false, include_archived: false, exclude: [], refresh_minutes: 60, require_approval: true, remind_hours: 24, push_after_hours: 72}` — also add every repository of `owner` (user or org) the token can see, pushed within `active_days` (0 = all). New repositories show up without a config change; entries in `repos` win, so keep hand-written descriptions there. Discovered repos use their GitHub description. With `require_approval` (default) a new repository is only used after you approve it from the e-mail link (needs `notify.link_secret` and `responder.public_launch_url`), the push, or the *Repos* page; you are reminded every `remind_hours`, on the phone after `push_after_hours`. |
| `interval_seconds` | 300 | Pause between jobs. |
| `max_attempts` | 2 | |
| `timeout_seconds` | 1800 | Limit for one fix, including its checks. |
| `checks` | on | `{enabled: true, web_search: true, web_domains: [...], trivy_server: "", registries: [], insecure_registries: []}` — what the worker may use to test its change. Set `trivy_server` to trivy-operator's server (e.g. `http://trivy-service.trivy-system:4954`) to avoid downloading the CVE database. `registries` extends the public ones; `insecure_registries` are plain-HTTP LAN registries. |
| `retry_after_days` | 7 | A finding whose job ended without a PR is not queued automatically again for this many days (0 = never). "Propose fix" always works. |
| `branch_prefix` | `aisoc/` | |
| `min_finding_severity` | `medium` | Findings below this are never queued automatically (you can still click "Propose fix"). |

Findings are only auto-queued when they have a `target_repo` (set by scanner options
such as `image_repos` / `target_repo`, or in manual imports).

## `sources`

`kubernetes: {enabled, api_url}` (in-cluster service account), `prometheus: {url}`,
`loki: {url}`.

## `scanners`

A map of scanner name → `{enabled: true, interval_minutes, options}`. A scanner runs only
if it is listed. See [scanners.md](scanners.md) for options.

## `heartbeat`

`watchdog_alert` (`Watchdog`), `watchdog_timeout_minutes` (15), `ping_url` (optional
outbound GET every `ping_interval_seconds`).

## `responder`

`enabled`, `namespace`, `deployment`, `auto_launch`, `max_runtime_minutes`,
`launch_token`, `api_token` (read-only token of the responder pod). The Helm chart fills `namespace`/`deployment` for you. See
[responder.md](responder.md).

## `sentinel`

For `aisoc sentinel` only: `targets` (URLs that must answer < 400),
`interval_seconds` (60), `failures_before_alert` (5). It uses `notify.ntfy`.

## `digest`

`enabled` (true), `weekday` (0 = Monday), `hour` (8), `timezone` (`UTC`).
