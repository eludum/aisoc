"""Configuration: one YAML file, with `${ENV_VAR}` interpolation for secrets.

Everything has a safe default so `aisoc serve` starts with an empty config file. Secrets
(tokens, passwords) should never be written into the YAML itself; reference them as
`${NAME}` and provide them through the environment (a Kubernetes Secret, typically).
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _interpolate(value: Any) -> Any:
    """Replace ${VAR} and ${VAR:-default} in every string of a parsed YAML tree."""
    if isinstance(value, str):
        return _ENV_RE.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), value)
    if isinstance(value, list):
        return [_interpolate(v) for v in value]
    if isinstance(value, dict):
        return {k: _interpolate(v) for k, v in value.items()}
    return value


Criticality = Literal["P1", "P2", "P3", "P4"]
Severity = Literal["critical", "high", "medium", "low", "info"]


class Matcher(BaseModel):
    """Selects alerts or findings. Every given field must match (logical AND).

    String values are full-match regular expressions. `labels` matches alert labels (or a
    finding's `resource`/`scanner` exposed as labels).
    """

    source: str | None = None
    name: str | None = None
    category: str | None = None
    severity: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)


class PolicyRule(BaseModel):
    name: str
    match: Matcher = Field(default_factory=Matcher)
    criticality: Criticality | None = None
    category: str | None = None
    # Set to true to drop matching alerts entirely (heartbeats, scaffolding alerts).
    ignore: bool = False


class RouteConfig(BaseModel):
    """What happens for each criticality level."""

    push: bool = True
    push_priority: int = 3  # ntfy priority 1..5
    email: bool = True
    notify_resolved: bool = True
    # Re-notify an unresolved, unacknowledged incident after this many minutes (0 = never).
    repeat_minutes: int = 0
    # Announce alerts that join an already-announced incident (a *different* error in the
    # same app, a second drift event ...), at most once per `update_minutes`.
    notify_updates: bool = True
    update_minutes: int = 5
    analyze: bool = True
    remediate: bool = False


def _default_routes() -> dict[str, RouteConfig]:
    return {
        "P1": RouteConfig(push=True, push_priority=5, email=True, repeat_minutes=60,
                          analyze=True, remediate=True),
        "P2": RouteConfig(push=True, push_priority=4, email=True, analyze=True, remediate=True),
        "P3": RouteConfig(push=False, push_priority=3, email=True, notify_resolved=False,
                          analyze=True, remediate=True),
        "P4": RouteConfig(push=False, email=False, notify_resolved=False, analyze=False,
                          notify_updates=False),
    }


def _default_rules() -> list[PolicyRule]:
    return [
        PolicyRule(name="heartbeat", match=Matcher(name="Watchdog|InfoInhibitor"), ignore=True),
        PolicyRule(name="security-critical", match=Matcher(category="security",
                                                           severity="critical|high"),
                   criticality="P1"),
        PolicyRule(name="security-sources", match=Matcher(source="falco|crowdsec"),
                   category="security", criticality="P2"),
        PolicyRule(name="severity-critical", match=Matcher(severity="critical"), criticality="P2"),
        PolicyRule(name="severity-warning", match=Matcher(severity="warning"), criticality="P3"),
        PolicyRule(name="severity-info", match=Matcher(severity="info|none"), criticality="P4"),
    ]


class PolicyConfig(BaseModel):
    rules: list[PolicyRule] = Field(default_factory=_default_rules)
    default_criticality: Criticality = "P3"
    routes: dict[str, RouteConfig] = Field(default_factory=_default_routes)


class CorrelationConfig(BaseModel):
    # Alerts that share any of these entity labels and fire within `window_minutes` of an
    # open incident's last activity join that incident.
    entity_labels: list[str] = Field(
        default_factory=lambda: ["node", "host", "namespace", "app", "service", "deployment"]
    )
    window_minutes: int = 15
    # An incident whose alerts have all resolved closes after this grace period, so a
    # flapping alert re-opens the same incident instead of a new one.
    resolve_grace_minutes: int = 5
    # More than `storm_threshold` distinct new alerts in `storm_window_seconds` are folded
    # into one "alert storm" incident (a node or network outage, usually).
    storm_threshold: int = 8
    storm_window_seconds: int = 120


class NtfyConfig(BaseModel):
    url: str = ""  # e.g. https://ntfy.example.com
    topic: str = "aisoc"
    token: str = ""


class EmailConfig(BaseModel):
    host: str = ""
    port: int = 587
    starttls: bool = True
    username: str = ""
    password: str = ""
    sender: str = ""
    recipients: list[str] = Field(default_factory=list)
    # Hard cap per rolling 24h, so an outage storm cannot burn a provider's daily quota.
    daily_limit: int = 60


class NotifyConfig(BaseModel):
    ntfy: NtfyConfig = Field(default_factory=NtfyConfig)
    email: EmailConfig = Field(default_factory=EmailConfig)
    # Base URL of the aisoc UI, for "open in aisoc" links (optional; may be internal).
    public_url: str = ""
    # Grafana base URL: notifications link to the aisoc dashboard and to Explore for logs.
    grafana_url: str = ""
    dashboard_uid: str = "aisoc-overview"
    loki_datasource_uid: str = ""  # with grafana_url: "logs" links per alert
    # HMAC key for signed one-click links in e-mail/push (approve a repository ...). The
    # links point at `responder.public_launch_url` (the publicly reachable base URL).
    link_secret: str = ""


class LLMConfig(BaseModel):
    # claude-cli: the `claude` binary in headless mode (works with a subscription OAuth
    # token in CLAUDE_CODE_OAUTH_TOKEN, or an API key). anthropic: the Messages API.
    provider: Literal["none", "claude-cli", "anthropic"] = "none"
    model: str = ""
    api_key: str = ""
    timeout_seconds: int = 600
    # Upper bound on analyses per hour; protects a subscription's usage limits.
    max_analyses_per_hour: int = 20


class RepoConfig(BaseModel):
    name: str
    url: str  # https clone URL, e.g. https://github.com/org/infra
    description: str = ""
    default_branch: str = "main"


class RepoDiscoveryConfig(BaseModel):
    """Add every repository of a GitHub user/org automatically, next to ``repos``.

    Explicit ``repos`` entries win (keep hand-written descriptions there); new repositories
    appear without a config change as long as the token can see them.
    """

    owner: str = ""  # empty: discovery off
    active_days: int = 180  # only repos pushed within this many days; 0 = all
    include_forks: bool = False
    include_archived: bool = False
    exclude: list[str] = Field(default_factory=list)  # fnmatch patterns on the repo name
    refresh_minutes: int = 60
    # New repositories wait for an explicit approve (e-mail link, push or UI) before aisoc
    # or Renovate touch them. Undecided ones are re-sent every `remind_hours`; after
    # `push_after_hours` the reminder also goes to the phone.
    require_approval: bool = True
    remind_hours: int = 24
    push_after_hours: int = 72


class ChecksConfig(BaseModel):
    """What the fix worker may use to look things up and test its own change."""

    enabled: bool = True
    web_search: bool = True
    # Read-only page fetches, limited to hosts an attacker cannot observe requests to.
    web_domains: list[str] = Field(default_factory=lambda: [
        "github.com", "raw.githubusercontent.com", "artifacthub.io", "hub.docker.com",
        "pypi.org", "www.npmjs.com", "kubernetes.io", "helm.sh", "docs.k3s.io", "falco.org",
        "doc.traefik.io", "grafana.com", "prometheus.io", "nvd.nist.gov", "osv.dev",
        "avd.aquasec.com", "endoflife.date", "learn.microsoft.com", "docs.github.com"])
    trivy_server: str = ""  # e.g. http://trivy-service.trivy-system:4954; empty = standalone
    registries: list[str] = Field(default_factory=list)  # besides the public ones
    insecure_registries: list[str] = Field(default_factory=list)  # plain-HTTP LAN registries


class RemediationConfig(BaseModel):
    enabled: bool = False
    dry_run: bool = True  # true: build the patch, do not push or open a PR
    github_token: str = ""
    repos: list[RepoConfig] = Field(default_factory=list)
    discover: RepoDiscoveryConfig = Field(default_factory=RepoDiscoveryConfig)
    # One remediation at a time by design; this is the pause between two runs.
    interval_seconds: int = 300
    max_attempts: int = 2
    timeout_seconds: int = 1800  # one fix, including its checks
    checks: ChecksConfig = Field(default_factory=ChecksConfig)
    # A finding whose job ended without a PR is not queued automatically again for this many
    # days (0 = never again). "Propose fix" in the UI always works.
    retry_after_days: int = 7
    branch_prefix: str = "aisoc/"
    workdir: str = "/tmp/aisoc-work"  # noqa: S108 - scratch space inside the container
    # Findings below this severity are never sent to the fixer automatically.
    min_finding_severity: Severity = "medium"


class PrometheusSource(BaseModel):
    url: str = ""


class LokiSource(BaseModel):
    url: str = ""


class KubernetesSource(BaseModel):
    enabled: bool = False
    # in-cluster: service-account token; kubeconfig paths are not supported on purpose.
    api_url: str = "https://kubernetes.default.svc"


class SourcesConfig(BaseModel):
    prometheus: PrometheusSource = Field(default_factory=PrometheusSource)
    loki: LokiSource = Field(default_factory=LokiSource)
    kubernetes: KubernetesSource = Field(default_factory=KubernetesSource)


class ScannerConfig(BaseModel):
    enabled: bool = True
    interval_minutes: int = 360
    options: dict[str, Any] = Field(default_factory=dict)


class HeartbeatConfig(BaseModel):
    # Alertmanager's always-firing Watchdog should reach aisoc this often. If it stops,
    # the alert pipeline is broken and aisoc pages on its own.
    watchdog_alert: str = "Watchdog"
    watchdog_timeout_minutes: int = 15
    # Outbound "I am alive" ping (healthchecks.io, Uptime Kuma push, a sentinel ...).
    ping_url: str = ""
    ping_interval_seconds: int = 60


class SentinelConfig(BaseModel):
    """Settings for `aisoc sentinel`, a tiny watcher that runs somewhere else."""

    targets: list[str] = Field(default_factory=list)  # URLs that must answer 2xx
    interval_seconds: int = 60
    failures_before_alert: int = 5


class ResponderConfig(BaseModel):
    """Break-glass responder: an interactive Claude Code session inside the cluster.

    The responder Deployment (see deploy/helm) is normally scaled to 0. aisoc scales it to
    1 on demand (UI button, ntfy action) or automatically for P1 security incidents when
    `auto_launch` is true. The operator then drives the session from the Claude app
    (Remote Control) or with `kubectl exec`. Every tool call needs the operator's approval.
    """

    enabled: bool = False
    namespace: str = "aisoc"
    deployment: str = "aisoc-responder"
    auto_launch: bool = False
    # Scale back to 0 after this many minutes (0 = never; the operator scales it down).
    max_runtime_minutes: int = 240
    # Shared secret for the one-tap "launch responder" button in push notifications.
    launch_token: str = ""
    # Read-only token for the responder pod (AISOC_RESPONDER_TOKEN there): its session and
    # briefing, incidents and findings. Empty = session/briefing accept the ingest token.
    api_token: str = ""
    # Publicly reachable base URL for the action links (expose only
    # `/api/v1/responder/launch` and `/api/v1/public/*`). With it + launch_token, pushes and
    # e-mails for the criticalities below carry "Launch responder" links.
    public_launch_url: str = ""
    launch_criticalities: list[str] = Field(default_factory=lambda: ["P1"])
    launch_security_only: bool = True
    # Also offer "Fix it (auto)": the session runs with permission prompts bypassed (still
    # bounded by the responder's RBAC) and starts working on the incident immediately; you
    # watch and steer it from the Claude app.
    allow_auto: bool = False


class DigestConfig(BaseModel):
    enabled: bool = True
    # cron-like: weekday (0=Monday) and hour in `timezone`
    weekday: int = 0
    hour: int = 8
    timezone: str = "UTC"


class AuthConfig(BaseModel):
    # Shared secret for ingest webhooks (sent as Bearer token or ?token=).
    ingest_token: str = ""
    # Basic auth for the web UI and write API. Empty = UI is read-only and unauthenticated,
    # which is only acceptable behind a private network.
    ui_username: str = ""
    ui_password: str = ""


class Settings(BaseModel):
    database_url: str = "sqlite:///./aisoc.db"
    log_level: str = "INFO"
    cluster_name: str = "cluster"
    auth: AuthConfig = Field(default_factory=AuthConfig)
    correlation: CorrelationConfig = Field(default_factory=CorrelationConfig)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    notify: NotifyConfig = Field(default_factory=NotifyConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    remediation: RemediationConfig = Field(default_factory=RemediationConfig)
    sources: SourcesConfig = Field(default_factory=SourcesConfig)
    scanners: dict[str, ScannerConfig] = Field(default_factory=dict)
    heartbeat: HeartbeatConfig = Field(default_factory=HeartbeatConfig)
    sentinel: SentinelConfig = Field(default_factory=SentinelConfig)
    digest: DigestConfig = Field(default_factory=DigestConfig)
    responder: ResponderConfig = Field(default_factory=ResponderConfig)


def load_settings(path: str | os.PathLike[str] | None = None) -> Settings:
    path = path or os.environ.get("AISOC_CONFIG")
    raw: dict[str, Any] = {}
    if path and Path(path).exists():
        raw = yaml.safe_load(Path(path).read_text()) or {}
    raw = _interpolate(raw)
    if url := os.environ.get("AISOC_DATABASE_URL"):
        raw["database_url"] = url
    return Settings.model_validate(raw)
