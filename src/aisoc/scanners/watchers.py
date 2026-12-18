"""Generic watchers: PromQL checks, "first time seen" log watches, headscale, GitHub."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta

import httpx

from .base import FindingData, ScanContext, Scanner, ScanResult, security_alert


class PrometheusChecksScanner(Scanner):
    """Turn any PromQL expression into a finding: a result row means "problem".

    This is the escape hatch for backups, RAID, disk SMART data, replication lag — anything
    already exported as a metric that is a *standing* problem rather than an alert.

    Options:
      checks:
        - name: backup-stale
          expr: time() - backup_last_success_timestamp_seconds > 2*86400
          severity: high
          title: "Backup {job} is {value_h}h old"
          hint: "Check the backup CronJob logs."
          repo: infra
    """

    name = "prometheus-checks"
    description = "Standing problems expressed as PromQL (backups, RAID, freshness ...)."
    default_interval_minutes = 30

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        if not ctx.prom.enabled:
            res.errors.append("prometheus source not configured")
            res.complete = False
            return res
        for chk in ctx.options.get("checks", []):
            try:
                rows = ctx.prom.query(chk["expr"])
            except Exception as e:  # noqa: BLE001
                res.errors.append(f"{chk.get('name')}: {e}")
                res.complete = False
                continue
            for row in rows:
                labels = {k: v for k, v in row["metric"].items() if k != "__name__"}
                value = float(row["value"][1])
                fmt = dict(labels, value=round(value, 2), value_h=round(value / 3600, 1),
                           value_d=round(value / 86400, 1))
                try:
                    title = chk.get("title", chk["name"]).format(**fmt)
                except (KeyError, IndexError, ValueError):
                    title = chk.get("title", chk["name"])
                ident = ",".join(f"{k}={v}" for k, v in sorted(labels.items()))
                res.findings.append(FindingData(
                    key=f"promcheck:{chk['name']}:{ident}", title=title,
                    severity=chk.get("severity", "medium"),
                    category=chk.get("category", "reliability"), resource=ident,
                    evidence={"expr": chk["expr"], "labels": labels, "value": value},
                    remediation_hint=chk.get("hint", ""), target_repo=chk.get("repo", "")))
        return res


class LokiWatchScanner(Scanner):
    """Alert the first time a value is seen in a log stream.

    The classic use: SSH logins. A login from an address that has never logged in before
    pages immediately; known addresses stay quiet. The same mechanism covers new sudo
    users, new Grafana login IPs, reads of a honeytoken secret (from the audit log), etc.

    Options:
      watches:
        - name: ssh-login
          query: '{job="node-journal", unit="sshd.service"} |= "Accepted"'
          regex: 'Accepted \\S+ for (?P<user>\\S+) from (?P<ip>\\S+)'
          key: "{user}@{ip}"
          severity: critical
          learn_days: 7         # first N days only learn (no alerts)
          title: "New SSH login {user} from {ip}"
        - name: honeytoken
          query: '{job="kube-audit"} |= "aws-backup-credentials"'
          regex: '"username":"(?P<user>[^"]+)"'
          key: "{user}"
          always_alert: true    # every hit pages, not just new keys
          severity: critical
          title: "Honeytoken secret read by {user}"
    """

    name = "loki-watch"
    description = "First-seen detection over logs: new SSH login sources, honeytokens, ..."
    default_interval_minutes = 2

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        if not ctx.loki.enabled:
            res.errors.append("loki source not configured")
            return res
        minutes = max(5, int(ctx.options.get("lookback_minutes", 10)))
        for w in ctx.options.get("watches", []):
            name = w["name"]
            try:
                lines = ctx.loki.query_range(w["query"], minutes=minutes, limit=500)
            except Exception as e:  # noqa: BLE001
                res.errors.append(f"{name}: {e}")
                continue
            rx = re.compile(w["regex"])
            known = set(json.loads(ctx.state(self.name, f"{name}:known") or "[]"))
            started = ctx.state(self.name, f"{name}:started")
            if started is None:
                started = datetime.now(UTC).isoformat()
                ctx.set_state(self.name, f"{name}:started", started)
            learning = datetime.now(UTC) - datetime.fromisoformat(started) < timedelta(
                days=float(w.get("learn_days", 0)))
            new = False
            for line in lines:
                m = rx.search(line)
                if not m:
                    continue
                groups = {k: v or "" for k, v in m.groupdict().items()}
                key = w.get("key", "{0}").format(*m.groups(), **groups)
                first = key not in known
                if first:
                    known.add(key)
                    new = True
                if (first and not learning) or w.get("always_alert"):
                    title = w.get("title", f"{name}: {key}").format(**groups)
                    res.alerts.append(security_alert(
                        self.name, title, f"{title}\n\n{line[:500]}",
                        severity=w.get("severity", "critical"), watch=name, key=key[:120],
                        **{k: v[:100] for k, v in groups.items()}))
            if new:
                ctx.set_state(self.name, f"{name}:known", json.dumps(sorted(known)[-5000:]))
        return res


class HeadscaleScanner(Scanner):
    """Watches a headscale (self-hosted Tailscale) control server.

    A new node on your tailnet is a new machine with network access to everything the
    ACLs allow — page on it. Long-offline nodes (lost phones, old laptops) and missing ACL
    policies become findings.

    Options: url: http://headscale:8080, api_key: ${HEADSCALE_API_KEY}, stale_days: 30
    """

    name = "headscale"
    description = "New tailnet nodes (alert), stale nodes and missing ACL policy (findings)."
    default_interval_minutes = 5

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        url, key = ctx.options.get("url", "").rstrip("/"), ctx.options.get("api_key", "")
        if not url or not key:
            res.errors.append("headscale url/api_key not configured")
            res.complete = False
            return res
        h = {"Authorization": f"Bearer {key}"}
        try:
            nodes = httpx.get(f"{url}/api/v1/node", headers=h, timeout=15).json().get("nodes", [])
        except Exception as e:  # noqa: BLE001
            res.errors.append(str(e))
            res.complete = False
            return res
        current = {n.get("machineKey") or n.get("id"): n for n in nodes}
        prev_raw = ctx.state(self.name, "nodes")
        ctx.set_state(self.name, "nodes", json.dumps(sorted(current)))
        if prev_raw is not None:
            for mk in current.keys() - set(json.loads(prev_raw)):
                n = current[mk]
                res.alerts.append(security_alert(
                    self.name, "NewTailnetNode",
                    f"New node joined the tailnet: {n.get('givenName') or n.get('name')} "
                    f"(user {n.get('user', {}).get('name')}, IPs {n.get('ipAddresses')}).",
                    severity="critical", node_name=str(n.get("givenName") or n.get("name"))))
        stale_days = int(ctx.options.get("stale_days", 30))
        for n in nodes:
            seen = n.get("lastSeen")
            if not seen or n.get("online"):
                continue
            try:
                last = datetime.fromisoformat(seen.replace("Z", "+00:00"))
            except ValueError:
                continue
            age = (datetime.now(UTC) - last).days
            if age >= stale_days:
                name = n.get("givenName") or n.get("name")
                res.findings.append(FindingData(
                    key=f"headscale:stale:{name}", severity="medium", category="access",
                    title=f"Tailnet node {name} offline for {age} days", resource=str(name),
                    description="An offline node keeps its key. If the device was lost or "
                                "retired, anyone holding it can rejoin the tailnet.",
                    remediation_hint=f"headscale nodes delete --identifier {n.get('id')}"))
        try:
            pol = httpx.get(f"{url}/api/v1/policy", headers=h, timeout=15)
            body = pol.json() if pol.status_code == 200 else {}
            if not (body.get("policy") or "").strip():
                res.findings.append(FindingData(
                    key="headscale:no-acl", severity="high", category="access",
                    title="Tailnet has no ACL policy: every node can reach every port "
                          "on every other node", resource=url,
                    remediation_hint="Define a policy: admins → everything, servers → only "
                                     "the ports they need, phones → nothing but exit/DNS."))
        except Exception as e:  # noqa: BLE001
            res.errors.append(f"policy: {e}")
        return res


class GitHubScanner(Scanner):
    """Repository security hygiene for an owner (user or org).

    Findings: open Dependabot / secret-scanning / code-scanning alerts (critical & high),
    Dependabot or secret scanning disabled on active repos, public repos without secret
    scanning.

    Options: owner: my-org, token: ${GITHUB_TOKEN}, include_archived: false,
             repos: [optional explicit list], expect_dependabot: true (false when another
             tool such as Renovate watches dependencies)
    """

    name = "github"
    description = "Dependabot/secret-scanning alerts and settings across your repositories."
    default_interval_minutes = 720

    @staticmethod
    def _token_expiry(headers: httpx.Headers, res: ScanResult) -> None:
        """Fine-grained tokens report their expiry; warn two weeks ahead."""
        raw = headers.get("github-authentication-token-expiration")
        if not raw:
            return
        try:
            when = datetime.strptime(raw.replace(" UTC", " +0000"), "%Y-%m-%d %H:%M:%S %z")
        except ValueError:
            return
        days = (when - datetime.now(UTC)).days
        if days <= 14:
            res.findings.append(FindingData(
                key="github:token-expiry", title=f"GitHub token expires in {max(days, 0)} days",
                severity="high" if days <= 3 else "medium", category="config",
                resource="github token", evidence={"expires": raw},
                remediation_hint="Regenerate the fine-grained token (same settings) and "
                                 "update the secret aisoc reads GITHUB_TOKEN from."))

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        token, owner = ctx.options.get("token", ""), ctx.options.get("owner", "")
        if not token or not owner:
            res.errors.append("github owner/token not configured")
            res.complete = False
            return res
        h = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
        with httpx.Client(base_url="https://api.github.com", headers=h, timeout=30) as gh:
            repos = ctx.options.get("repos")
            if not repos:
                me_resp = gh.get("/user")
                me = me_resp.json().get("login")
                self._token_expiry(me_resp.headers, res)
                path: str | None = ("/user/repos?affiliation=owner&per_page=100" if me == owner
                                    else f"/orgs/{owner}/repos?per_page=100")
                listed: list[dict] = []
                while path:
                    page = gh.get(path)
                    listed += page.json()
                    path = page.links.get("next", {}).get("url")
                repos = [r for r in listed
                         if (ctx.options.get("include_archived") or not r.get("archived"))
                         and r["owner"]["login"] == owner]
            else:
                repos = [gh.get(f"/repos/{owner}/{r}").json() for r in repos]
            cutoff = datetime.now(UTC) - timedelta(days=180)
            for r in repos:
                full = r["full_name"]
                pushed = r.get("pushed_at")
                active = pushed and datetime.fromisoformat(pushed.replace("Z", "+00:00")) > cutoff
                secrets = gh.get(f"/repos/{full}/secret-scanning/alerts",
                                 params={"state": "open"})
                # `security_and_analysis` is only shown to admin tokens; a read-only token
                # learns it from the alerts endpoint, which answers 404 when scanning is off.
                status = ((r.get("security_and_analysis") or {}).get("secret_scanning")
                          or {}).get("status")
                off = status != "enabled" if status else secrets.status_code == 404
                if r.get("visibility") == "public" and off:
                    res.findings.append(FindingData(
                        key=f"github:secret-scanning-off:{full}", severity="medium",
                        category="supply-chain", resource=full,
                        title=f"Public repo {full} has secret scanning disabled",
                        remediation_hint="Settings → Code security: enable secret scanning "
                                         "and push protection (free for public repos)."))
                d = gh.get(f"/repos/{full}/dependabot/alerts", params={"state": "open",
                                                                      "per_page": 100})
                if d.status_code == 403 and active and ctx.options.get("expect_dependabot", True):
                    res.findings.append(FindingData(
                        key=f"github:dependabot-off:{full}", severity="low",
                        category="supply-chain", resource=full,
                        title=f"Dependabot alerts are disabled on {full}"))
                elif d.status_code == 200:
                    alerts = d.json()
                    bad = [a for a in alerts if a.get("security_advisory", {})
                           .get("severity") in ("critical", "high")]
                    if bad:
                        worst = "critical" if any(a["security_advisory"]["severity"] ==
                                                  "critical" for a in bad) else "high"
                        res.findings.append(FindingData(
                            key=f"github:dependabot:{full}", severity=worst,
                            category="vulnerability", resource=full,
                            target_repo=r["name"],
                            title=f"{full}: {len(bad)} open critical/high Dependabot alerts",
                            evidence={"alerts": [{
                                "package": a["dependency"]["package"]["name"],
                                "manifest": a["dependency"].get("manifest_path"),
                                "severity": a["security_advisory"]["severity"],
                                "summary": a["security_advisory"]["summary"][:120],
                                "patched": (a.get("security_vulnerability") or {})
                                .get("first_patched_version")} for a in bad[:20]]}))
                if secrets.status_code == 200 and secrets.json():
                    res.findings.append(FindingData(
                        key=f"github:leaked-secret:{full}", severity="critical",
                        category="secret", resource=full,
                        title=f"{full}: {len(secrets.json())} open secret-scanning alerts",
                        evidence={"types": sorted({a.get("secret_type_display_name", "?")
                                                   for a in secrets.json()})},
                        remediation_hint="Revoke/rotate the credential first, then remove it "
                                         "from history if the repo is public."))
        return res
