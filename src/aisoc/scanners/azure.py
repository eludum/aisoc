"""Azure: what actually runs in Container Apps (and the data services next to them).

For every Container App and Container Apps Job in the configured subscriptions:

* the **exact running image** of every container is scanned with trivy — vulnerabilities,
  secrets baked into layers, and image misconfigurations (root user …);
* configuration: plain-text secrets in env vars, HTTP allowed on external ingress, `latest`
  tags, missing health probes, latest revision not ready / app not running, and running
  images older than `stale_days` (built before recent base-image patches);
* PostgreSQL flexible servers open to the internet or to all of Azure, and storage
  accounts with public blob access or old TLS.

Authentication: one read-only service principal per tenant (client credentials). The
`Reader` role on the subscription or the resource groups is enough; it cannot read secret
values, and the scanner never needs them.

Options:
  tenants:
    - name: client-a
      tenant_id: ...
      client_id: ...
      client_secret: ${AZURE_CLIENT_A_SECRET}
      subscriptions: [<subscription id>]
      resource_groups: []          # optional filter
      target_repos: {"ghcr.io/org/app": app}   # image regex -> repo, for fix PRs
  server: http://trivy-service.trivy-system:4954    # optional trivy server
  credentials: {"ghcr.io": {"username": ..., "password": ...}}
  min_severity: HIGH
  stale_days: 45
  detail: true                     # also secret + misconfig scanning of images
"""

from __future__ import annotations

import re
import shutil
from datetime import UTC, datetime
from typing import Any

import httpx

from .base import FindingData, ScanContext, Scanner, ScanResult
from .images import Registry, split_image
from .trivy_image import ORDER, cve_finding, misconfig_findings, run_trivy, secret_findings

ARM = "https://management.azure.com"
SECRET_NAME = re.compile(r"(secret|password|passwd|token|api[_-]?key|private[_-]?key|"
                         r"conn(ection)?[_-]?str|credential|sas)", re.I)


class AzureClient:
    def __init__(self, tenant_id: str, client_id: str, client_secret: str) -> None:
        r = httpx.post(f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
                       data={"grant_type": "client_credentials", "client_id": client_id,
                             "client_secret": client_secret,
                             "scope": f"{ARM}/.default"}, timeout=30)
        r.raise_for_status()
        self.http = httpx.Client(base_url=ARM, timeout=60, headers={
            "Authorization": f"Bearer {r.json()['access_token']}"})

    def list(self, path: str, api: str) -> list[dict[str, Any]]:
        url: str | None = f"{path}?api-version={api}"
        out: list[dict[str, Any]] = []
        while url:
            r = self.http.get(url)
            if r.status_code == 404:
                return out
            r.raise_for_status()
            body = r.json()
            out += body.get("value", [])
            url = body.get("nextLink")
        return out

    def close(self) -> None:
        self.http.close()


def _rg(resource_id: str) -> str:
    m = re.search(r"/resourceGroups/([^/]+)/", resource_id, re.I)
    return m.group(1) if m else ""


class AzureScanner(Scanner):
    name = "azure"
    description = ("Azure Container Apps: deep scan of the running images, app "
                   "configuration, and exposed databases/storage.")
    default_interval_minutes = 720

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        o = ctx.options
        tenants = o.get("tenants") or []
        if not tenants:
            res.errors.append("no tenants configured")
            res.complete = False
            return res
        creds = o.get("credentials") or {}
        reg = Registry({k: (v["username"], v["password"]) for k, v in creds.items()
                        if v.get("username")})
        floor = str(o.get("min_severity", "HIGH")).upper()
        severities = ORDER[: ORDER.index(floor) + 1]
        scanners = "vuln,secret,misconfig" if o.get("detail", True) else "vuln"
        has_trivy = shutil.which("trivy") is not None
        if not has_trivy:
            res.errors.append("trivy binary not found; image scanning skipped")
        reports: dict[str, tuple[dict, str]] = {}

        for t in tenants:
            tname = t.get("name") or t.get("tenant_id", "?")
            if not t.get("client_secret"):
                res.errors.append(f"{tname}: no client_secret configured")
                res.complete = False
                continue
            try:
                az = AzureClient(t["tenant_id"], t["client_id"], t["client_secret"])
            except Exception as e:  # noqa: BLE001
                res.errors.append(f"{tname}: login failed: {e}")
                res.complete = False
                continue
            routes = {re.compile(k): v for k, v in (t.get("target_repos") or {}).items()}
            rgs = {g.lower() for g in t.get("resource_groups") or []}
            try:
                for sub in t.get("subscriptions") or []:
                    base = f"/subscriptions/{sub}/providers"
                    apps = (az.list(f"{base}/Microsoft.App/containerApps", "2024-03-01")
                            + az.list(f"{base}/Microsoft.App/jobs", "2024-03-01"))
                    for app in apps:
                        if rgs and _rg(app["id"]).lower() not in rgs:
                            continue
                        self._app(res, tname, app, routes, reg, o, has_trivy, creds,
                                  severities, scanners, reports)
                    self._postgres(res, az, tname, base, rgs)
                    self._storage(res, az, tname, base, rgs)
            except Exception as e:  # noqa: BLE001
                res.errors.append(f"{tname}: {e}")
                res.complete = False
            finally:
                az.close()
        return res

    # ----------------------------------------------------------------- apps
    def _app(self, res: ScanResult, tname: str, app: dict, routes: dict, reg: Registry,
             o: dict, has_trivy: bool, creds: dict, severities: list[str], scanners: str,
             reports: dict) -> None:
        props = app.get("properties") or {}
        name = app["name"]
        kind = "job" if app.get("type", "").lower().endswith("/jobs") else "app"
        res_name = f"azure:{tname}/{name}"
        cfg = props.get("configuration") or {}
        template = props.get("template") or {}
        containers = (template.get("containers") or []) + (template.get("initContainers") or [])

        def add(key: str, **kw: Any) -> None:
            res.findings.append(FindingData(key=f"azure:{tname}:{name}:{key}",
                                            resource=res_name, **kw))

        target = ""
        for c in containers:
            image = c.get("image", "")
            target = target or next((n for rx, n in routes.items() if rx.search(image)), "")
        # --- runtime state
        if kind == "app":
            if props.get("runningStatus") not in (None, "Running"):
                add("not-running", title=f"{name} ({tname}) is {props.get('runningStatus')}",
                    severity="high", category="availability",
                    evidence={"runningStatus": props.get("runningStatus")})
            latest, ready = props.get("latestRevisionName"), props.get("latestReadyRevisionName")
            if latest and ready and latest != ready:
                add("revision-not-ready",
                    title=f"{name} ({tname}): latest revision {latest} is not ready "
                          f"(traffic still on {ready})",
                    severity="high", category="availability",
                    evidence={"latest": latest, "ready": ready},
                    remediation_hint="Check the revision's system/console logs; the last "
                                     "deploy did not come up.")
        # --- configuration
        ingress = cfg.get("ingress") or {}
        if ingress.get("external") and ingress.get("allowInsecure"):
            add("insecure-ingress", title=f"{name} ({tname}): external ingress allows plain HTTP",
                severity="medium", category="hardening",
                remediation_hint="Set ingress.allowInsecure: false (HTTP then redirects).")
        for c in containers:
            cname = c.get("name", "")
            for env in c.get("env") or []:
                if env.get("value") and SECRET_NAME.search(env.get("name", "")):
                    add(f"plain-secret:{cname}:{env['name']}",
                        title=f"{name} ({tname}): {env['name']} is a plain env value, "
                              f"not a secret reference",
                        severity="high", category="secret", target_repo=target,
                        evidence={"container": cname, "env": env["name"]},
                        remediation_hint="Move it to a Container Apps secret (or Key Vault "
                                         "reference) and use secretRef; rotate it, since "
                                         "anyone with Reader on the app could see it.")
            image = c.get("image", "")
            if image.endswith(":latest") or ":" not in image.rsplit("/", 1)[-1]:
                add(f"latest:{cname}", title=f"{name} ({tname}): runs mutable tag {image}",
                    severity="medium", category="hardening", target_repo=target,
                    remediation_hint="Deploy immutable tags (commit SHA) so rollbacks and "
                                     "scans refer to exactly what runs.")
            # With ingress, Azure adds default TCP probes to the main (first) container itself.
            main = template.get("containers") or []
            if (kind == "app" and not c.get("probes") and c in main
                    and not (ingress and c is main[0])):
                add(f"no-probes:{cname}", title=f"{name} ({tname}): no health probes on {cname}",
                    severity="low", category="reliability", target_repo=target,
                    remediation_hint="Add liveness/readiness probes so broken revisions do "
                                     "not take traffic.")
            # --- image age + deep scan
            try:
                registry, repo, tag = split_image(image)
                created = reg.created(registry, repo, tag)
            except Exception:  # noqa: BLE001
                created = None
            stale = int(o.get("stale_days", 45))
            if created is not None:
                age = (datetime.now(UTC) - created).days
                if age > stale:
                    add(f"stale:{cname}",
                        title=f"{name} ({tname}): running image is {age} days old",
                        severity="medium", category="vulnerability", target_repo=target,
                        evidence={"image": image, "built": created.isoformat()},
                        remediation_hint="Rebuild and redeploy to pick up base-image and "
                                         "dependency patches.")
            if not has_trivy or not image:
                continue
            if image not in reports:
                reports[image] = run_trivy(image, creds, o.get("server", ""), severities,
                                           scanners)
            report, err = reports[image]
            if err:
                res.errors.append(f"{tname}/{name}: {err}")
                res.complete = False
                continue
            key = f"azure:{tname}:{name}:{cname}"
            f = cve_finding(report, f"{key}:cve", image, target, res_name,
                            title_prefix=f"{name} ({tname}) runs ")
            if f:
                res.findings.append(f)
            res.findings += secret_findings(report, key, image, target, res_name)
            res.findings += misconfig_findings(report, key, image, target, res_name)

    # ------------------------------------------------------------ data stores
    def _postgres(self, res: ScanResult, az: AzureClient, tname: str, base: str,
                  rgs: set[str]) -> None:
        for srv in az.list(f"{base}/Microsoft.DBforPostgreSQL/flexibleServers", "2022-12-01"):
            if rgs and _rg(srv["id"]).lower() not in rgs:
                continue
            name = srv["name"]
            net = (srv.get("properties") or {}).get("network") or {}
            if net.get("publicNetworkAccess") != "Enabled":
                continue
            for rule in az.list(f"{srv['id']}/firewallRules", "2022-12-01"):
                p = rule.get("properties") or {}
                start, end = p.get("startIpAddress"), p.get("endIpAddress")
                if start == "0.0.0.0" and end == "255.255.255.255":  # noqa: S104
                    sev, what = "critical", "the whole internet"
                elif start == "0.0.0.0" and end == "0.0.0.0":  # noqa: S104
                    sev, what = "medium", "every Azure service (any tenant)"
                else:
                    continue
                res.findings.append(FindingData(
                    key=f"azure:{tname}:pg:{name}:{rule['name']}",
                    title=f"PostgreSQL {name} ({tname}) is open to {what}",
                    severity=sev, category="exposure", resource=f"azure:{tname}/{name}",
                    evidence={"rule": rule["name"], "start": start, "end": end},
                    remediation_hint="Restrict the firewall to the app's outbound IPs, or "
                                     "use VNet integration / private access."))

    def _storage(self, res: ScanResult, az: AzureClient, tname: str, base: str,
                 rgs: set[str]) -> None:
        for acc in az.list(f"{base}/Microsoft.Storage/storageAccounts", "2023-05-01"):
            if rgs and _rg(acc["id"]).lower() not in rgs:
                continue
            p = acc.get("properties") or {}
            name = acc["name"]
            if p.get("allowBlobPublicAccess"):
                res.findings.append(FindingData(
                    key=f"azure:{tname}:storage:{name}:public-blob",
                    title=f"Storage account {name} ({tname}) allows public blob access",
                    severity="medium", category="exposure", resource=f"azure:{tname}/{name}",
                    remediation_hint="Disable 'Allow Blob anonymous access' unless a "
                                     "container is meant to be public."))
            if p.get("minimumTlsVersion") in ("TLS1_0", "TLS1_1"):
                res.findings.append(FindingData(
                    key=f"azure:{tname}:storage:{name}:tls",
                    title=f"Storage account {name} ({tname}) accepts {p['minimumTlsVersion']}",
                    severity="medium", category="hardening", resource=f"azure:{tname}/{name}",
                    remediation_hint="Set minimum TLS version to 1.2."))
