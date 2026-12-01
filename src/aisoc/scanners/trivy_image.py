"""CVE scanning of images that do not run in the cluster (PaaS apps, CI artefacts).

trivy-operator covers what runs in Kubernetes; this covers the rest — e.g. images deployed
to a managed container platform. It shells out to the `trivy` binary bundled in the aisoc
image, preferably in client/server mode against trivy-operator's built-in server so no
vulnerability database has to be downloaded.

Options:
  images: ["ghcr.io/org/app:main"]   or  ["ghcr.io/org/app:<newest main-*>"] — see `resolve`
  server: http://trivy-service.trivy-system:4954   (optional; standalone mode otherwise)
  min_severity: HIGH
  credentials: {"ghcr.io": {"username": ..., "password": ...}}
  image_repos: {"regex": "repo name"}
  resolve: {"ghcr.io/org/app": "^main-"}   # scan the newest tag matching the regex
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess

from .base import FindingData, ScanContext, Scanner, ScanResult
from .images import Registry, split_image

ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low",
       "UNKNOWN": "info"}


class TrivyImageScanner(Scanner):
    name = "trivy-image"
    description = "Fixable CVEs in images outside the cluster (PaaS, CI), via trivy."
    default_interval_minutes = 720

    def _resolve(self, ctx: ScanContext, reg: Registry) -> list[str]:
        images = list(ctx.options.get("images", []))
        for repo_ref, pattern in (ctx.options.get("resolve") or {}).items():
            registry, repo, _ = split_image(f"{repo_ref}:x")
            rx = re.compile(pattern)
            tags = [t for t in reg.tags(registry, repo) if rx.search(t)]
            if not tags:
                self.errors.append(f"{repo_ref}: no tags match {pattern!r}")
                continue
            # Registry tag lists are lexical, not chronological: date them all (bounded).
            dated = [(reg.created(registry, repo, t), t) for t in tags[-80:]]
            dated = [d for d in dated if d[0] is not None]
            if dated:
                images.append(f"{repo_ref}:{max(dated)[1]}")
        return images

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        self.errors = res.errors
        if shutil.which("trivy") is None:
            res.errors.append("trivy binary not found")
            res.complete = False
            return res
        o = ctx.options
        creds = o.get("credentials") or {}
        reg = Registry({k: (v["username"], v["password"]) for k, v in creds.items()
                        if v.get("username")})
        floor = o.get("min_severity", "HIGH").upper()
        allowed = ORDER[: ORDER.index(floor) + 1]
        routes = {re.compile(k): v for k, v in (o.get("image_repos") or {}).items()}
        for image in self._resolve(ctx, reg):
            registry = image.split("/", 1)[0]
            env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "/tmp"),
                   "TRIVY_NO_PROGRESS": "true", "TRIVY_CACHE_DIR": "/tmp/trivy-cache"}
            if registry in creds:
                env["TRIVY_USERNAME"] = creds[registry].get("username", "")
                env["TRIVY_PASSWORD"] = creds[registry].get("password", "")
            cmd = ["trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln",
                   "--ignore-unfixed", "--severity", ",".join(allowed), "--timeout", "10m"]
            if o.get("server"):
                cmd += ["--server", o["server"]]
            cmd.append(image)
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env)
            except subprocess.TimeoutExpired:
                res.errors.append(f"{image}: timeout")
                res.complete = False
                continue
            if p.returncode != 0:
                res.errors.append(f"{image}: {p.stderr.strip()[-300:]}")
                res.complete = False
                continue
            report = json.loads(p.stdout or "{}")
            vulns = {}
            for r in report.get("Results") or []:
                for v in r.get("Vulnerabilities") or []:
                    vulns[v["VulnerabilityID"]] = dict(v, Target=r.get("Target", ""))
            if not vulns:
                continue
            counts: dict[str, int] = {}
            for v in vulns.values():
                counts[v["Severity"]] = counts.get(v["Severity"], 0) + 1
            worst = min(ORDER.index(s) for s in counts)
            top = sorted(vulns.values(), key=lambda v: ORDER.index(v["Severity"]))[:15]
            summary = ", ".join(f"{counts[s]} {s.lower()}" for s in ORDER if s in counts)
            res.findings.append(FindingData(
                key=f"trivy-image:{image.rsplit(':', 1)[0]}",
                title=f"{image}: {summary} fixable vulnerabilities",
                severity=SEV[ORDER[worst]], category="vulnerability", resource=image,
                target_repo=next((n for rx, n in routes.items() if rx.search(image)), ""),
                evidence={"counts": counts, "top": [
                    {"id": v["VulnerabilityID"], "pkg": v.get("PkgName"),
                     "installed": v.get("InstalledVersion"), "fixed": v.get("FixedVersion"),
                     "severity": v["Severity"], "path": v.get("PkgPath") or v["Target"],
                     "title": (v.get("Title") or "")[:120]} for v in top]},
                remediation_hint="Bump the affected packages/base image and rebuild; check "
                                 "`path` — bundled tools (npm, pip) are often removable."))
        return res
