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

# Public, documented placeholder credentials (emulators, examples) — not secrets.
WELL_KNOWN_TEST_SECRETS = ("devstoreaccount1",  # Azurite storage emulator
                           "AKIAIOSFODNN7EXAMPLE")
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
            target = next((n for rx, n in routes.items() if rx.search(image)), "")
            report, err = run_trivy(image, creds, o.get("server", ""), allowed)
            if err:
                res.errors.append(err)
                res.complete = False
                continue
            f = cve_finding(report, f"trivy-image:{image.rsplit(':', 1)[0]}", image, target)
            if f:
                res.findings.append(f)
        return res


def run_trivy(image: str, creds: dict, server: str, severities: list[str],
              scanners: str = "vuln", insecure: bool = False) -> tuple[dict, str]:
    """Run trivy against one image. Returns (report, error)."""
    registry = image.split("/", 1)[0]
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "/tmp"),
           "TRIVY_NO_PROGRESS": "true", "TRIVY_CACHE_DIR": "/tmp/trivy-cache"}
    if registry in creds:
        env["TRIVY_USERNAME"] = creds[registry].get("username", "")
        env["TRIVY_PASSWORD"] = creds[registry].get("password", "")
    cmd = ["trivy", "image", "--quiet", "--format", "json", "--scanners", scanners,
           "--ignore-unfixed", "--severity", ",".join(severities), "--timeout", "10m"]
    if server:
        cmd += ["--server", server]
    if insecure:
        cmd.append("--insecure")
        env["TRIVY_NON_SSL"] = "true"
    cmd.append(image)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env)
    except subprocess.TimeoutExpired:
        return {}, f"{image}: timeout"
    if p.returncode != 0:
        return {}, f"{image}: {p.stderr.strip()[-300:]}"
    return json.loads(p.stdout or "{}"), ""


def cve_finding(report: dict, key: str, image: str, target_repo: str = "",
                resource: str = "", title_prefix: str = "") -> FindingData | None:
    vulns = {}
    for r in report.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            vulns[v["VulnerabilityID"]] = dict(v, Target=r.get("Target", ""))
    if not vulns:
        return None
    counts: dict[str, int] = {}
    for v in vulns.values():
        counts[v["Severity"]] = counts.get(v["Severity"], 0) + 1
    worst = min(ORDER.index(s) for s in counts)
    top = sorted(vulns.values(), key=lambda v: ORDER.index(v["Severity"]))[:15]
    summary = ", ".join(f"{counts[s]} {s.lower()}" for s in ORDER if s in counts)
    return FindingData(
        key=key, title=f"{title_prefix}{image}: {summary} fixable vulnerabilities",
        severity=SEV[ORDER[worst]], category="vulnerability", resource=resource or image,
        target_repo=target_repo,
        evidence={"image": image, "counts": counts, "top": [
            {"id": v["VulnerabilityID"], "pkg": v.get("PkgName"),
             "installed": v.get("InstalledVersion"), "fixed": v.get("FixedVersion"),
             "severity": v["Severity"], "path": v.get("PkgPath") or v["Target"],
             "title": (v.get("Title") or "")[:120]} for v in top]},
        remediation_hint="Bump the affected packages/base image and rebuild; check "
                         "`path` — bundled tools (npm, pip) are often removable.")


def secret_findings(report: dict, key_prefix: str, image: str, target_repo: str = "",
                    resource: str = "") -> list[FindingData]:
    """Secrets baked into image layers. The secret itself never goes into the finding."""
    out = []
    for r in report.get("Results") or []:
        for sec in r.get("Secrets") or []:
            rule = sec.get("RuleID", "secret")
            if any(k in str(sec.get("Match", "")) for k in WELL_KNOWN_TEST_SECRETS):
                continue
            out.append(FindingData(
                key=f"{key_prefix}:secret:{r.get('Target', '')}:{rule}",
                title=f"{image}: {sec.get('Title') or rule} in {r.get('Target', '?')}",
                severity=SEV.get(sec.get("Severity", "HIGH"), "high"), category="secret",
                resource=resource or image, target_repo=target_repo,
                evidence={"image": image, "file": r.get("Target"), "rule": rule,
                          "line": sec.get("StartLine")},
                remediation_hint="Remove the file/value from the image (.dockerignore, "
                                 "multi-stage build), rotate the credential, rebuild."))
    return out


def misconfig_findings(report: dict, key_prefix: str, image: str, target_repo: str = "",
                       resource: str = "") -> list[FindingData]:
    out = []
    for r in report.get("Results") or []:
        for m in r.get("Misconfigurations") or []:
            if m.get("Status") == "PASS":
                continue
            out.append(FindingData(
                key=f"{key_prefix}:misconfig:{m.get('ID')}",
                title=f"{image}: {m.get('Title') or m.get('ID')}",
                severity=SEV.get(m.get("Severity", "MEDIUM"), "medium"), category="hardening",
                resource=resource or image, target_repo=target_repo,
                evidence={"image": image, "id": m.get("ID"), "message": m.get("Message")},
                remediation_hint=m.get("Resolution") or ""))
    return out
