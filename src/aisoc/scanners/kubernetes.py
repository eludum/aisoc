"""Kubernetes scanners: posture, drift, and trivy-operator reports."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from .base import FindingData, ScanContext, Scanner, ScanResult, security_alert

SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}
DEFAULT_ADMIN_SUBJECTS = {"Group//system:masters"}


def _containers(pod_spec: dict) -> list[dict]:
    return (pod_spec.get("initContainers") or []) + (pod_spec.get("containers") or [])


def _owner(obj: dict) -> str:
    """Stable workload identity: Deployment/StatefulSet/... name rather than pod name."""
    meta = obj.get("metadata", {})
    for ref in meta.get("ownerReferences") or []:
        name = ref.get("name", "")
        if ref.get("kind") == "ReplicaSet":
            name = re.sub(r"-[a-z0-9]{8,10}$", "", name)
            return f"Deployment/{name}"
        if ref.get("kind") == "Job":
            return f"CronJob/{re.sub(r'-[0-9]{6,}$', '', name)}"
        return f"{ref.get('kind')}/{name}"
    return f"Pod/{meta.get('name')}"


def _image_tag(image: str) -> str:
    if "@" in image:
        return "digest"
    last = image.rsplit("/", 1)[-1]
    return last.split(":", 1)[1] if ":" in last else "latest"


class PostureScanner(Scanner):
    """Cluster hardening checks that need nothing but read access to the API.

    Options:
      allow_privileged:   ["namespace/Kind/name", ...] workloads allowed to be privileged
      allow_host_network: same, for hostNetwork/hostPID
      ignore_namespaces:  namespaces to skip entirely
    """

    name = "k8s-posture"
    description = "Privileged/host-network pods, mutable image tags, missing limits, " \
                  "namespaces without NetworkPolicy or Pod Security, extra cluster-admins."
    default_interval_minutes = 60

    def scan(self, ctx: ScanContext) -> ScanResult:
        k = ctx.kube
        res = ScanResult()
        if not k.enabled:
            res.errors.append("kubernetes source not available")
            res.complete = False
            return res
        opts = ctx.options
        allow_priv = set(opts.get("allow_privileged", []))
        allow_hostnet = set(opts.get("allow_host_network", []))
        ignore_ns = set(opts.get("ignore_namespaces", []))
        repo = opts.get("target_repo", "")

        pods = k.list("/api/v1/pods")
        seen_workloads: set[str] = set()
        now = datetime.now(UTC)
        for p in pods:
            meta, spec = p["metadata"], p.get("spec", {})
            ns = meta["namespace"]
            if ns in ignore_ns:
                continue
            wl = f"{ns}/{_owner(p)}"
            phase = p.get("status", {}).get("phase")
            # Leftover completed debug pods (kubectl node-shell, ad-hoc runs).
            if phase in ("Succeeded", "Failed") and _owner(p).startswith("Pod/"):
                created = datetime.fromisoformat(meta["creationTimestamp"].replace("Z", "+00:00"))
                if now - created > timedelta(days=7):
                    priv = any((c.get("securityContext") or {}).get("privileged")
                               for c in _containers(spec))
                    res.findings.append(FindingData(
                        key=f"k8s-posture:stale-pod:{ns}/{meta['name']}",
                        title=f"Stale {'privileged ' if priv else ''}pod {ns}/{meta['name']} "
                              f"({phase}, {(now - created).days}d old)",
                        severity="medium" if priv else "low", resource=f"{ns}/{meta['name']}",
                        description="A finished bare pod is still present. Debug pods "
                                    "(node-shell, kubectl run) are often privileged and keep "
                                    "their spec around for anyone who can read pods.",
                        remediation_hint=f"kubectl -n {ns} delete pod {meta['name']}"))
                continue
            if wl in seen_workloads:
                continue
            seen_workloads.add(wl)
            privileged = [c["name"] for c in _containers(spec)
                          if (c.get("securityContext") or {}).get("privileged")]
            if privileged and wl not in allow_priv and ns not in SYSTEM_NAMESPACES:
                res.findings.append(FindingData(
                    key=f"k8s-posture:privileged:{wl}", severity="high", resource=wl,
                    title=f"Privileged container in {wl}", target_repo=repo,
                    evidence={"containers": privileged},
                    description="A privileged container can take over its node.",
                    remediation_hint="Drop `privileged: true`; grant only the capabilities "
                                     "needed, or add the workload to allow_privileged."))
            if (spec.get("hostNetwork") or spec.get("hostPID")) and wl not in allow_hostnet \
                    and ns not in SYSTEM_NAMESPACES:
                res.findings.append(FindingData(
                    key=f"k8s-posture:host-namespace:{wl}", severity="medium", resource=wl,
                    title=f"{wl} shares the host network/PID namespace", target_repo=repo,
                    evidence={"hostNetwork": spec.get("hostNetwork", False),
                              "hostPID": spec.get("hostPID", False)}))
            for c in _containers(spec):
                if _image_tag(c.get("image", "")) == "latest":
                    res.findings.append(FindingData(
                        key=f"k8s-posture:latest:{wl}:{c['name']}", severity="medium",
                        resource=wl, category="supply-chain", target_repo=repo,
                        title=f"{wl} runs a mutable tag: {c['image']}",
                        description="`:latest` (or no tag) means what runs is whatever the "
                                    "registry served last; a registry compromise or an "
                                    "accidental push changes production silently, and "
                                    "rollbacks are guesswork.",
                        remediation_hint="Pin a version tag, ideally plus @sha256 digest."))
                limits = (c.get("resources") or {}).get("limits") or {}
                if "memory" not in limits and ns not in SYSTEM_NAMESPACES:
                    res.findings.append(FindingData(
                        key=f"k8s-posture:no-mem-limit:{wl}:{c['name']}", severity="low",
                        resource=wl, category="reliability", target_repo=repo,
                        title=f"{wl}/{c['name']} has no memory limit",
                        remediation_hint="Set resources.limits.memory so a leak is contained "
                                         "to the pod instead of taking the node down."))

        # Namespaces: NetworkPolicy + Pod Security Admission.
        netpols = k.list("/apis/networking.k8s.io/v1/networkpolicies")
        ns_with_np = {n["metadata"]["namespace"] for n in netpols}
        for ns in k.list("/api/v1/namespaces"):
            name = ns["metadata"]["name"]
            if name in SYSTEM_NAMESPACES or name in ignore_ns or name == "default":
                continue
            labels = ns["metadata"].get("labels") or {}
            if name not in ns_with_np:
                res.findings.append(FindingData(
                    key=f"k8s-posture:no-netpol:{name}", severity="medium", resource=name,
                    title=f"Namespace {name} has no NetworkPolicy", target_repo=repo,
                    description="Every pod in the cluster can reach every pod here (and "
                                "pods here can reach anything, including databases and the "
                                "registry). One compromised pod is a foothold everywhere.",
                    remediation_hint="Add a default-deny ingress policy plus explicit allows."))
            if not any(key.startswith("pod-security.kubernetes.io/enforce") for key in labels):
                res.findings.append(FindingData(
                    key=f"k8s-posture:no-psa:{name}", severity="low", resource=name,
                    title=f"Namespace {name} has no Pod Security enforcement", target_repo=repo,
                    remediation_hint="Label the namespace pod-security.kubernetes.io/enforce="
                                     "baseline (or restricted) after checking the workloads."))

        # Extra cluster-admin subjects.
        for b in k.list("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"):
            if b.get("roleRef", {}).get("name") != "cluster-admin":
                continue
            for sub in b.get("subjects") or []:
                ident = f"{sub.get('kind')}/{sub.get('namespace', '')}/{sub.get('name')}"
                if ident in DEFAULT_ADMIN_SUBJECTS or b["metadata"]["name"].startswith("helm-"):
                    continue
                res.findings.append(FindingData(
                    key=f"k8s-posture:cluster-admin:{b['metadata']['name']}:{ident}",
                    severity="high", resource=ident,
                    title=f"{ident} is cluster-admin via {b['metadata']['name']}",
                    remediation_hint="Replace with a narrowly scoped Role/ClusterRole."))
        return res


# --------------------------------------------------------------------------- drift
DRIFT_QUERIES: dict[str, str] = {
    "cluster-admin-binding": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
    "mutating-webhook": "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations",
    "validating-webhook":
        "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
    "service": "/api/v1/services",
    "daemonset": "/apis/apps/v1/daemonsets",
    "ingress": "/apis/networking.k8s.io/v1/ingresses",
    "ingressroute": "/apis/traefik.io/v1alpha1/ingressroutes",
    "namespace": "/api/v1/namespaces",
    "node": "/api/v1/nodes",
}


def _drift_items(kind: str, objs: list[dict]) -> dict[str, str]:
    """Reduce objects to {identity: fingerprint-of-security-relevant-fields}."""
    out: dict[str, str] = {}
    for o in objs:
        m = o.get("metadata", {})
        ident = f"{m.get('namespace', '')}/{m.get('name')}"
        if kind == "cluster-admin-binding":
            if o.get("roleRef", {}).get("name") not in ("cluster-admin", "admin", "edit"):
                continue
            rel: Any = {"role": o["roleRef"]["name"], "subjects": o.get("subjects")}
        elif kind == "service":
            if o.get("spec", {}).get("type") not in ("NodePort", "LoadBalancer"):
                continue
            rel = {"type": o["spec"]["type"],
                   "ports": [(p.get("port"), p.get("nodePort")) for p in o["spec"].get("ports", [])]}
        elif kind in ("ingress", "ingressroute"):
            rel = o.get("spec", {}).get("rules") or [r.get("match") for r in
                                                     o.get("spec", {}).get("routes", [])]
        elif kind == "daemonset":
            tpl = o.get("spec", {}).get("template", {}).get("spec", {})
            rel = {"images": sorted(c.get("image", "") for c in tpl.get("containers", [])),
                   "hostNetwork": tpl.get("hostNetwork", False)}
        elif kind in ("mutating-webhook", "validating-webhook"):
            rel = [(w.get("name"), (w.get("clientConfig") or {}).get("url"),
                    ((w.get("clientConfig") or {}).get("service") or {}).get("name"))
                   for w in o.get("webhooks") or []]
        else:
            rel = ident
        out[ident] = hashlib.sha256(json.dumps(rel, sort_keys=True, default=str)
                                    .encode()).hexdigest()[:16]
    return out


class DriftScanner(Scanner):
    """Pages when security-relevant cluster objects appear or change.

    The first run records a baseline silently. Afterwards any *new or changed*
    admin binding, admission webhook, public Service, DaemonSet, ingress route, namespace
    or node raises an alert. These are exactly the persistence and exposure moves an
    attacker makes after getting in — and also what an operator does on purpose, which is
    why it's an alert you acknowledge rather than a finding.
    """

    name = "k8s-drift"
    description = "Alerts on new/changed admin bindings, webhooks, public services, " \
                  "DaemonSets, ingress routes, namespaces and nodes."
    default_interval_minutes = 5

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        if not ctx.kube.enabled:
            res.errors.append("kubernetes source not available")
            return res
        kinds = ctx.options.get("kinds") or list(DRIFT_QUERIES)
        for kind in kinds:
            try:
                current = _drift_items(kind, ctx.kube.list(DRIFT_QUERIES[kind]))
            except Exception as e:  # noqa: BLE001
                res.errors.append(f"{kind}: {e}")
                continue
            prev_raw = ctx.state(self.name, kind)
            ctx.set_state(self.name, kind, json.dumps(current))
            if prev_raw is None:
                continue  # baseline
            prev = json.loads(prev_raw)
            for ident, fp in current.items():
                if ident not in prev:
                    change = "added"
                elif prev[ident] != fp:
                    change = "changed"
                else:
                    continue
                sev = "critical" if kind in ("cluster-admin-binding", "mutating-webhook") \
                    else "high"
                res.alerts.append(security_alert(
                    self.name, f"ClusterDrift {kind} {change}",
                    f"{kind} {ident} was {change}. If this was not a deliberate change, "
                    f"treat it as a possible intrusion.", severity=sev,
                    kind=kind, object=ident, change=change))
            for ident in prev.keys() - current.keys():
                if kind in ("node",):
                    res.alerts.append(security_alert(
                        self.name, f"ClusterDrift {kind} removed", f"{kind} {ident} removed",
                        severity="high", kind=kind, object=ident, change="removed"))
        return res


# --------------------------------------------------------------------------- trivy
class TrivyOperatorScanner(Scanner):
    """Reads trivy-operator CRDs: vulnerability, config-audit, exposed-secret and RBAC reports.

    One finding per image (not per CVE): the actionable unit is "rebuild/bump this image".
    The evidence carries the worst CVEs with their fixed versions for the PR author.

    Options:
      min_severity: lowest CVE severity that creates a finding (default HIGH)
      ignore_unfixed: skip CVEs with no fixed version (default true)
      image_repos: {"<image repository regex>": "<repo name>"} for fix routing
    """

    name = "trivy-operator"
    description = "CVE, misconfiguration, exposed-secret and RBAC findings from trivy-operator."
    default_interval_minutes = 60

    SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low",
           "UNKNOWN": "info"}

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        if not ctx.kube.enabled:
            res.errors.append("kubernetes source not available")
            res.complete = False
            return res
        opts = ctx.options
        floor = opts.get("min_severity", "HIGH").upper()
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
        allowed = set(order[: order.index(floor) + 1])
        ignore_unfixed = opts.get("ignore_unfixed", True)
        routes = {re.compile(k): v for k, v in (opts.get("image_repos") or {}).items()}
        base = "/apis/aquasecurity.github.io/v1alpha1"

        by_image: dict[str, dict[str, Any]] = {}
        for r in ctx.kube.list(f"{base}/vulnerabilityreports"):
            art = r.get("report", {}).get("artifact", {})
            reg = r.get("report", {}).get("registry", {}).get("server", "")
            image = f"{reg + '/' if reg else ''}{art.get('repository')}:{art.get('tag')}"
            entry = by_image.setdefault(image, {"vulns": {}, "workloads": set()})
            labels = r["metadata"].get("labels", {})
            entry["workloads"].add(f"{r['metadata']['namespace']}/"
                                   f"{labels.get('trivy-operator.resource.kind')}/"
                                   f"{labels.get('trivy-operator.resource.name')}")
            for v in r.get("report", {}).get("vulnerabilities") or []:
                if v.get("severity") not in allowed:
                    continue
                if ignore_unfixed and not v.get("fixedVersion"):
                    continue
                entry["vulns"][v["vulnerabilityID"]] = v
        for image, entry in by_image.items():
            vulns = list(entry["vulns"].values())
            if not vulns:
                continue
            worst = min(order.index(v["severity"]) for v in vulns)
            counts: dict[str, int] = {}
            for v in vulns:
                counts[v["severity"]] = counts.get(v["severity"], 0) + 1
            top = sorted(vulns, key=lambda v: (order.index(v["severity"]),
                                               -(v.get("score") or 0)))[:15]
            repo = next((name for rx, name in routes.items() if rx.search(image)), "")
            summary = ", ".join(f"{n} {s.lower()}" for s, n in sorted(
                counts.items(), key=lambda kv: order.index(kv[0])))
            res.findings.append(FindingData(
                key=f"trivy:vuln:{image.rsplit(':', 1)[0]}",
                title=f"{image}: {summary} fixable vulnerabilities",
                severity=self.SEV[order[worst]], category="vulnerability", resource=image,
                target_repo=repo,
                evidence={"counts": counts, "workloads": sorted(entry["workloads"]),
                          "top": [{"id": v["vulnerabilityID"], "pkg": v.get("resource"),
                                   "installed": v.get("installedVersion"),
                                   "fixed": v.get("fixedVersion"), "severity": v["severity"],
                                   "path": v.get("pkgPath", ""),
                                   "title": (v.get("title") or "")[:120]} for v in top]},
                remediation_hint="Bump the base image / packages to the fixed versions and "
                                 "rebuild. Check `path`: a CVE in a bundled tool (npm, pip) "
                                 "is often fixed by removing the tool from the runtime image."))

        # Config audits: one finding per workload listing its failed high/critical checks
        # (per-check findings would be hundreds of rows for a typical cluster).
        if opts.get("config_audit", True):
            # Old ReplicaSets keep their report; only those that still own a pod count.
            live = {(p["metadata"]["namespace"], ref["name"])
                    for p in ctx.kube.list("/api/v1/pods")
                    for ref in p["metadata"].get("ownerReferences") or []
                    if ref.get("kind") == "ReplicaSet"}
            seen: set[str] = set()
            for r in ctx.kube.list(f"{base}/configauditreports"):
                failed = [c for c in r.get("report", {}).get("checks") or []
                          if not c.get("success") and c.get("severity") in ("CRITICAL", "HIGH")]
                if not failed:
                    continue
                ns, name = r["metadata"]["namespace"], r["metadata"]["name"]
                labels = r["metadata"].get("labels") or {}
                if labels.get("trivy-operator.resource.kind") == "ReplicaSet":
                    if (ns, labels.get("trivy-operator.resource.name")) not in live:
                        continue
                    # Without the pod hash: a finding (and its accepted status) must survive
                    # the next rollout.
                    name = "deployment-" + re.sub(r"-[a-z0-9]{8,10}$", "",
                                                  name.removeprefix("replicaset-"))
                res_name = f"{ns}/{name}"
                if res_name in seen:   # old and new ReplicaSet during a rollout
                    continue
                seen.add(res_name)
                worst = "critical" if any(c["severity"] == "CRITICAL" for c in failed) else "high"
                # Hardening gaps are real but rarely urgent: cap at medium unless critical.
                sev = "high" if worst == "critical" else "medium"
                res.findings.append(FindingData(
                    key=f"trivy:config:{res_name}", resource=res_name, severity=sev,
                    title=f"{res_name}: {len(failed)} failed hardening checks",
                    category="misconfig",
                    evidence={"checks": [{"id": c.get("checkID"), "title": c.get("title"),
                                          "severity": c.get("severity"),
                                          "remediation": c.get("remediation", "")[:200]}
                                         for c in failed[:20]]},
                    remediation_hint="Apply the listed securityContext/resource fixes in the "
                                     "workload's manifest or Helm values."))
        for r in ctx.kube.list(f"{base}/exposedsecretreports"):
            for sec in r.get("report", {}).get("secrets") or []:
                res.findings.append(FindingData(
                    key=f"trivy:secret:{r['metadata']['name']}:{sec.get('ruleID')}:"
                        f"{sec.get('target')}",
                    title=f"Secret baked into image: {sec.get('title')} ({sec.get('target')})",
                    severity=self.SEV.get(sec.get("severity"), "high"), category="secret",
                    resource=r["metadata"]["name"],
                    remediation_hint="Remove it from the image, rotate the credential."))
        return res
