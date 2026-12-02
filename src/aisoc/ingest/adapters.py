"""Payload adapters for the supported webhook sources.

* Alertmanager webhook (v4) — also carries Loki/Mimir ruler alerts routed through it.
* Falco / falcosidekick ``webhook`` output — runtime security events.
* CrowdSec ``http`` notification plugin — blocked/flagged IPs (brute force, scans ...).
* Generic JSON — anything else (``{"name": ..., "severity": ..., "labels": {...}}``).
"""

from __future__ import annotations

from typing import Any

from . import RawAlert, parse_time

FALCO_PRIORITY = {
    "emergency": "critical", "alert": "critical", "critical": "critical",
    "error": "high", "warning": "warning", "notice": "info",
    "informational": "info", "debug": "info",
}


def from_alertmanager(payload: dict[str, Any]) -> list[RawAlert]:
    out: list[RawAlert] = []
    for a in payload.get("alerts", []) or []:
        labels = dict(a.get("labels") or {})
        ann = dict(a.get("annotations") or {})
        name = labels.get("alertname", "unnamed")
        summary = ann.get("summary") or ann.get("description") or ann.get("message") or ""
        out.append(RawAlert(
            source="alertmanager",
            name=name,
            status="resolved" if a.get("status") == "resolved" else "firing",
            severity=str(labels.get("severity", "")).lower(),
            summary=summary,
            labels=labels,
            annotations=ann,
            starts_at=parse_time(a.get("startsAt")),
            ends_at=parse_time(a.get("endsAt")) if a.get("status") == "resolved" else None,
            fingerprint=a.get("fingerprint") or "",
        ))
    return out


def from_falco(payload: dict[str, Any]) -> list[RawAlert]:
    """falcosidekick webhook body: one Falco event per request."""
    fields = payload.get("output_fields") or {}
    labels: dict[str, Any] = {"rule": payload.get("rule", "")}
    # Map the most useful Falco fields to entity labels so events correlate with
    # Alertmanager alerts about the same pod/namespace/node.
    for src, dst in (("k8s.ns.name", "namespace"), ("k8s.pod.name", "pod"),
                     ("container.name", "container"), ("container.image.repository", "image"),
                     ("user.name", "user"), ("proc.cmdline", "cmdline"),
                     ("fd.name", "fd"), ("evt.hostname", "node")):
        if fields.get(src):
            labels[dst] = fields[src]
    if payload.get("hostname"):
        labels.setdefault("node", payload["hostname"])
    for tag in payload.get("tags") or []:
        if tag:
            labels[f"tag_{tag}"] = "true"
    prio = str(payload.get("priority", "warning")).lower()
    # Dedupe on what the event *is* (rule + workload), not on volatile fields: pod
    # suffixes, connection tuples and command lines differ on every event.
    import hashlib
    ident = "|".join(str(labels.get(k, "")) for k in ("rule", "namespace", "container", "image",
                                                       "node" if not labels.get("namespace")
                                                       else "namespace"))
    fingerprint = hashlib.sha256(ident.encode()).hexdigest()[:32]
    # Falco events are point-in-time: there is no "resolved". Correlation's resolve
    # grace closes them; each distinct (rule, pod, cmdline) is its own fingerprint.
    return [RawAlert(
        source="falco",
        name=str(payload.get("rule") or "FalcoEvent"),
        status="firing",
        severity=FALCO_PRIORITY.get(prio, "warning"),
        summary=str(payload.get("output", ""))[:2000],
        labels=labels,
        starts_at=parse_time(payload.get("time")),
        category="security",
        fingerprint=fingerprint,
    )]


def from_crowdsec(payload: Any) -> list[RawAlert]:
    """CrowdSec http notification plugin, using the template from docs/sources.md.

    The plugin posts a JSON list of alerts; each carries a scenario and a source IP.
    """
    items = payload if isinstance(payload, list) else [payload]
    out: list[RawAlert] = []
    for it in items:
        src = it.get("source") or {}
        ip = src.get("ip") or src.get("value") or it.get("ip", "")
        scenario = it.get("scenario") or it.get("reason") or "crowdsec"
        decisions = it.get("decisions") or []
        action = decisions[0].get("type", "") if decisions else ""
        labels = {"scenario": scenario, "source_ip": ip, "country": src.get("cn", ""),
                  "as_name": src.get("as_name", ""), "machine": it.get("machine_id", ""),
                  "node": it.get("machine_id", ""), "decision": action}
        out.append(RawAlert(
            source="crowdsec",
            name=f"CrowdSec {scenario}",
            status="firing",
            # A *block* is CrowdSec doing its job; flag it at warning, not critical.
            severity="warning" if action == "ban" else "high",
            summary=it.get("message") or f"{scenario} from {ip} ({action or 'no decision'})",
            labels={k: v for k, v in labels.items() if v},
            starts_at=parse_time(it.get("start_at")),
            category="security",
        ))
    return out


def from_generic(payload: Any) -> list[RawAlert]:
    items = payload if isinstance(payload, list) else payload.get("alerts", [payload])
    out: list[RawAlert] = []
    for it in items:
        out.append(RawAlert(
            source=str(it.get("source", "generic")),
            name=str(it.get("name") or it.get("title") or "event"),
            status="resolved" if it.get("status") == "resolved" else "firing",
            severity=str(it.get("severity", "")).lower(),
            summary=str(it.get("summary") or it.get("message") or ""),
            labels=it.get("labels") or {},
            annotations=it.get("annotations") or {},
            starts_at=parse_time(it.get("starts_at")),
            fingerprint=str(it.get("fingerprint") or ""),
            category=str(it.get("category") or "general"),
        ))
    return out


ADAPTERS = {
    "alertmanager": from_alertmanager,
    "falco": from_falco,
    "crowdsec": from_crowdsec,
    "generic": from_generic,
}
