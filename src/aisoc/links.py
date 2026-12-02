"""URLs that go into notifications: the aisoc UI, Grafana, runbooks, and signed action links.

Signed links let a single e-mail click do one specific thing (approve *this* repository)
without exposing the UI: the signature is an HMAC over the action and its subject, so a
leaked link cannot be reused for anything else.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any
from urllib.parse import quote, urlencode

from .config import Settings

# Alert annotations that commonly carry a URL, in display order.
ANNOTATION_LINKS = (("runbook_url", "Runbook"), ("runbook", "Runbook"),
                    ("dashboard_url", "Dashboard"), ("grafana_url", "Dashboard"),
                    ("dashboard", "Dashboard"), ("url", "Link"), ("link", "Link"))


def sign(settings: Settings, action: str, subject: str) -> str:
    key = settings.notify.link_secret.encode()
    return hmac.new(key, f"{action}:{subject}".encode(), hashlib.sha256).hexdigest()[:32]


def verify(settings: Settings, action: str, subject: str, sig: str) -> bool:
    if not settings.notify.link_secret or not sig:
        return False
    return hmac.compare_digest(sign(settings, action, subject), sig)


def public_base(settings: Settings) -> str:
    return settings.responder.public_launch_url.rstrip("/")


def repo_review_url(settings: Settings, name: str) -> str:
    base = public_base(settings)
    if not base or not settings.notify.link_secret:
        return ""
    q = urlencode({"name": name, "sig": sign(settings, "repo", name)})
    return f"{base}/api/v1/public/repo?{q}"


def launch_url(settings: Settings, incident_id: int | None, mode: str = "ask") -> str:
    """Opens a confirm page (GET) — safe against mail scanners that pre-fetch links."""
    r = settings.responder
    base = public_base(settings)
    if not (r.enabled and base and r.launch_token):
        return ""
    q: dict[str, Any] = {"token": r.launch_token, "mode": mode}
    if incident_id:
        q["incident"] = incident_id
    return f"{base}/api/v1/responder/launch?{urlencode(q)}"


def ui_url(settings: Settings, path: str) -> str:
    base = settings.notify.public_url.rstrip("/")
    return f"{base}{path}" if base else ""


def dashboard_url(settings: Settings) -> str:
    g = settings.notify.grafana_url.rstrip("/")
    return f"{g}/d/{settings.notify.dashboard_uid}" if g else ""


def logs_url(settings: Settings, labels: dict[str, Any]) -> str:
    """Grafana Explore on Loki for the alert's workload, last hour."""
    g, ds = settings.notify.grafana_url.rstrip("/"), settings.notify.loki_datasource_uid
    if not g or not ds:
        return ""
    sel = []
    for k in ("namespace", "app", "container", "pod"):
        if labels.get(k):
            sel.append(f'{k}="{labels[k]}"')
            if len(sel) == 2:
                break
    if not sel:
        if labels.get("node"):
            sel = [f'node="{labels["node"]}"']
        else:
            return ""
    panes = {"a": {"datasource": ds, "queries": [
        {"refId": "A", "datasource": {"type": "loki", "uid": ds},
         "expr": "{" + ", ".join(sel) + "}"}], "range": {"from": "now-1h", "to": "now"}}}
    return f"{g}/explore?schemaVersion=1&orgId=1&panes={quote(json.dumps(panes))}"


def annotation_links(annotations: dict[str, Any]) -> list[tuple[str, str]]:
    out, seen = [], set()
    for key, label in ANNOTATION_LINKS:
        v = str(annotations.get(key) or "")
        if v.startswith(("http://", "https://")) and v not in seen:
            seen.add(v)
            out.append((label, v))
    return out
