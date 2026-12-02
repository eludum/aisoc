"""Read-only clients for the systems aisoc looks at: Prometheus, Loki, Kubernetes.

Kept deliberately small (plain httpx, no SDKs) and read-only. aisoc's own service account
should have `get/list/watch` and nothing else — see deploy/helm.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

import httpx

log = logging.getLogger(__name__)

SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")


class Prometheus:
    def __init__(self, url: str) -> None:
        self.url = url.rstrip("/")

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    def query(self, expr: str) -> list[dict[str, Any]]:
        r = httpx.get(f"{self.url}/api/v1/query", params={"query": expr}, timeout=30)
        r.raise_for_status()
        data = r.json()
        if data.get("status") != "success":
            raise RuntimeError(f"prometheus query failed: {data}")
        return data["data"]["result"]

    def scalar(self, expr: str) -> float | None:
        res = self.query(expr)
        if not res:
            return None
        return float(res[0]["value"][1])


class Loki:
    def __init__(self, url: str) -> None:
        self.url = url.rstrip("/")

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    def query_range(self, logql: str, minutes: int = 30, limit: int = 100) -> list[str]:
        end = time.time_ns()
        start = end - minutes * 60 * 1_000_000_000
        r = httpx.get(f"{self.url}/loki/api/v1/query_range",
                      params={"query": logql, "start": start, "end": end, "limit": limit,
                              "direction": "backward"}, timeout=30)
        r.raise_for_status()
        lines: list[str] = []
        for stream in r.json().get("data", {}).get("result", []):
            for _, line in stream.get("values", []):
                lines.append(line)
        return lines[:limit]


class Kubernetes:
    def __init__(self, api_url: str = "https://kubernetes.default.svc",
                 token: str | None = None, verify: str | bool | None = None,
                 on: bool = True) -> None:
        self.api_url = api_url.rstrip("/")
        self.on = on
        self._token = token
        self._verify = verify

    @property
    def enabled(self) -> bool:
        return self.on and (bool(self._token) or (SA_DIR / "token").exists())

    def _client(self) -> httpx.Client:
        token = self._token or (SA_DIR / "token").read_text().strip()
        verify = self._verify
        if verify is None:
            ca = SA_DIR / "ca.crt"
            verify = str(ca) if ca.exists() else True
        return httpx.Client(base_url=self.api_url, verify=verify, timeout=30,
                            headers={"Authorization": f"Bearer {token}"})

    def get(self, path: str, **params: Any) -> dict[str, Any]:
        with self._client() as c:
            r = c.get(path, params=params or None)
            r.raise_for_status()
            return r.json()

    def list(self, path: str, **params: Any) -> list[dict[str, Any]]:
        """GET a list endpoint, following `continue` pagination."""
        items: list[dict[str, Any]] = []
        cont = None
        with self._client() as c:
            while True:
                p = dict(params, limit=500)
                if cont:
                    p["continue"] = cont
                r = c.get(path, params=p)
                if r.status_code == 404:
                    return items  # CRD not installed
                r.raise_for_status()
                body = r.json()
                items.extend(body.get("items", []))
                cont = body.get("metadata", {}).get("continue")
                if not cont:
                    return items

    def pod_logs(self, namespace: str, pod: str, tail: int = 80,
                 container: str | None = None, previous: bool = False) -> str:
        params: dict[str, Any] = {"tailLines": tail}
        if container:
            params["container"] = container
        if previous:
            params["previous"] = "true"
        with self._client() as c:
            r = c.get(f"/api/v1/namespaces/{namespace}/pods/{pod}/log", params=params)
            if r.status_code >= 300:
                return ""
            return r.text[-8000:]

    def restart_deployment(self, namespace: str, deployment: str) -> None:
        """Rollout restart (the responder only: to switch between ask and auto mode)."""
        from datetime import UTC, datetime

        with self._client() as c:
            r = c.patch(f"/apis/apps/v1/namespaces/{namespace}/deployments/{deployment}",
                        json={"spec": {"template": {"metadata": {"annotations": {
                            "aisoc/restartedAt": datetime.now(UTC).isoformat()}}}}},
                        headers={"Content-Type": "application/merge-patch+json"})
            r.raise_for_status()

    def patch_scale(self, namespace: str, deployment: str, replicas: int) -> None:
        """The only writes aisoc performs are on the break-glass responder (0 ↔ 1)."""
        with self._client() as c:
            r = c.patch(f"/apis/apps/v1/namespaces/{namespace}/deployments/{deployment}/scale",
                        json={"spec": {"replicas": replicas}},
                        headers={"Content-Type": "application/merge-patch+json"})
            r.raise_for_status()
