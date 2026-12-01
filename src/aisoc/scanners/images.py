"""Image freshness: newer upstream versions and stale builds of running images.

Two questions, both answered from the registry (OCI distribution API):

* **Is there a newer release?** For semver-tagged third-party images, list tags and
  compare against the running one, keeping the tag's "flavour" suffix (``-alpine``,
  ``-distroless`` …) so we never suggest switching variants.
* **How old is this build?** For your own images (configured by pattern) read the image
  config's ``created`` date. Old builds carry old OS packages even when the code has not
  changed; a periodic rebuild is the fix.

Dependency-level freshness (package.json, requirements, go.mod) is Renovate's job; aisoc
reads its PRs through the GitHub scanner rather than re-implementing it.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

import httpx

from ..ingest import parse_time
from .base import FindingData, ScanContext, Scanner, ScanResult

SEMVER = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?(.*)$")
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


def split_image(image: str) -> tuple[str, str, str]:
    """'nginx:1.2' → ('registry-1.docker.io', 'library/nginx', '1.2')."""
    ref = image.split("@", 1)[0]
    name, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", "latest")
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry, repo = parts[0], "/".join(parts[1:])
    else:
        registry, repo = "docker.io", name
    if registry == "docker.io":
        registry = "registry-1.docker.io"
        if "/" not in repo:
            repo = f"library/{repo}"
    return registry, repo, tag or "latest"


def parse_ver(tag: str) -> tuple[tuple[int, int, int], str] | None:
    m = SEMVER.match(tag)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)), m.group(4)


class Registry:
    def __init__(self, credentials: dict[str, tuple[str, str]] | None = None,
                 insecure: set[str] | None = None) -> None:
        self.creds = credentials or {}
        self.insecure = insecure or set()
        self._tokens: dict[tuple[str, str], str] = {}

    def _base(self, registry: str) -> str:
        return f"{'http' if registry in self.insecure else 'https'}://{registry}"

    def _get(self, registry: str, repo: str, path: str, accept: str = "") -> httpx.Response:
        url = f"{self._base(registry)}/v2/{repo}/{path}"
        headers = {"Accept": accept} if accept else {}
        tok = self._tokens.get((registry, repo))
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        r = httpx.get(url, headers=headers, timeout=20, follow_redirects=True)
        if r.status_code == 401 and "www-authenticate" in r.headers:
            tok = self._token(registry, repo, r.headers["www-authenticate"])
            if tok:
                headers["Authorization"] = f"Bearer {tok}"
                r = httpx.get(url, headers=headers, timeout=20, follow_redirects=True)
        return r

    def _token(self, registry: str, repo: str, challenge: str) -> str | None:
        params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        realm = params.pop("realm", None)
        if not realm:
            return None
        params.setdefault("scope", f"repository:{repo}:pull")
        auth = self.creds.get(registry)
        r = httpx.get(realm, params=params, auth=auth, timeout=20)
        if r.status_code >= 300:
            return None
        tok = r.json().get("token") or r.json().get("access_token")
        if tok:
            self._tokens[(registry, repo)] = tok
        return tok

    def tags(self, registry: str, repo: str) -> list[str]:
        out: list[str] = []
        path = "tags/list?n=1000"
        for _ in range(10):
            r = self._get(registry, repo, path)
            if r.status_code >= 300:
                break
            out.extend(r.json().get("tags") or [])
            link = r.headers.get("link", "")
            m = re.search(r"<([^>]+)>", link)
            if not m:
                break
            path = m.group(1).split(f"/v2/{repo}/", 1)[-1]
        return out

    def created(self, registry: str, repo: str, tag: str) -> datetime | None:
        r = self._get(registry, repo, f"manifests/{tag}", ACCEPT)
        if r.status_code >= 300:
            return None
        man: dict[str, Any] = r.json()
        if "manifests" in man:  # index: take the amd64 (or first) image
            pick = next((m for m in man["manifests"]
                         if m.get("platform", {}).get("architecture") == "amd64"),
                        man["manifests"][0])
            r = self._get(registry, repo, f"manifests/{pick['digest']}", ACCEPT)
            if r.status_code >= 300:
                return None
            man = r.json()
        digest = (man.get("config") or {}).get("digest")
        if not digest:
            return None
        r = self._get(registry, repo, f"blobs/{digest}")
        if r.status_code >= 300:
            return None
        return parse_time(r.json().get("created"))


class ImageFreshnessScanner(Scanner):
    """Options:
      own_images: ["registry.example.com/", "ghcr.io/my-org/"]   (prefixes)
      max_build_age_days: 30
      extra_images: ["ghcr.io/my-org/app:main-abc123"]  (images not running in the cluster)
      ignore: ["regex", ...]
      credentials: {"ghcr.io": {"username": ..., "password": ...}}
      insecure_registries: ["10.0.0.5:5000"]
      image_repos: {"regex": "repo-name"}  (fix routing, as in trivy-operator)
    """

    name = "image-freshness"
    description = "Newer upstream releases of running images, and stale builds of your own."
    default_interval_minutes = 1440

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        o = ctx.options
        creds = {k: (v["username"], v["password"]) for k, v in (o.get("credentials") or {}).items()
                 if v.get("username")}
        reg = Registry(creds, set(o.get("insecure_registries", [])))
        own = tuple(o.get("own_images", []))
        ignore = [re.compile(x) for x in o.get("ignore", [])]
        routes = {re.compile(k): v for k, v in (o.get("image_repos") or {}).items()}
        max_age = int(o.get("max_build_age_days", 30))

        images: set[str] = set(o.get("extra_images", []))
        if ctx.kube.enabled:
            for p in ctx.kube.list("/api/v1/pods"):
                for c in (p.get("spec", {}).get("containers") or []):
                    images.add(c.get("image", ""))
        for image in sorted(i for i in images if i):
            if any(rx.search(image) for rx in ignore):
                continue
            registry, repo, tag = split_image(image)
            target = next((n for rx, n in routes.items() if rx.search(image)), "")
            try:
                if image.startswith(own):
                    when = reg.created(registry, repo, tag)
                    if when:
                        age = (datetime.now(UTC) - when).days
                        if age > max_age:
                            res.findings.append(FindingData(
                                key=f"image:stale-build:{registry}/{repo}", severity="low",
                                category="outdated", resource=image, target_repo=target,
                                title=f"{repo}:{tag} was built {age} days ago",
                                evidence={"created": when.isoformat(), "age_days": age},
                                remediation_hint="Rebuild to pick up base-image and OS "
                                                 "security updates (a scheduled CI rebuild "
                                                 "fixes this permanently)."))
                    continue
                cur = parse_ver(tag)
                if cur is None:
                    continue
                newer = []
                for t in reg.tags(registry, repo):
                    pv = parse_ver(t)
                    if pv and pv[1] == cur[1] and pv[0] > cur[0] and not re.search(
                            r"(rc|alpha|beta|dev|pre)", t, re.I):
                        newer.append((pv[0], t))
                if not newer:
                    continue
                newest = max(newer)
                (cmaj, cmin, _), (nmaj, nmin, _) = cur[0], newest[0]
                level = "major" if nmaj > cmaj else "minor" if nmin > cmin else "patch"
                res.findings.append(FindingData(
                    key=f"image:outdated:{registry}/{repo}", resource=image, target_repo=target,
                    category="outdated", severity="medium" if level == "major" else "low",
                    title=f"{repo}:{tag} → {newest[1]} available ({level})",
                    evidence={"current": tag, "latest": newest[1], "level": level},
                    remediation_hint="Bump the tag in the manifest/Helm values after reading "
                                     "the release notes (major versions may need migration)."))
            except httpx.HTTPError as e:
                res.errors.append(f"{image}: {e}")
        return res
