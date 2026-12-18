"""Read-only checks the fix worker can run on its own change.

Served to Claude Code as a small MCP server over stdio (``aisoc checks``), so the model can
look things up and test a change without having a shell. What it cannot do matters as much:

* every tool is read-only, has typed arguments and runs a fixed command or request;
* requests only go to well-known public services, registries on an allowlist, and chart
  repositories whose URL is already in the checkout. Text injected through an alert can
  therefore not make it send repository contents to a host of the attacker's choosing;
* it never executes code from the repository (test suites belong in that repository's CI).

Every call is appended to ``AISOC_CHECKS_LOG``. The worker copies that log into the pull
request, so the reviewer sees what was really checked and not what the model says it checked.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, TextIO

import httpx
import yaml

from .. import __version__
from ..scanners.images import Registry, parse_ver, split_image
from ..scanners.trivy_image import run_trivy

PUBLIC_REGISTRIES = {"registry-1.docker.io", "ghcr.io", "quay.io", "registry.k8s.io", "gcr.io",
                     "public.ecr.aws", "mcr.microsoft.com", "lscr.io"}
PRERELEASE = re.compile(r"(rc|alpha|beta|dev|pre|nightly|snapshot)", re.I)
MAX_OUTPUT = 14_000
MAX_IMAGE_MB = 900  # trivy unpacks layers into the pod's /tmp
NAME = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@._/-]{0,150}")


class CheckError(Exception):
    """A problem the model can act on; returned as the tool result."""


def _name(value: Any, what: str) -> str:
    if not isinstance(value, str) or not NAME.fullmatch(value) or ".." in value:
        raise CheckError(f"invalid {what}: {value!r}")
    return value


class Checks:
    def __init__(self, root: Path, trivy_server: str = "", registries: set[str] | None = None,
                 insecure: set[str] | None = None) -> None:
        self.root = root.resolve()
        self.trivy_server = trivy_server
        self.insecure = insecure or set()
        self.registries = PUBLIC_REGISTRIES | (registries or set()) | self.insecure
        self.registry = Registry(insecure=self.insecure)

    # ------------------------------------------------------------------ images
    def _image(self, image: Any) -> tuple[str, str, str]:
        if not isinstance(image, str) or not re.fullmatch(r"[A-Za-z0-9][\w.:/@-]{0,250}", image):
            raise CheckError(f"invalid image: {image!r}")
        registry, repo, tag = split_image(image)
        if registry not in self.registries:
            raise CheckError(f"registry {registry} is not on the allowlist")
        return registry, repo, tag

    def image_tags(self, image: str, contains: str = "", limit: int = 30) -> str:
        registry, repo, _ = self._image(image)
        tags = [t for t in self.registry.tags(registry, repo) if contains in t]
        if not tags:
            return f"No tags of {repo} contain {contains!r} (or the repository does not exist)."
        tags.sort(key=lambda t: ((parse_ver(t) or ((-1, -1, -1), ""))[0], t), reverse=True)
        stable = [t for t in tags if not PRERELEASE.search(t)] or tags
        shown = stable[:max(1, min(int(limit), 100))]
        lines = []
        for i, t in enumerate(shown):
            when = self.registry.created(registry, repo, t) if i < 8 else None
            lines.append(f"{t}  built {when:%Y-%m-%d}" if when else t)
        return f"{len(stable)} matching tags, highest version first:\n" + "\n".join(lines)

    def _size_mb(self, registry: str, repo: str, ref: str) -> int:
        from ..scanners.images import ACCEPT
        r = self.registry._get(registry, repo, f"manifests/{ref}", ACCEPT)
        if r.status_code >= 300:
            raise CheckError(f"{repo}:{ref} does not exist (HTTP {r.status_code})")
        man = r.json()
        if man.get("manifests"):
            pick = next((m for m in man["manifests"]
                         if m.get("platform", {}).get("architecture") == "amd64"),
                        man["manifests"][0])
            man = self.registry._get(registry, repo, f"manifests/{pick['digest']}", ACCEPT).json()
        return sum(x.get("size", 0) for x in man.get("layers") or []) // 1_000_000

    def image_scan(self, images: list[str]) -> str:
        if not isinstance(images, list) or not 1 <= len(images) <= 4:
            raise CheckError("pass 1 to 4 images; include the current one to compare against")
        out = []
        for image in images:
            registry, repo, tag = self._image(image)
            ref = image.split("@", 1)[1] if "@" in image else tag
            size = self._size_mb(registry, repo, ref)
            if size > MAX_IMAGE_MB:
                out.append(f"{image}: exists, but too large to scan here ({size} MB)")
                continue
            report, err = run_trivy(image, {}, self.trivy_server, ["CRITICAL", "HIGH"],
                                    insecure=registry in self.insecure)
            if err:
                out.append(f"{image}: scan failed: {err}")
                continue
            vulns = {(v["Severity"], v["VulnerabilityID"], v.get("PkgName", ""),
                      v.get("FixedVersion", "")) for r in report.get("Results") or []
                     for v in r.get("Vulnerabilities") or []}
            crit = sum(v[0] == "CRITICAL" for v in vulns)
            out.append(f"{image}: {crit} critical, {len(vulns) - crit} high (fixable)")
            out += [f"  {s} {i} {p} (fixed in {f})" for s, i, p, f in sorted(vulns)[:25]]
            if len(vulns) > 25:
                out.append(f"  … {len(vulns) - 25} more")
        return "\n".join(out)

    # ------------------------------------------------------------------ helm
    def _path(self, rel: Any) -> Path:
        p = (self.root / str(rel)).resolve()
        if not p.is_relative_to(self.root) or ".git" in p.relative_to(self.root).parts:
            raise CheckError(f"{rel} is outside the repository")
        return p

    def _git(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", *args], cwd=self.root, capture_output=True, text=True,
                              timeout=60)

    def _helm(self, *args: str) -> str:
        env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "/tmp")}
        p = subprocess.run(["helm", *args], capture_output=True, text=True, timeout=180, env=env,
                           cwd=tempfile.gettempdir())
        if p.returncode != 0:
            raise CheckError(f"helm {args[0]} failed: {p.stderr.strip()[-1500:]}")
        return p.stdout

    def helm_diff(self, repo_url: str, chart: str, version: str, values_file: str,
                  old_version: str = "") -> str:
        """Render the chart with the committed and the edited values; show what changes."""
        path = self._path(values_file)
        _name(chart, "chart")
        for v in (version, old_version or version):
            if not re.fullmatch(r"[A-Za-z0-9][\w.+-]{0,60}", str(v)):
                raise CheckError(f"invalid version: {v!r}")
        url = str(repo_url).rstrip("/")
        # Committed text only: a URL the model just wrote into a file does not count.
        if not re.fullmatch(r"(https|oci)://[\w.-]+(/[\w./-]*)?", url) or \
                self._git("grep", "-qF", "-e", url, "HEAD").returncode != 0:
            raise CheckError(f"{repo_url} is not a chart repository mentioned in this repository")
        where = [f"{url}/{chart}"] if url.startswith("oci://") else [chart, "--repo", url]
        rel = path.relative_to(self.root).as_posix()
        before = self._git("show", f"HEAD:{rel}")
        old_text = before.stdout if before.returncode == 0 else ""
        with tempfile.TemporaryDirectory() as tmp:
            new, old = Path(tmp) / "new.yaml", Path(tmp) / "old.yaml"
            new.write_text(path.read_text())
            old.write_text(old_text)

            def render(values: Path, ver: str) -> list[str]:
                text = self._helm("template", "release", *where, "--version", ver, "-f", str(values))
                return [x for x in text.splitlines() if not x.lstrip().startswith("checksum/")]

            a, b = render(old, old_version or version), render(new, version)
        diff = [x for x in difflib.unified_diff(a, b, "before", "after", lineterm="", n=2)]
        defaults = yaml.safe_load(self._helm("show", "values", *where, "--version", version)) or {}
        unknown = sorted(unknown_keys(yaml.safe_load(path.read_text()) or {}, defaults)
                         - unknown_keys(yaml.safe_load(old_text) or {}, defaults))
        out = []
        if not diff:
            out.append("NO EFFECT: the rendered manifests are identical before and after. "
                       "The key is probably wrong; look it up in the chart's values.")
        if unknown:
            out.append("Keys you added that the chart's default values do not have (often a "
                       "typo): " + ", ".join(unknown[:20]))
        return "\n".join(out + diff)

    # ------------------------------------------------------------------ lookups
    def _json(self, url: str) -> Any:
        r = httpx.get(url, timeout=20, follow_redirects=False,
                      headers={"User-Agent": "aisoc", "Accept": "application/json"})
        if r.status_code != 200:
            raise CheckError(f"{url}: HTTP {r.status_code}")
        return r.json()

    def github_releases(self, repo: str, tag: str = "") -> str:
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", str(repo)):
            raise CheckError("repo must be owner/name")
        base = f"https://api.github.com/repos/{repo}/releases"
        if tag:
            r = self._json(f"{base}/tags/{_name(tag, 'tag')}")
            return f"{r['tag_name']} published {r['published_at'][:10]}\n{r.get('body') or ''}"
        return "\n".join(f"{r['tag_name']}  {(r['published_at'] or '')[:10]}"
                         f"{'  prerelease' if r['prerelease'] else ''}"
                         for r in self._json(f"{base}?per_page=40")) or "no releases"

    def package_versions(self, ecosystem: str, name: str) -> str:
        _name(name, "package")
        if ecosystem == "pypi":
            data = self._json(f"https://pypi.org/pypi/{name}/json")
            rel = {v: f[0]["upload_time"][:10] for v, f in data["releases"].items()
                   if f and not all(x.get("yanked") for x in f)}
        elif ecosystem == "npm":
            data = self._json("https://registry.npmjs.org/" + name.replace("/", "%2F"))
            rel = {v: t[:10] for v, t in data["time"].items() if v in data["versions"]}
        else:
            raise CheckError("ecosystem must be pypi or npm")
        newest = sorted(rel.items(), key=lambda x: x[1], reverse=True)
        return "\n".join(f"{v}  {d}" for v, d in newest if not PRERELEASE.search(v))[:3000]

    def show_diff(self) -> str:
        """The change so far, including new files."""
        self._git("add", "-A", "--intent-to-add")
        return self._git("diff", "--no-ext-diff", "--no-textconv").stdout or "no changes yet"


def unknown_keys(values: Any, defaults: Any, prefix: str = "") -> set[str]:
    """Dotted keys in ``values`` that the chart's defaults lack. Empty maps, lists and nulls
    in the defaults accept anything, so nothing below them is reported."""
    if not isinstance(values, dict) or not isinstance(defaults, dict) or not defaults:
        return set()
    out: set[str] = set()
    for k, v in values.items():
        if k in defaults:
            out |= unknown_keys(v, defaults[k], f"{prefix}{k}.")
        else:
            out.add(f"{prefix}{k}")
    return out


def _tool(description: str, required: list[str], **props: Any) -> dict[str, Any]:
    return {"description": description, "inputSchema": {
        "type": "object", "properties": props, "required": required,
        "additionalProperties": False}}


S = {"type": "string"}
TOOLS: dict[str, dict[str, Any]] = {
    "image_tags": _tool(
        "List the tags of a container image that really exist, highest version first, with "
        "build dates for the top ones.", ["image"], image=S,
        contains={**S, "description": "only tags containing this text, e.g. -alpine"},
        limit={"type": "integer"}),
    "image_scan": _tool(
        "Scan 1-4 images for fixable critical/high CVEs with the same database. Always include "
        "the current image so you can compare.", ["images"],
        images={"type": "array", "items": S}),
    "helm_diff": _tool(
        "Render a Helm chart with the committed and with your edited values file and show the "
        "difference in the manifests. Also reports keys the chart does not know.",
        ["repo_url", "chart", "version", "values_file"], repo_url=S, chart=S, version=S,
        values_file={**S, "description": "path in this repository"},
        old_version={**S, "description": "set when the change also bumps the chart version"}),
    "github_releases": _tool(
        "List recent releases of a public GitHub repository, or the notes of one tag.",
        ["repo"], repo={**S, "description": "owner/name"}, tag=S),
    "package_versions": _tool("List the published versions of a PyPI or npm package.",
                              ["ecosystem", "name"],
                              ecosystem={**S, "enum": ["pypi", "npm"]}, name=S),
    "show_diff": _tool("Show your change so far as a git diff.", []),
}


def call(checks: Checks, name: str, args: dict[str, Any]) -> tuple[str, bool]:
    """Run one tool. Returns (text, is_error)."""
    if name not in TOOLS:
        return f"unknown tool {name}", True
    extra = set(args) - set(TOOLS[name]["inputSchema"]["properties"])
    if extra:
        return f"unknown arguments: {sorted(extra)}", True
    try:
        text, err = getattr(checks, name)(**args), False
    except CheckError as e:
        text, err = str(e), True
    except Exception as e:  # noqa: BLE001 - the model must be able to continue
        text, err = f"{type(e).__name__}: {e}", True
    if len(text) > MAX_OUTPUT:
        text = text[:MAX_OUTPUT] + "\n… truncated"
    return text, err


def serve(checks: Checks, log_path: str, stdin: TextIO, stdout: TextIO) -> None:
    """Minimal MCP server: newline-delimited JSON-RPC on stdio."""
    for line in stdin:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "id" not in msg:
            continue  # notification
        method, params = msg.get("method"), msg.get("params") or {}
        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": msg["id"]}
        if method == "initialize":
            reply["result"] = {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                               "capabilities": {"tools": {}},
                               "serverInfo": {"name": "aisoc-checks", "version": __version__}}
        elif method == "tools/list":
            reply["result"] = {"tools": [{"name": n, **t} for n, t in TOOLS.items()]}
        elif method == "tools/call":
            name, args = params.get("name", ""), params.get("arguments") or {}
            t0 = time.monotonic()
            text, err = call(checks, name, args)
            if log_path and name != "show_diff":
                with open(log_path, "a") as fh:
                    fh.write(json.dumps({"tool": name, "args": args, "error": err,
                                         "seconds": round(time.monotonic() - t0, 1),
                                         "result": text[:4000]}) + "\n")
            reply["result"] = {"content": [{"type": "text", "text": text}], "isError": err}
        elif method == "ping":
            reply["result"] = {}
        else:
            reply["error"] = {"code": -32601, "message": f"unknown method {method}"}
        stdout.write(json.dumps(reply) + "\n")
        stdout.flush()


def main() -> int:
    env = os.environ
    split = lambda k: {x for x in env.get(k, "").split(",") if x}  # noqa: E731
    serve(Checks(Path(env.get("AISOC_CHECKS_ROOT") or "."), env.get("AISOC_CHECKS_TRIVY", ""),
                 split("AISOC_CHECKS_REGISTRIES"), split("AISOC_CHECKS_INSECURE")),
          env.get("AISOC_CHECKS_LOG", ""), sys.stdin, sys.stdout)
    return 0


def read_log(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]
