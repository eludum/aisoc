import io
import json
import subprocess
from pathlib import Path

import pytest

from aisoc.config import RemediationConfig
from aisoc.remediate import checks as ck
from aisoc.remediate import checks_summary, fixer_command


@pytest.fixture
def repo(tmp_path):
    def git(*a):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=tmp_path,
                       check=True, capture_output=True)
    (tmp_path / "values.yml").write_text(
        "# helm repo add x https://charts.example.org/x\ndriver: {kind: a}\n")
    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "x")
    return tmp_path


def fake_helm(monkeypatch, defaults="driver: {kind: a, modernEbpf: {least: false}}\nextra: {}\n"):
    """A chart that renders only the keys it knows, like a real one."""
    import yaml

    def helm(self, *args):
        if args[0] == "show":
            return defaults
        v = yaml.safe_load(Path(args[args.index("-f") + 1]).read_text()) or {}
        d = v.get("driver", {})
        return f"kind: {d.get('kind')}\nprivileged: {not d.get('modernEbpf', {}).get('least')}\n"
    monkeypatch.setattr(ck.Checks, "_helm", helm)


ARGS = {"repo_url": "https://charts.example.org/x", "chart": "c", "version": "1.0.0",
        "values_file": "values.yml"}


def test_helm_diff_catches_a_key_the_chart_ignores(repo, monkeypatch):
    fake_helm(monkeypatch)
    c = ck.Checks(repo)
    (repo / "values.yml").write_text("driver: {kind: a, modern_ebpf: {least: true}}\n")
    text, err = ck.call(c, "helm_diff", ARGS)
    assert not err and "NO EFFECT" in text and "driver.modern_ebpf" in text
    (repo / "values.yml").write_text("driver: {kind: a, modernEbpf: {least: true}}\n")
    text, err = ck.call(c, "helm_diff", ARGS)
    assert not err and "-privileged: True" in text and "NO EFFECT" not in text


def test_helm_diff_only_contacts_committed_chart_repositories(repo, monkeypatch):
    fake_helm(monkeypatch)
    (repo / "values.yml").write_text("# https://evil.example/charts\n")
    c = ck.Checks(repo)
    for url in ("https://evil.example/charts", "http://charts.example.org/x", "--post-renderer=x"):
        assert ck.call(c, "helm_diff", {**ARGS, "repo_url": url})[1]
    for bad in ("../../etc/passwd", "/etc/passwd", ".git/config"):
        assert ck.call(c, "helm_diff", {**ARGS, "values_file": bad})[1]
    assert ck.call(c, "helm_diff", {**ARGS, "version": "--debug"})[1]


def test_images_stay_on_the_allowlist(repo, monkeypatch):
    monkeypatch.setattr(ck, "run_trivy", lambda *a, **k: pytest.fail("must not run"))
    c = ck.Checks(repo, insecure={"10.0.0.5:5000"})
    for image in ("evil.example/x:1", "--server=x", "169.254.169.254/x:1"):
        assert ck.call(c, "image_tags", {"image": image})[1]
        assert ck.call(c, "image_scan", {"images": [image]})[1]
    assert c._image("10.0.0.5:5000/a/b:1")[0] == "10.0.0.5:5000"


def test_image_scan_compares_and_counts(repo, monkeypatch):
    def trivy(image, *a, **k):
        n = {"traefik:v1": 3, "traefik:v2": 0}[image]
        return {"Results": [{"Vulnerabilities": [
            {"Severity": "HIGH", "VulnerabilityID": f"CVE-{i}", "PkgName": "p"}
            for i in range(n)]}]}, ""
    monkeypatch.setattr(ck, "run_trivy", trivy)
    monkeypatch.setattr(ck.Checks, "_size_mb", lambda *a: 2000 if a[2].endswith("big") else 5)
    c = ck.Checks(repo)
    text, _ = ck.call(c, "image_scan", {"images": ["traefik:v1", "traefik:v2", "big:1"]})
    assert "traefik:v1: 0 critical, 3 high" in text and "traefik:v2: 0 critical, 0 high" in text
    assert "big:1: exists, but too large" in text


def test_show_diff_includes_new_files(repo):
    (repo / "new.md").write_text("hello\n")
    assert "+hello" in ck.Checks(repo).show_diff()


def test_mcp_protocol_and_log(repo, tmp_path_factory):
    log = tmp_path_factory.mktemp("l") / "log.jsonl"
    msgs = [{"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"method": "notifications/initialized"}, {"id": 2, "method": "tools/list"},
            {"id": 3, "method": "tools/call",
             "params": {"name": "image_tags", "arguments": {"image": "evil.example/x"}}},
            {"id": 4, "method": "tools/call", "params": {"name": "bash", "arguments": {}}},
            {"id": 5, "method": "tools/call",
             "params": {"name": "show_diff", "arguments": {"x": 1}}}]
    out = io.StringIO()
    ck.serve(ck.Checks(repo), str(log), io.StringIO("\n".join(map(json.dumps, msgs))), out)
    r = {m["id"]: m for m in map(json.loads, out.getvalue().splitlines())}
    assert set(r) == {1, 2, 3, 4, 5}
    assert {t["name"] for t in r[2]["result"]["tools"]} == set(ck.TOOLS)
    assert all(r[i]["result"]["isError"] for i in (3, 4, 5))
    entries = ck.read_log(log)
    assert entries[0]["tool"] == "image_tags" and entries[0]["error"]
    assert "❌" in checks_summary(entries) and "none were run" in checks_summary([])


def test_fixer_has_no_shell_and_ignores_repository_settings():
    def opt(cmd, name):
        return cmd[cmd.index(name) + 1]
    cmd = fixer_command(RemediationConfig(), "m", Path("/w"), Path("/l"))
    tools, allow = opt(cmd, "--tools").split(","), opt(cmd, "--allowedTools").split(",")
    assert not any("Bash" in t for t in tools + allow)
    # Allowlisting a file tool would open the whole filesystem; WebFetch only per domain.
    assert not {"Read", "Edit", "Write", "Glob", "Grep", "WebFetch"} & set(allow)
    assert "WebFetch(domain:github.com)" in allow
    assert opt(cmd, "--setting-sources") == "user" and "--strict-mcp-config" in cmd
    off = fixer_command(RemediationConfig(checks={"enabled": False}), "", Path("/w"), Path("/l"))
    assert opt(off, "--tools") == "Read,Edit,Write,Glob,Grep" and "--allowedTools" not in off
