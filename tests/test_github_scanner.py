import httpx
import pytest

from aisoc.scanners import watchers

REAL_CLIENT = httpx.Client


def _scan(monkeypatch, secret_status, options=None, analysis=None):
    repo = {"name": "web", "full_name": "acme/web", "owner": {"login": "acme"},
            "visibility": "public", "archived": False, "pushed_at": "2099-01-01T00:00:00Z"}
    if analysis:
        repo["security_and_analysis"] = {"secret_scanning": {"status": analysis}}

    def handler(req):
        p = req.url.path
        if p == "/user":
            return httpx.Response(200, json={"login": "acme"})
        if p == "/user/repos":
            return httpx.Response(200, json=[repo])
        if p.endswith("/secret-scanning/alerts"):
            return httpx.Response(secret_status, json=[])
        return httpx.Response(403, json={"message": "Dependabot alerts are disabled"})

    monkeypatch.setattr(watchers.httpx, "Client",
                        lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(handler), **kw))

    class Ctx:
        pass
    ctx = Ctx()
    ctx.options = {"owner": "acme", "token": "t", **(options or {})}
    return {f.key.split(":")[1] for f in watchers.GitHubScanner().scan(ctx).findings}


@pytest.mark.parametrize("status,analysis,off", [
    (200, None, False), (404, None, True), (403, None, False),
    (200, "enabled", False), (404, "disabled", True)])
def test_secret_scanning_state(monkeypatch, status, analysis, off):
    assert ("secret-scanning-off" in _scan(monkeypatch, status, analysis=analysis)) is off


def test_dependabot_can_be_optional(monkeypatch):
    assert "dependabot-off" in _scan(monkeypatch, 200)
    assert "dependabot-off" not in _scan(monkeypatch, 200, {"expect_dependabot": False})
