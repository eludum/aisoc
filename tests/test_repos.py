from datetime import UTC, datetime, timedelta

import httpx
import pytest

from aisoc.config import RemediationConfig, RepoConfig, RepoDiscoveryConfig
from aisoc.remediate import RepoCatalog


def _repo(name, days_ago=1, **kw):
    pushed = (datetime.now(UTC) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"name": name, "owner": {"login": "acme"}, "html_url": f"https://github.com/acme/{name}",
            "description": f"{name} desc", "default_branch": "main", "pushed_at": pushed,
            "fork": False, "archived": False, **kw}


@pytest.fixture
def github(monkeypatch):
    pages = {
        "/user": httpx.Response(200, json={"login": "acme"}),
        "/user/repos": httpx.Response(200, json=[_repo("api"), _repo("old", days_ago=400)],
                                      headers={"Link": '<https://api.github.com/user/repos?page=2>; rel="next"'}),
        "/user/repos?page=2": httpx.Response(200, json=[_repo("forked", fork=True),
                                                        _repo("infra"), _repo("scratch-x")]),
    }

    def handler(req: httpx.Request) -> httpx.Response:
        key = req.url.path + ("?page=2" if req.url.params.get("page") == "2" else "")
        return pages[key]

    real = httpx.Client

    def fake_client(*a, **kw):
        return real(*a, transport=httpx.MockTransport(handler), **kw)

    monkeypatch.setattr(httpx, "Client", fake_client)


def test_discovery_merges_with_static(github):
    cfg = RemediationConfig(
        github_token="t",
        repos=[RepoConfig(name="infra", url="https://github.com/acme/infra",
                          description="hand-written", default_branch="dev")],
        discover=RepoDiscoveryConfig(owner="acme", exclude=["scratch-*"], require_approval=False))
    repos = {r.name: r for r in RepoCatalog(cfg).all()}
    assert set(repos) == {"infra", "api"}
    assert repos["infra"].description == "hand-written"   # static entry wins
    assert repos["api"].url == "https://github.com/acme/api"


def test_discovery_off_without_owner():
    cfg = RemediationConfig(repos=[RepoConfig(name="x", url="https://github.com/a/x")])
    assert [r.name for r in RepoCatalog(cfg).all()] == ["x"]


def test_discovered_repos_need_approval(github):
    from aisoc.db import Database

    db = Database("sqlite://")
    db.create_all()
    cfg = RemediationConfig(github_token="t", discover=RepoDiscoveryConfig(
        owner="acme", exclude=["scratch-*"]))
    cat = RepoCatalog(cfg, db)
    assert cat.all() == []
    assert {r.name for r in cat.pending()} == {"api", "infra"}
    cat.decide("api", "approved")
    cat.decide("infra", "ignored")
    assert [r.name for r in cat.all()] == ["api"]
    assert cat.pending() == []
    assert cat.info("infra")["state"] == "ignored"


def test_signed_links():
    from aisoc.config import Settings
    from aisoc.links import repo_review_url, sign, verify

    st = Settings.model_validate({"notify": {"link_secret": "k"},
                                  "responder": {"public_launch_url": "https://x.example"}})
    assert verify(st, "repo", "api", sign(st, "repo", "api"))
    assert not verify(st, "repo", "other", sign(st, "repo", "api"))
    assert repo_review_url(st, "api").startswith("https://x.example/api/v1/public/repo?name=api")
