from fastapi.testclient import TestClient
from test_pipeline import settings

from aisoc.responder import briefing
from aisoc.service import AISOC
from aisoc.web.app import create_app

READ = ("/api/v1/incidents?status=open", "/api/v1/findings", "/api/v1/responder/session",
        "/api/v1/responder/brief")


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_responder_token_reads_and_nothing_else():
    cfg = settings(responder={"enabled": True, "api_token": "rt"},
                   auth={"ui_username": "u", "ui_password": "p", "ingest_token": "it"})
    with TestClient(create_app(AISOC(cfg))) as c:
        for path in READ:
            assert c.get(path, headers=bearer("rt")).status_code == 200, path
            for bad in ({}, bearer("it"), bearer("nope"), bearer("")):
                assert c.get(path, headers=bad).status_code == 401, (path, bad)
        assert c.get("/api/v1/incidents/999", headers=bearer("rt")).status_code == 404
        assert c.get("/api/v1/incidents", auth=("u", "p")).status_code == 200
        for path in ("/api/v1/ingest/generic", "/api/v1/incidents/1/resolve",
                     "/api/v1/findings/1/ignore", "/api/v1/responder/stop",
                     "/api/v1/responder/launch"):
            assert c.post(path, headers=bearer("rt"), json={}).status_code == 401, path
        assert c.get("/api/v1/repos", headers=bearer("rt")).status_code == 401


def test_without_responder_token_the_ingest_token_still_briefs():
    cfg = settings(auth={"ui_username": "u", "ui_password": "p", "ingest_token": "it"})
    with TestClient(create_app(AISOC(cfg))) as c:
        assert c.get("/api/v1/responder/session", headers=bearer("it")).status_code == 200
        assert c.get("/api/v1/responder/session").status_code == 401
        assert c.get("/api/v1/incidents", headers=bearer("")).status_code == 401
        assert c.get("/api/v1/incidents", headers=bearer("it")).status_code == 401


def test_briefing_explains_the_api():
    assert "$AISOC_RESPONDER_TOKEN" in briefing(settings(), None)
