from aisoc.config import Settings
from aisoc.scanners import azure
from aisoc.scanners.base import ScanContext

APP = {
    "id": "/subscriptions/s/resourceGroups/app-rg/providers/Microsoft.App/containerApps/api",
    "name": "api", "type": "Microsoft.App/containerApps",
    "properties": {
        "runningStatus": "Running", "latestRevisionName": "api--2",
        "latestReadyRevisionName": "api--1",
        "configuration": {"ingress": {"external": True, "allowInsecure": True}},
        "template": {"containers": [{
            "name": "api", "image": "ghcr.io/acme/api:latest",
            "env": [{"name": "DB_PASSWORD", "value": "hunter2"},
                    {"name": "API_KEY", "secretRef": "api-key"},
                    {"name": "LOG_LEVEL", "value": "info"}]},
            {"name": "sidecar", "image": "ghcr.io/acme/proxy:1"}]}},
}


class FakeAz:
    def __init__(self, *a):
        pass

    def list(self, path, api):
        if path.endswith("/containerApps"):
            return [APP]
        if path.endswith("/flexibleServers"):
            return [{"id": "/subscriptions/s/resourceGroups/app-rg/x/pg1", "name": "pg1",
                     "properties": {"network": {"publicNetworkAccess": "Enabled"}}}]
        if path.endswith("/firewallRules"):
            return [{"name": "all", "properties": {"startIpAddress": "0.0.0.0",
                                                  "endIpAddress": "255.255.255.255"}}]
        return []

    def close(self):
        pass


def test_azure_scanner_flags_config(monkeypatch):
    monkeypatch.setattr(azure, "AzureClient", FakeAz)
    monkeypatch.setattr(azure.shutil, "which", lambda _: None)
    monkeypatch.setattr(azure.Registry, "created", lambda *a: None)
    opts = {"tenants": [{"name": "client", "tenant_id": "t", "client_id": "c",
                         "client_secret": "x", "subscriptions": ["s"],
                         "target_repos": {"acme/api": "api"}}]}
    res = azure.AzureScanner().scan(ScanContext(Settings(), None, None, None, None, opts))
    keys = {f.key.split(":", 3)[-1]: f for f in res.findings}
    assert "revision-not-ready" in keys and "insecure-ingress" in keys
    assert "plain-secret:api:DB_PASSWORD" in keys
    assert not any("API_KEY" in k or "LOG_LEVEL" in k for k in keys)
    assert "hunter2" not in repr([f.__dict__ for f in res.findings])  # never leak values
    assert keys["plain-secret:api:DB_PASSWORD"].target_repo == "api"
    assert "latest:api" in keys
    # Azure adds default probes to the main container of an app with ingress, not to sidecars.
    assert "no-probes:api" not in keys and "no-probes:sidecar" in keys
    assert any(f.severity == "critical" and "pg1" in f.title for f in res.findings)
