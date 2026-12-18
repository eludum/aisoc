"""Command line: `aisoc serve | sentinel | scan | import | notify-test | digest | config`."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time

from . import __version__
from .config import load_settings


def _setup_logging(level: str) -> None:
    logging.basicConfig(level=getattr(logging, level.upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # Per-request client logs drown out everything else at INFO.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _hide_environment() -> None:
    """Make /proc/<pid>/environ unreadable for other processes of the same user.

    The server's environment holds every secret; the fix worker's `claude` runs as the same
    UID. PR_SET_DUMPABLE=0 hands the /proc entries to root.
    """
    if sys.platform != "linux":
        return
    import ctypes

    if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:
        logging.getLogger(__name__).warning("could not protect the process environment")


def cmd_checks(args: argparse.Namespace) -> int:
    from .remediate.checks import main as checks_main

    return checks_main()


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .service import AISOC
    from .web.app import create_app

    settings = load_settings(args.config)
    _setup_logging(settings.log_level)
    _hide_environment()
    app = create_app(AISOC(settings))
    uvicorn.run(app, host=args.host, port=args.port, log_level=settings.log_level.lower(),
                access_log=False, proxy_headers=True)
    return 0


def cmd_sentinel(args: argparse.Namespace) -> int:
    """A dead-man's switch for aisoc itself. Run it on a *different* failure domain.

    It checks a list of URLs (aisoc's /healthz, Prometheus, an app) and pushes via ntfy
    when one fails `failures_before_alert` times in a row, and again when it recovers.
    Nothing else: no database, no LLM, so there is very little that can break.
    """
    import httpx

    from .notify import Message, NtfyChannel

    settings = load_settings(args.config)
    _setup_logging(settings.log_level)
    log = logging.getLogger("aisoc.sentinel")
    sc = settings.sentinel
    ntfy = NtfyChannel(settings.notify.ntfy)
    if not sc.targets or not ntfy.configured:
        log.error("sentinel needs sentinel.targets and notify.ntfy configured")
        return 2
    fails = dict.fromkeys(sc.targets, 0)
    down: set[str] = set()
    log.info("sentinel watching %s every %ss", sc.targets, sc.interval_seconds)
    while True:
        for url in sc.targets:
            try:
                ok = httpx.get(url, timeout=10).status_code < 400
            except httpx.HTTPError:
                ok = False
            if ok:
                if url in down:
                    down.discard(url)
                    ntfy.send(Message(title=f"[sentinel] RECOVERED {url}",
                                      body=f"{url} answers again.", priority=3,
                                      tags=["white_check_mark"]))
                fails[url] = 0
                continue
            fails[url] += 1
            log.warning("%s failed (%d)", url, fails[url])
            if fails[url] == sc.failures_before_alert and url not in down:
                down.add(url)
                err = ntfy.send(Message(
                    title=f"[sentinel] DOWN {url}",
                    body=f"{url} failed {fails[url]} checks in a row "
                         f"({fails[url] * sc.interval_seconds // 60} min). If this is aisoc or "
                         f"the monitoring stack, alerts are not being delivered.",
                    priority=5, tags=["rotating_light"]))
                if err:
                    log.error("sentinel could not push: %s", err)
        time.sleep(sc.interval_seconds)


def cmd_scan(args: argparse.Namespace) -> int:
    from .service import AISOC

    settings = load_settings(args.config)
    _setup_logging(settings.log_level)
    soc = AISOC(settings)
    names = args.names or soc.enabled_scanners()
    for name in names:
        r = soc.run_scanner(name)
        print(f"== {name}: {len(r.findings)} findings, {len(r.alerts)} alerts")
        for f in sorted(r.findings, key=lambda f: f.severity):
            print(f"  [{f.severity:8}] {f.title}")
        for a in r.alerts:
            print(f"  ALERT {a.name}: {a.summary[:120]}")
        for e in r.errors:
            print(f"  error: {e}")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    import yaml

    from .scanners.base import FindingData, ScanResult
    from .service import AISOC

    settings = load_settings(args.config)
    soc = AISOC(settings)
    with open(args.file) as fh:
        body = yaml.safe_load(fh) or []
    items = body.get("findings", []) if isinstance(body, dict) else body
    new, _ = soc.reconcile("manual", ScanResult(findings=[FindingData(**i) for i in items],
                                                complete=False))
    print(f"imported {len(items)} findings ({new} new)")
    return 0


def cmd_notify_test(args: argparse.Namespace) -> int:
    from .db import Database
    from .notify import EmailChannel, Message, Notifier, NtfyChannel

    settings = load_settings(args.config)
    db = Database(settings.database_url)
    db.create_all()
    n = Notifier(db, NtfyChannel(settings.notify.ntfy), EmailChannel(settings.notify.email))
    msg = Message(title=f"[aisoc] test notification ({settings.cluster_name})",
                  body="If you can read this, the channel works.", priority=args.priority,
                  tags=["test_tube"])
    print("ntfy :", "sent" if n.push(msg) else "not sent (unconfigured or failed)")
    if args.email:
        print("email:", "sent" if n.mail(msg, bypass_limit=True) else "not sent")
    return 0


def cmd_digest(args: argparse.Namespace) -> int:
    from .db import Database
    from .digest import build_digest
    from .notify import EmailChannel, Notifier, NtfyChannel

    settings = load_settings(args.config)
    db = Database(settings.database_url)
    db.create_all()
    msg = build_digest(settings, db)
    if args.send:
        n = Notifier(db, NtfyChannel(settings.notify.ntfy), EmailChannel(settings.notify.email))
        print("sent" if n.mail(msg, bypass_limit=True) else "not sent")
    else:
        print(msg.body)
    return 0


def cmd_config(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
    data = settings.model_dump()
    # Never print secrets.
    for path in (("notify", "ntfy", "token"), ("notify", "email", "password"),
                 ("llm", "api_key"), ("remediation", "github_token"),
                 ("auth", "ingest_token"), ("auth", "ui_password"),
                 ("responder", "launch_token")):
        node = data
        for p in path[:-1]:
            node = node[p]
        if node.get(path[-1]):
            node[path[-1]] = "***"
    print(json.dumps(data, indent=2, default=str))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="aisoc", description=__doc__)
    p.add_argument("--version", action="version", version=f"aisoc {__version__}")
    p.add_argument("-c", "--config", help="config file (default: $AISOC_CONFIG)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the web service and background loops")
    s.add_argument("--host", default="0.0.0.0")  # noqa: S104 - container default
    s.add_argument("--port", type=int, default=8080)
    s.set_defaults(fn=cmd_serve)

    sub.add_parser("sentinel", help="run the external dead-man's switch").set_defaults(
        fn=cmd_sentinel)

    s = sub.add_parser("scan", help="run scanners once and print results")
    s.add_argument("names", nargs="*")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("import", help="import manual findings from YAML")
    s.add_argument("file")
    s.set_defaults(fn=cmd_import)

    s = sub.add_parser("notify-test", help="send a test notification")
    s.add_argument("--priority", type=int, default=3)
    s.add_argument("--email", action="store_true")
    s.set_defaults(fn=cmd_notify_test)

    s = sub.add_parser("digest", help="print (or --send) the weekly digest")
    s.add_argument("--send", action="store_true")
    s.set_defaults(fn=cmd_digest)

    sub.add_parser("checks", help="MCP server with the fix worker's checks (internal)") \
        .set_defaults(fn=cmd_checks)

    sub.add_parser("config", help="print the effective configuration (secrets masked)") \
        .set_defaults(fn=cmd_config)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
