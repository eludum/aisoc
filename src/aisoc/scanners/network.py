"""Outside-in scanners: TLS certificates, DNS/e-mail authentication, exposed ports."""

from __future__ import annotations

import json
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from urllib.parse import urlparse

import dns.resolver
from cryptography import x509

from .base import FindingData, ScanContext, Scanner, ScanResult, security_alert


class TLSScanner(Scanner):
    """Certificate expiry and protocol checks for a list of endpoints.

    Options: endpoints: ["https://app.example.com", "mail.example.com:465"],
             warn_days: 21, critical_days: 7
    """

    name = "tls"
    description = "Certificate expiry, hostname mismatch and legacy TLS on public endpoints."
    default_interval_minutes = 720

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        warn = int(ctx.options.get("warn_days", 21))
        crit = int(ctx.options.get("critical_days", 7))
        for ep in ctx.options.get("endpoints", []):
            u = urlparse(ep if "://" in ep else f"https://{ep}")
            host, port = u.hostname or "", u.port or 443
            try:
                days, version, issuer = self._check(host, port)
            except ssl.SSLCertVerificationError as e:
                res.findings.append(FindingData(
                    key=f"tls:invalid:{host}:{port}", title=f"Invalid certificate on {host}",
                    severity="high", category="tls", resource=f"{host}:{port}",
                    description=str(e)[:500]))
                continue
            except OSError as e:
                res.errors.append(f"{host}:{port}: {e}")
                continue
            if days <= warn:
                res.findings.append(FindingData(
                    key=f"tls:expiry:{host}:{port}", category="tls",
                    title=f"Certificate for {host} expires in {days} days",
                    severity="critical" if days <= crit else "high",
                    resource=f"{host}:{port}", evidence={"days_left": days, "issuer": issuer},
                    remediation_hint="Check the ACME/cert-manager renewal; automated renewal "
                                     "normally runs 30 days ahead, so this means it is failing."))
            if version in ("TLSv1", "TLSv1.1"):
                res.findings.append(FindingData(
                    key=f"tls:legacy:{host}:{port}", category="tls", severity="medium",
                    title=f"{host} negotiates {version}", resource=f"{host}:{port}"))
        return res

    @staticmethod
    def _check(host: str, port: int) -> tuple[int, str, str]:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            version = tls.version() or ""
        cert = x509.load_der_x509_certificate(der)
        days = (cert.not_valid_after_utc - datetime.now(UTC)).days
        issuer = cert.issuer.rfc4514_string()[:200]
        return days, version, issuer


class DNSEmailScanner(Scanner):
    """SPF / DMARC / CAA hygiene per domain — the cheapest anti-spoofing wins there are.

    Options: domains: ["example.com"], require_dmarc: "quarantine" (or "reject")
    """

    name = "dns-email"
    description = "SPF, DMARC and CAA records for your domains."
    default_interval_minutes = 1440

    def _txt(self, name: str) -> list[str]:
        try:
            return [b"".join(r.strings).decode(errors="replace")
                    for r in dns.resolver.resolve(name, "TXT", lifetime=10)]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return []

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        want = ctx.options.get("require_dmarc", "quarantine")
        for d in ctx.options.get("domains", []):
            try:
                spf = [t for t in self._txt(d) if t.lower().startswith("v=spf1")]
                dmarc = [t for t in self._txt(f"_dmarc.{d}") if t.lower().startswith("v=dmarc1")]
            except Exception as e:  # noqa: BLE001
                res.errors.append(f"{d}: {e}")
                continue
            if not spf:
                res.findings.append(FindingData(
                    key=f"dns:spf-missing:{d}", title=f"{d} has no SPF record", severity="medium",
                    category="email", resource=d))
            elif len(spf) > 1:
                res.findings.append(FindingData(
                    key=f"dns:spf-multiple:{d}", title=f"{d} has {len(spf)} SPF records "
                    "(invalid: receivers treat this as a permanent error)", severity="medium",
                    category="email", resource=d, evidence={"spf": spf}))
            elif spf[0].rstrip().endswith("+all"):
                res.findings.append(FindingData(
                    key=f"dns:spf-allow-all:{d}", title=f"{d} SPF allows every sender (+all)",
                    severity="high", category="email", resource=d))
            policy = ""
            if dmarc:
                for part in dmarc[0].split(";"):
                    k, _, v = part.strip().partition("=")
                    if k.lower() == "p":
                        policy = v.strip().lower()
            if not dmarc:
                res.findings.append(FindingData(
                    key=f"dns:dmarc:{d}", title=f"{d} has no DMARC record", severity="medium",
                    category="email", resource=d,
                    remediation_hint=f"Add _dmarc.{d} TXT \"v=DMARC1; p=quarantine; "
                                     "rua=mailto:...\" once SPF/DKIM pass for real senders."))
            elif policy == "none" or (want == "reject" and policy == "quarantine"):
                res.findings.append(FindingData(
                    key=f"dns:dmarc:{d}", title=f"{d} DMARC policy is p={policy}",
                    severity="medium", category="email", resource=d,
                    evidence={"dmarc": dmarc[0]},
                    description="With p=none anyone can send mail that claims to come from "
                                "this domain and receivers will still deliver it.",
                    remediation_hint="Collect rua reports for a couple of weeks, confirm all "
                                     "legitimate senders align, then move to p=quarantine."))
            try:
                dns.resolver.resolve(d, "CAA", lifetime=10)
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                res.findings.append(FindingData(
                    key=f"dns:caa:{d}", title=f"{d} has no CAA record", severity="low",
                    category="tls", resource=d,
                    remediation_hint=f'{d} CAA 0 issue "letsencrypt.org" (plus any other CA '
                                     "you use) so other CAs refuse to issue for the domain."))
            except Exception:  # noqa: BLE001,S110 - CAA lookups fail on some resolvers
                pass
        return res


COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993,
                995, 1433, 1521, 2049, 2375, 2376, 2379, 3000, 3306, 3389, 5000, 5432, 5601,
                5900, 6379, 6443, 8000, 8080, 8443, 8888, 9000, 9090, 9093, 9100, 9200,
                10250, 10255, 11211, 27017, 30000, 32000]


class ExposureScanner(Scanner):
    """TCP connect scan of your public addresses against an allowlist.

    Options:
      hosts: {"203.0.113.10": [22, 80, 443], "198.51.100.7": [443]}
      extra_ports: [ ... ]  (added to the built-in list of commonly abused ports)

    Run it from *outside* your network for meaningful results (aisoc's sentinel or a
    cloud node). A port that is open but not allowlisted becomes a finding; one that
    *just* opened also raises an alert.
    """

    name = "exposure"
    description = "Unexpected open ports on public IP addresses."
    default_interval_minutes = 60

    @staticmethod
    def _open(host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=3):
                return True
        except OSError:
            return False

    def scan(self, ctx: ScanContext) -> ScanResult:
        res = ScanResult()
        hosts: dict[str, list[int]] = ctx.options.get("hosts", {})
        ports = sorted(set(COMMON_PORTS) | set(ctx.options.get("extra_ports", [])))
        for host, allowed in hosts.items():
            with ThreadPoolExecutor(max_workers=32) as ex:
                results = dict(zip(ports, ex.map(lambda p, h=host: self._open(h, p), ports),
                                   strict=True))
            open_ports = sorted(p for p, ok in results.items() if ok)
            prev = json.loads(ctx.state(self.name, host) or "null")
            ctx.set_state(self.name, host, json.dumps(open_ports))
            for p in open_ports:
                if p in allowed:
                    continue
                res.findings.append(FindingData(
                    key=f"exposure:{host}:{p}", title=f"Port {p} is open on {host}",
                    severity="high", category="exposure", resource=f"{host}:{p}",
                    remediation_hint="Close it in the cloud security list / firewall, or add "
                                     "it to the allowlist if it is meant to be public."))
                if prev is not None and p not in prev:
                    res.alerts.append(security_alert(
                        self.name, "NewPublicPort", f"Port {p} on {host} just became reachable "
                        "from the internet.", severity="critical", host=host, port=str(p)))
        return res
