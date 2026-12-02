"""Notification channels: ntfy (phone push) and SMTP email.

Channels never raise: a failed delivery is recorded in the `notifications` table and
surfaced on the dashboard and in metrics, but it never blocks ingest or other channels.
"""

from __future__ import annotations

import logging
import re
import smtplib
import ssl
from dataclasses import dataclass, field
from datetime import timedelta
from email.message import EmailMessage
from html import escape as html_escape

import httpx
from sqlalchemy import func, select

from ..config import EmailConfig, NtfyConfig
from ..db import Database
from ..models import Notification, utcnow

log = logging.getLogger(__name__)


@dataclass
class Message:
    title: str
    body: str
    priority: int = 3  # 1 (min) .. 5 (urgent), ntfy semantics
    tags: list[str] = field(default_factory=list)
    click: str = ""
    # ntfy action buttons, e.g. {"action": "http", "label": "Ack", "url": ..., "method": "POST"}
    actions: list[dict] = field(default_factory=list)
    html: str = ""
    incident_id: int | None = None
    finding_id: int | None = None
    # (label, url) pairs: rendered as a "Links" block in e-mail, as buttons in HTML mail.
    links: list[tuple[str, str]] = field(default_factory=list)

    def text_with_links(self) -> str:
        links = [(lbl, u) for lbl, u in self.links if u]
        if not links:
            return self.body
        return self.body + "\n\nLinks:\n" + "\n".join(f"- {lbl}: {u}" for lbl, u in links)

    def html_with_links(self) -> str:
        if self.html:
            return self.html
        links = [(lbl, u) for lbl, u in self.links if u]
        esc = html_escape(self.body)
        # Bare URLs inside the body become clickable too.
        esc = re.sub(r"(https?://[^\s<]+)", r'<a href="\1">\1</a>', esc)
        buttons = "".join(
            f'<a href="{html_escape(u, quote=True)}" style="display:inline-block;margin:0 8px 8px 0;'
            f'padding:8px 14px;border-radius:6px;background:#2563eb;color:#fff;'
            f'text-decoration:none;font:600 14px sans-serif">{html_escape(lbl)}</a>'
            for lbl, u in links)
        return (f'<div style="font:14px/1.5 sans-serif;color:#111">'
                f'<pre style="white-space:pre-wrap;font:14px/1.5 sans-serif;margin:0 0 16px">'
                f'{esc}</pre>{buttons}</div>')


class NtfyChannel:
    name = "ntfy"

    def __init__(self, cfg: NtfyConfig) -> None:
        self.cfg = cfg

    @property
    def configured(self) -> bool:
        return bool(self.cfg.url and self.cfg.topic)

    def send(self, msg: Message) -> str | None:
        """Returns None on success, else an error string."""
        if not self.configured:
            return "ntfy not configured"
        payload = {
            "topic": self.cfg.topic,
            "title": msg.title[:250],
            "message": msg.body[:3900],
            "priority": max(1, min(5, msg.priority)),
            "tags": msg.tags,
        }
        if msg.click:
            payload["click"] = msg.click
        if msg.actions:
            payload["actions"] = msg.actions[:3]
        headers = {}
        if self.cfg.token:
            headers["Authorization"] = f"Bearer {self.cfg.token}"
        try:
            r = httpx.post(self.cfg.url.rstrip("/"), json=payload, headers=headers, timeout=15)
            if r.status_code >= 300:
                return f"ntfy HTTP {r.status_code}: {r.text[:200]}"
        except httpx.HTTPError as e:
            return f"ntfy error: {e}"
        return None


class EmailChannel:
    name = "email"

    def __init__(self, cfg: EmailConfig) -> None:
        self.cfg = cfg

    @property
    def configured(self) -> bool:
        return bool(self.cfg.host and self.cfg.sender and self.cfg.recipients)

    def send(self, msg: Message) -> str | None:
        if not self.configured:
            return "email not configured"
        em = EmailMessage()
        em["Subject"] = msg.title[:250]
        em["From"] = self.cfg.sender
        em["To"] = ", ".join(self.cfg.recipients)
        em.set_content(msg.text_with_links())
        em.add_alternative(msg.html_with_links(), subtype="html")
        try:
            with smtplib.SMTP(self.cfg.host, self.cfg.port, timeout=30) as smtp:
                if self.cfg.starttls:
                    smtp.starttls(context=ssl.create_default_context())
                if self.cfg.username:
                    smtp.login(self.cfg.username, self.cfg.password)
                smtp.send_message(em)
        except (OSError, smtplib.SMTPException) as e:
            return f"smtp error: {e}"
        return None


class Notifier:
    def __init__(self, db: Database, ntfy: NtfyChannel, email: EmailChannel) -> None:
        self.db = db
        self.ntfy = ntfy
        self.email = email

    def _emails_last_24h(self) -> int:
        with self.db.session() as s:
            return s.scalar(select(func.count(Notification.id)).where(
                Notification.channel == "email", Notification.ok == 1,
                Notification.sent_at >= utcnow() - timedelta(hours=24))) or 0

    def _record(self, channel: str, msg: Message, err: str | None) -> None:
        from ..metrics import NOTIFICATIONS

        NOTIFICATIONS.labels(channel, "error" if err else "ok").inc()
        if err:
            log.warning("notification via %s failed: %s", channel, err)
        with self.db.session() as s:
            s.add(Notification(channel=channel, subject=msg.title[:300], priority=msg.priority,
                               incident_id=msg.incident_id, finding_id=msg.finding_id,
                               ok=0 if err else 1, error=err or ""))

    def push(self, msg: Message) -> bool:
        if not self.ntfy.configured:
            return False
        err = self.ntfy.send(msg)
        self._record("ntfy", msg, err)
        return err is None

    def mail(self, msg: Message, *, bypass_limit: bool = False) -> bool:
        if not self.email.configured:
            return False
        if not bypass_limit and self._emails_last_24h() >= self.email.cfg.daily_limit:
            self._record("email", msg, "daily email limit reached; suppressed")
            return False
        err = self.email.send(msg)
        self._record("email", msg, err)
        return err is None
