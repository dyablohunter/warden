"""Email notifications with an hourly throttle and digest of queued messages."""
from __future__ import annotations

import logging
import re
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from warden import __version__
from warden.config import severity_rank

log = logging.getLogger("warden.notify")

MAX_SEND_ATTEMPTS = 6


def _attempts(row) -> int:
    """How many digests have already tried to deliver this queued mail."""
    m = re.search(r"attempt (\d+)", row["error"] or "")
    return int(m.group(1)) if m else 0


def _subject(text: str) -> str:
    """A header cannot hold CR/LF. Titles are written by the LLM, and a newline in one made
    EmailMessage raise, so the report was dropped instead of sent."""
    return " ".join(str(text).split())[:200] or "(no subject)"


class Mailer:
    def __init__(self, settings, db):
        self.s, self.db = settings, db

    def should_email(self, severity: str) -> bool:
        return severity_rank(severity) >= severity_rank(self.s.email_min_severity)

    def notify(self, title: str, body: str, severity: str = "medium", force: bool = False) -> str:
        """Send now if within throttle, else queue for the next digest. Returns a status string."""
        if not force and not self.should_email(severity):
            return f"not emailed (severity {severity} < EMAIL_MIN_SEVERITY {self.s.email_min_severity})"
        subject = _subject(f"[warden][{self.s.hostname}][{severity.upper()}] {title}")
        full = self._wrap(body, severity)
        if not self.s.email_configured:
            self.db.email_log(subject, severity, full, sent=False, error="email not configured")
            log.warning("email not configured; would have sent: %s", subject)
            return "email not configured (set EMAIL_TO and SMTP_HOST)"
        sent_last_hour = self.db.emails_sent_since(time.time() - 3600)
        cap = self.s.email_max_per_hour * (2 if severity == "critical" else 1)
        if not force and sent_last_hour >= cap:
            self.db.email_log(subject, severity, full, sent=False, error="queued")
            return "throttled: queued for the next digest"
        # a failed direct send is queued (attempt 1), so the digest retries it rather than the
        # alert being recorded as failed and forgotten
        return self._send_logged(subject, severity, full, requeue=True)

    def flush_digest(self) -> str | None:
        queued = self.db.emails_queued()
        if not queued or not self.s.email_configured:
            return None
        if self.db.emails_sent_since(time.time() - 3600) >= self.s.email_max_per_hour:
            return None
        # Back off between failed digests: flush_digest runs on every main-loop tick, and six
        # attempts a few seconds apart would give up on an outage almost at once.
        if time.time() < float(self.db.kv_get("email.retry_after") or 0):
            return None
        top = max(queued, key=lambda e: severity_rank(e["severity"]))["severity"]
        subject = _subject(f"[warden][{self.s.hostname}][{top.upper()}] digest of {len(queued)} queued reports")
        body = "\n\n".join(f"===== {e['subject']} ({time.strftime('%Y-%m-%d %H:%M', time.localtime(e['ts']))}) =====\n{e['body']}" for e in queued)
        status = self._send_logged(subject, top, body[:200000])
        if status == "sent":
            self.db.emails_mark([e["id"] for e in queued], "sent in digest")
            self.db.kv_set("email.retry_after", "0")
        else:
            worst = max(_attempts(e) for e in queued)
            # 5, 10, 20, 40, 80 min: MAX_SEND_ATTEMPTS spans about 2.5 hours of SMTP outage
            self.db.kv_set("email.retry_after", str(time.time() + 300 * 2 ** min(worst, 5)))
            # Keep them queued so the next digest retries: an SMTP outage must not silently
            # swallow alerts. Give up only after MAX_SEND_ATTEMPTS so the queue cannot grow for ever.
            for e in queued:
                tries = _attempts(e) + 1
                if tries < MAX_SEND_ATTEMPTS:
                    self.db.emails_mark([e["id"]], f"queued (attempt {tries})")
            given_up = [e["id"] for e in queued if _attempts(e) + 1 >= MAX_SEND_ATTEMPTS]
            if given_up:
                self.db.emails_mark(given_up, f"gave up after {MAX_SEND_ATTEMPTS} attempts: {status}"[:500])
                log.error("gave up delivering %d queued email(s)", len(given_up))
        return status

    def _wrap(self, body: str, severity: str) -> str:
        return (
            f"Host: {self.s.hostname}\nTime: {time.strftime('%Y-%m-%d %H:%M:%S %Z')}\nSeverity: {severity.upper()}\n\n"
            f"{body.strip()}\n\n--\nWarden {__version__} · autonomy={self.s.autonomy} · "
            f"LLM={self.s.llm.provider + '/' + self.s.llm.model if self.s.llm else 'n/a'}\n"
            f"CLI: warden status | warden incidents | journalctl -u warden\n"
        )

    def _send_logged(self, subject: str, severity: str, body: str, requeue: bool = False) -> str:
        try:
            self.send_raw(subject, body)
            self.db.email_log(subject, severity, body, sent=True)
            log.info("email sent: %s", subject)
            return "sent"
        except Exception as exc:  # noqa: BLE001 — never crash the daemon over SMTP
            error = f"queued (attempt 1): {exc}" if requeue else str(exc)
            self.db.email_log(subject, severity, body, sent=False, error=error[:500])
            log.error("email failed%s: %s", " (queued for retry)" if requeue else "", exc)
            return f"email failed: {exc}"

    def send_raw(self, subject: str, body: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = self.s.email_from
        msg["To"] = ", ".join(self.s.email_to)
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain=self.s.hostname)
        msg.set_content(body)
        ctx = ssl.create_default_context()
        if self.s.smtp_port == 465:
            with smtplib.SMTP_SSL(self.s.smtp_host, self.s.smtp_port, context=ctx, timeout=30) as smtp:
                self._login_send(smtp, msg, encrypted=True)
        else:
            with smtplib.SMTP(self.s.smtp_host, self.s.smtp_port, timeout=30) as smtp:
                smtp.ehlo()
                encrypted = False
                if smtp.has_extn("starttls"):
                    smtp.starttls(context=ctx)
                    smtp.ehlo()
                    encrypted = True
                self._login_send(smtp, msg, encrypted)

    def _login_send(self, smtp, msg, encrypted: bool) -> None:
        if self.s.smtp_user:
            # STARTTLS can be stripped by anything on the path. Never hand the password to a
            # plaintext session: a relay on loopback needs no password, anything else needs TLS.
            if not encrypted and self.s.smtp_require_tls:
                raise smtplib.SMTPException(
                    f"{self.s.smtp_host}:{self.s.smtp_port} offered no STARTTLS; refusing to send "
                    "SMTP_USER/SMTP_PASSWORD in the clear (set SMTP_REQUIRE_TLS=false to allow it)"
                )
            smtp.login(self.s.smtp_user, self.s.smtp_password)
        smtp.send_message(msg)
