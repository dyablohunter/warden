import smtplib
import unittest

from tests.helpers import make_db, make_settings
from warden import notify


class FakeSMTP:
    """Just enough of smtplib.SMTP to exercise the TLS decision."""

    def __init__(self, offers_starttls: bool):
        self.offers_starttls = offers_starttls
        self.logged_in = False
        self.sent = []
        self.started_tls = False

    def ehlo(self):
        pass

    def has_extn(self, name):
        return name == "starttls" and self.offers_starttls

    def starttls(self, context=None):
        self.started_tls = True

    def login(self, user, password):
        self.logged_in = True

    def send_message(self, msg):
        self.sent.append(msg)


class SubjectTests(unittest.TestCase):
    def test_newlines_are_collapsed(self):
        """An LLM-written title with a newline used to make EmailMessage raise, dropping the mail."""
        self.assertEqual(notify._subject("two\nlines\r\nhere"), "two lines here")
        self.assertEqual(notify._subject(""), "(no subject)")
        self.assertLessEqual(len(notify._subject("x" * 500)), 200)

    def test_a_title_with_a_newline_still_sends(self):
        s = make_settings(EMAIL_TO="a@b.c", SMTP_HOST="localhost")
        m = notify.Mailer(s, make_db())
        captured = []
        m.send_raw = lambda subject, body: captured.append(subject)
        self.assertEqual(m.notify("disk full\nInjected: header", "body", "high"), "sent")
        self.assertEqual(len(captured), 1)
        self.assertNotIn("\n", captured[0])


class TlsTests(unittest.TestCase):
    def setUp(self):
        self.s = make_settings(EMAIL_TO="a@b.c", SMTP_HOST="mail.example", SMTP_USER="u", SMTP_PASSWORD="p")
        self.m = notify.Mailer(self.s, make_db())

    def test_password_is_not_sent_without_tls(self):
        smtp = FakeSMTP(offers_starttls=False)
        with self.assertRaises(smtplib.SMTPException):
            self.m._login_send(smtp, object(), encrypted=False)
        self.assertFalse(smtp.logged_in)
        self.assertEqual(smtp.sent, [])

    def test_password_is_sent_over_tls(self):
        smtp = FakeSMTP(offers_starttls=True)
        self.m._login_send(smtp, object(), encrypted=True)
        self.assertTrue(smtp.logged_in)
        self.assertEqual(len(smtp.sent), 1)

    def test_the_requirement_can_be_turned_off(self):
        self.s.smtp_require_tls = False
        smtp = FakeSMTP(offers_starttls=False)
        self.m._login_send(smtp, object(), encrypted=False)
        self.assertTrue(smtp.logged_in)

    def test_no_credentials_means_no_tls_requirement(self):
        self.s.smtp_user = ""
        smtp = FakeSMTP(offers_starttls=False)
        self.m._login_send(smtp, object(), encrypted=False)
        self.assertFalse(smtp.logged_in)
        self.assertEqual(len(smtp.sent), 1)


class DigestRetryTests(unittest.TestCase):
    def setUp(self):
        self.s = make_settings(EMAIL_TO="a@b.c", SMTP_HOST="mail.example", EMAIL_MAX_PER_HOUR="1")
        self.db = make_db()
        self.m = notify.Mailer(self.s, self.db)

    def test_a_failed_digest_stays_queued_then_gives_up(self):
        """An SMTP outage must not silently swallow alerts."""
        self.db.email_log("queued one", "high", "body", sent=False, error="queued")
        self.m.send_raw = lambda s, b: (_ for _ in ()).throw(OSError("smtp down"))
        for i in range(notify.MAX_SEND_ATTEMPTS - 1):
            self.m.flush_digest()
            self.assertEqual(len(self.db.emails_queued()), 1, f"lost the alert on attempt {i + 1}")
            self.db.kv_set("email.retry_after", "0")  # let the backoff elapse
        self.m.flush_digest()
        self.assertEqual(self.db.emails_queued(), [])  # given up, not retried for ever

    def test_failed_digests_back_off(self):
        """flush_digest runs every tick; without a backoff six attempts would take seconds."""
        self.db.email_log("queued one", "high", "body", sent=False, error="queued")
        calls = []
        self.m.send_raw = lambda s, b: calls.append(1) or (_ for _ in ()).throw(OSError("smtp down"))
        for _ in range(5):
            self.m.flush_digest()
        self.assertEqual(len(calls), 1, "retried without waiting")

    def test_a_failed_direct_send_is_retried_by_the_digest(self):
        self.m.send_raw = lambda s, b: (_ for _ in ()).throw(OSError("connection lost"))
        self.assertIn("failed", self.m.notify("disk full", "body", "critical"))
        self.assertEqual(len(self.db.emails_queued()), 1, "the alert was dropped instead of queued")
        self.m.send_raw = lambda s, b: None
        self.assertEqual(self.m.flush_digest(), "sent")
        self.assertEqual(self.db.emails_queued(), [])

    def test_a_successful_digest_clears_the_queue(self):
        self.db.email_log("queued one", "high", "body", sent=False, error="queued")
        self.m.send_raw = lambda s, b: None
        self.assertEqual(self.m.flush_digest(), "sent")
        self.assertEqual(self.db.emails_queued(), [])


if __name__ == "__main__":
    unittest.main()
