import json
import os
import unittest
import urllib.error
from unittest.mock import MagicMock, patch
from certguard.notifications import Email, Webhook, _NoRedirect


EVENT={"target":"gateway","previous_status":"ok","status":"warning","message":"Near expiry",
       "checked_at":"2026-01-01T00:00:00Z","not_after":"2026-01-10T00:00:00Z"}


class NotificationTests(unittest.TestCase):
    def test_webhook_rejects_plaintext_or_userinfo(self):
        for url in ("http://example.invalid/hook","https://user:secret@example.invalid/hook","invalid"):
            with self.subTest(url=url), patch.dict(os.environ,{"HOOK_URL":url}), self.assertRaises(ValueError):
                Webhook("hook","HOOK_URL").send(EVENT)

    def test_webhook_slack_payload_and_no_redirect(self):
        opener=MagicMock()
        opener.open.return_value.__enter__.return_value.status=200
        with patch.dict(os.environ,{"HOOK_URL":"https://example.invalid/hook"}), \
             patch("certguard.notifications.urllib.request.build_opener",return_value=opener):
            Webhook("hook","HOOK_URL","slack").send(EVENT)
        request=opener.open.call_args.args[0]
        self.assertEqual(request.get_method(),"POST")
        self.assertIn("gateway",json.loads(request.data)["text"])
        self.assertIsNone(_NoRedirect().redirect_request(None,None,302,"",{}, "https://other.invalid"))

    def test_email_starttls_precedes_login(self):
        smtp=MagicMock()
        client=smtp.__enter__.return_value
        client.send_message.return_value={}
        with patch.dict(os.environ,{"SMTP_SECRET":"fake-test-secret"}), \
             patch("certguard.notifications.smtplib.SMTP",return_value=smtp):
            Email("mail","smtp.example.invalid","sender@example.invalid",("ops@example.invalid",),
                  username="sender",password_env="SMTP_SECRET").send(EVENT)
        methods=[call[0] for call in client.method_calls]
        self.assertLess(methods.index("starttls"),methods.index("login"))
        self.assertLess(methods.index("login"),methods.index("send_message"))
        message=client.send_message.call_args.args[0]
        self.assertNotIn("fake-test-secret",message.as_string())

    def test_email_rejects_plaintext_mode(self):
        with self.assertRaises(ValueError):
            Email("mail","smtp.example.invalid","sender@example.invalid",("ops@example.invalid",),mode="plain")
