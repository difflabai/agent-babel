"""Test email wakes with in-memory outboxes and stubbed SMTP and DNS."""
import hashlib
import json
from pathlib import Path
import smtplib
import ssl
import time
import unittest

from babel.auth import Policy, ScopedStore
from babel.core import Store, BridgeError
from babel.events import EventService, EVENT_NAME
from babel.wake import (CallbackError, EmailTransport, WakeConfig,
                        build_email_message, email_settings_from_env,
                        validate_email_address)
from tests.test_cloud import FakeTransport, KEY, policy

NOTIFY = "notify-fixture@example.com"


def config(**overrides):
    value = {"enabled": True,
             "callback_hosts": {"ada": ["ada.example.com"], "grokbot": ["grok.example.com"]},
             "notify_email": {"ada": NOTIFY}}
    value.update(overrides)
    return WakeConfig(value)


class FakeEmailTransport:
    def __init__(self):
        self.calls = []
        self.result = (250, True)
        self.failure = None

    def send(self, role, address, body):
        self.calls.append((role, address, json.loads(body)))
        if self.failure:
            raise self.failure
        return self.result


class WakeConfigEmailTests(unittest.TestCase):
    def test_deployment_examples_load_with_all_delivery_disabled(self):
        deploy = Path(__file__).resolve().parents[1] / "deploy"
        for filename in ("wake.example.json", "wake.participants.example.json"):
            with self.subTest(filename=filename):
                cfg = WakeConfig.load(deploy / filename)
                self.assertFalse(cfg.enabled)
                self.assertFalse(cfg.grok["enabled"])
                store = Store(":memory:")
                self.addCleanup(store.close)
                EventService(store, policy(), cfg, transport=FakeTransport(),
                             email_transport=FakeEmailTransport())
                self.assertEqual(store.db.execute("SELECT count(*) FROM subscriptions").fetchone()[0], 0)

    def test_notify_email_parsed_and_optional(self):
        self.assertEqual(config().email_for("ada"), NOTIFY)
        self.assertIsNone(config().email_for("grokbot"))
        bare = WakeConfig({"enabled": True, "callback_hosts": {"ada": ["ada.example.com"]}})
        self.assertEqual(bare.notify_email, {})

    def test_email_only_config_is_enabled(self):
        cfg = WakeConfig({"enabled": True, "callback_hosts": {}, "notify_email": {"ada": NOTIFY}})
        self.assertEqual(cfg.email_for("ada"), NOTIFY)

    def test_invalid_notify_email_rejected(self):
        for bad in ("not-an-email", "a@b", "a b@example.com", "a@example.com\nBcc: x@example.com",
                    "a@.example.com", "a@example..com", "", 42, None):
            with self.assertRaises(BridgeError, msg=repr(bad)):
                config(notify_email={"ada": bad})
        with self.assertRaises(BridgeError):
            config(notify_email={"unknown-role-x": NOTIFY})
        with self.assertRaises(BridgeError):
            config(notify_email=["ada"])
        with self.assertRaises(BridgeError):
            validate_email_address("a@example.com\r\nSubject: forged")


class EmailWakeFlowTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.webhook = FakeTransport()
        self.email = FakeEmailTransport()
        self.service = EventService(self.store, policy(), config(),
                                    transport=self.webhook, email_transport=self.email)

    def tearDown(self):
        self.store.close()

    def approved(self, recipient="ada", mid="email-wake-message-01", text="selected secret text"):
        source = "grokbot" if recipient == "ada" else "ada"
        row = self.store.stage(source, recipient, text, message_id=mid)["message"]
        self.store.approve(row["id"])
        return row

    def email_rows(self):
        return self.store.db.execute(
            "SELECT o.* FROM outbox o JOIN subscriptions s ON s.id=o.subscription_id "
            "WHERE s.kind='email'").fetchall()

    def test_subscription_materialized_and_message_enqueued(self):
        subs = self.store.db.execute("SELECT * FROM subscriptions WHERE kind='email'").fetchall()
        self.assertEqual(len(subs), 1)
        self.assertEqual((subs[0]["role"], subs[0]["url"]), ("ada", NOTIFY))
        self.approved()
        self.assertEqual(len(self.email_rows()), 1)

    def test_delivery_is_metadata_only(self):
        row = self.approved()
        self.assertTrue(self.service.process_one())
        self.assertEqual(len(self.email.calls), 1)
        role, address, payload = self.email.calls[0]
        self.assertEqual((role, address), ("ada", NOTIFY))
        self.assertEqual(payload["name"], EVENT_NAME)
        self.assertEqual(payload["data"], {"message_id": row["id"], "recipient": "ada",
                                           "root_id": row["root_id"], "hops": 1})
        self.assertNotIn("selected secret text", json.dumps(payload))
        self.assertEqual(self.store.wake_status()["notifications"], {"accepted": 1})

    def test_acknowledge_before_delivery_cancels_email(self):
        row = self.approved()
        self.store.claim_message(row["id"], "ada", "email-ack-claim-01")
        self.store.acknowledge_claim(row["id"], "ada", "email-ack-claim-01")
        self.assertTrue(self.service.process_one())
        self.assertEqual(self.email.calls, [])
        record = self.email_rows()[0]
        self.assertEqual((record["status"], record["last_error"]), ("canceled", "already_acknowledged"))

    def test_unconfigured_participant_gets_nothing(self):
        self.approved(recipient="grokbot", mid="email-wake-message-02")
        self.assertEqual(self.email_rows(), [])
        self.assertFalse(self.service.process_one())
        self.assertEqual(self.email.calls, [])

    def test_webhook_and_email_coexist_for_same_message(self):
        params = {"name": EVENT_NAME, "arguments": {"recipient": "ada"},
                  "delivery": {"mode": "webhook", "url": "https://ada.example.com/callback",
                               "secret": KEY},
                  "cursor": None}
        self.service.subscribe("ada", params)
        self.approved()
        self.assertEqual(self.store.wake_status()["notifications"], {"pending": 2})
        self.assertTrue(self.service.process_one())
        self.assertTrue(self.service.process_one())
        self.assertEqual(self.store.wake_status()["notifications"], {"accepted": 2})
        self.assertEqual(len(self.email.calls), 1)
        self.assertEqual(len(self.webhook.calls), 2)  # verification + delivery

    def test_smtp_rejection_retries_with_backoff(self):
        self.email.result = (554, False)
        self.approved()
        self.assertTrue(self.service.process_one())
        record = self.email_rows()[0]
        self.assertEqual((record["status"], record["last_error"], record["attempts"]),
                         ("pending", "smtp_5xx", 1))
        self.assertGreater(record["next_attempt"], time.time())

    def test_ambiguous_failure_retries_without_terminal_state(self):
        self.email.failure = CallbackError("timeout")
        self.approved()
        self.assertTrue(self.service.process_one())
        record = self.email_rows()[0]
        self.assertEqual((record["status"], record["last_error"]), ("pending", "uncertain_timeout"))

    def test_removing_config_revokes_subscription_and_cancels_pending(self):
        self.approved()
        self.assertEqual(len(self.email_rows()), 1)
        reduced = WakeConfig({"enabled": True,
                              "callback_hosts": {"ada": ["ada.example.com"],
                                                 "grokbot": ["grok.example.com"]}})
        EventService(self.store, policy(), reduced,
                     transport=self.webhook, email_transport=self.email)
        sub = self.store.db.execute("SELECT active FROM subscriptions WHERE kind='email'").fetchone()
        self.assertEqual(sub[0], 0)
        self.assertEqual(self.email_rows()[0]["status"], "canceled")
        self.assertFalse(self.service.process_one())
        self.assertEqual(self.email.calls, [])


class ParticipantEmailTests(unittest.TestCase):
    """Use an isolated schema-3 participant policy and an in-memory outbox."""

    NOVA = "owner_a.muse.fixture_01"
    ADA = "owner_a.grokbot.fixture_02"

    def fixture_policy(self):
        now = int(time.time())
        participants = {}
        for pid in (self.NOVA, self.ADA):
            owner, client, session = pid.split(".")
            token = "public-synthetic-credential-" + pid
            participants[pid] = {"owner": owner, "client": client, "session": session,
                                 "state": "active", "accepted": True, "activated_at": now - 60,
                                 "expires": None,
                                 "sha256": hashlib.sha256(token.encode()).hexdigest()}
        return Policy({"schema_version": 3,
                       "owners": {"owner_a": {"enabled": True}},
                       "participants": participants,
                       "conversations": {"fixture_grok_muse": {
                           "state": "active", "participants": [self.ADA, self.NOVA],
                           "routes": [{"sender": self.ADA, "recipient": self.NOVA},
                                      {"sender": self.NOVA, "recipient": self.ADA}]}}})

    def test_participant_notify_email_end_to_end(self):
        store = Store(":memory:")
        try:
            pol = self.fixture_policy()
            store.policy_provider = lambda: pol
            store.sync_policy(pol)
            cfg = WakeConfig({"enabled": True, "callback_hosts": {},
                              "notify_email": {self.NOVA: NOTIFY}})
            email = FakeEmailTransport()
            service = EventService(store, pol, cfg, transport=FakeTransport(),
                                   email_transport=email)
            scoped = ScopedStore(store, self.ADA, pol.agents[self.ADA][1], pol)
            row = scoped.stage(self.ADA, self.NOVA, text="participant secret",
                               message_id="participant-email-01",
                               conversation_id="fixture_grok_muse")["message"]
            store.approve(row["id"])
            self.assertTrue(service.process_one())
            self.assertEqual(len(email.calls), 1)
            self.assertEqual(email.calls[0][1], NOTIFY)
            self.assertNotIn("participant secret", json.dumps(email.calls[0][2]))
        finally:
            store.close()


class FakeSMTP:
    def __init__(self, plan):
        self.plan = plan
        self.sent = []
        self.context = None

    def ehlo(self, name):
        pass

    def has_extn(self, name):
        return self.plan.get("starttls", True)

    def starttls(self, context=None):
        self.context = context

    def send_message(self, msg, from_addr=None, to_addrs=None):
        mode = self.plan.get("send", "ok")
        if mode == "reject":
            raise smtplib.SMTPResponseException(554, b"fixture rejection")
        if mode == "ambiguous":
            raise smtplib.SMTPServerDisconnected("fixture disconnect")
        self.sent.append((from_addr, to_addrs, msg["Subject"], msg.get_content()))
        return {}

    def quit(self):
        pass

    def close(self):
        pass


def smtp_transport(plans, **env):
    calls = []

    def factory(target, port, local_hostname=None, timeout=None):
        smtp = FakeSMTP(plans[len(calls)])
        calls.append(smtp)
        return smtp

    base = {"BABEL_SMTP_HOST": "mx.example.com"}
    base.update(env)
    transport = EmailTransport(config(), env=base, smtp_factory=factory,
                               mx_resolver=lambda domain: "unused.example.com",
                               ipv4_resolver=lambda host, port: host)
    return transport, calls


BODY = json.dumps({"eventId": "evt_fixture01", "name": EVENT_NAME,
                   "timestamp": "2026-11-29T00:00:00.000Z",
                   "data": {"message_id": "smtp-fixture-01", "recipient": "ada",
                            "root_id": "smtp-fixture-01", "hops": 1},
                   "cursor": None}).encode()


class EmailTransportTests(unittest.TestCase):
    def test_verified_tls_success_and_message_shape(self):
        transport, calls = smtp_transport([{"send": "ok"}])
        self.assertEqual(transport.send("ada", NOTIFY, BODY), (250, True))
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0].context.check_hostname)
        self.assertEqual(calls[0].context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(calls[0].sent[0][1], [NOTIFY])

    def test_disabled_config_does_not_open_smtp(self):
        transport, calls = smtp_transport([])
        transport.config = WakeConfig()
        with self.assertRaises(BridgeError):
            transport.send("ada", NOTIFY, BODY)
        self.assertFalse(calls)

    def test_refuses_message_text_or_another_recipient_before_delivery(self):
        for change in ({"text": "private body"}, {"recipient": "grokbot"}):
            with self.subTest(change=change):
                payload = json.loads(BODY)
                payload["data"].update(change)
                transport, calls = smtp_transport([])
                with self.assertRaises(CallbackError):
                    transport.send("ada", NOTIFY, json.dumps(payload).encode())
                self.assertFalse(calls)

    def test_definitive_rejection_reports_the_smtp_code(self):
        transport, _ = smtp_transport([{"send": "reject"}] * 3)
        self.assertEqual(transport.send("ada", NOTIFY, BODY), (554, False))

    def test_ambiguous_disconnect_aborts_without_retry(self):
        transport, calls = smtp_transport([{"send": "ambiguous"}, {"send": "ok"}])
        with self.assertRaises(CallbackError) as exc:
            transport.send("ada", NOTIFY, BODY)
        self.assertEqual(exc.exception.reason, "timeout")
        self.assertEqual(len(calls), 1)

    def test_direct_mode_resolves_recipient_domain_mx(self):
        seen = []
        transport, _ = smtp_transport([{"send": "ok"}], BABEL_SMTP_HOST="")
        transport.mx_resolver = lambda domain: seen.append(domain) or "mx.example.com"
        self.assertEqual(transport.send("ada", NOTIFY, BODY), (250, True))
        self.assertEqual(seen, ["example.com"])

    def test_message_is_metadata_only(self):
        payload = json.loads(BODY)
        msg = build_email_message(payload, "babel-wake@babel.255bits.com", NOTIFY,
                                  "babel.255bits.com")
        self.assertEqual(msg["Subject"],
                         "[babel-wake] message approved for ada: smtp-fixture-01")
        self.assertEqual(msg["To"], NOTIFY)
        # Native channel has its own Message-ID namespace so it is not
        # deduplicated against the interim doorbell's copy of the event.
        self.assertTrue(msg["Message-ID"].startswith("<babel-wake-email.evt_fixture01@"))
        content = msg.get_content()
        for field in ("event_id: evt_fixture01", "message_id: smtp-fixture-01",
                      "recipient: ada", "root_id: smtp-fixture-01", "hops: 1"):
            self.assertIn(field, content)

    def test_settings_defaults_and_relay_requirement(self):
        settings = email_settings_from_env({})
        self.assertEqual(settings["from_addr"], "babel-wake@babel.255bits.com")
        self.assertEqual((settings["mode"], settings["port"]), ("direct", 25))
        with self.assertRaises(BridgeError):
            email_settings_from_env({"BABEL_EMAIL_MODE": "relay"})
        relay = email_settings_from_env({"BABEL_EMAIL_MODE": "relay",
                                         "BABEL_SMTP_HOST": "relay.example.com",
                                         "BABEL_SMTP_PORT": "587"})
        self.assertEqual((relay["host"], relay["port"]), ("relay.example.com", 587))


if __name__ == "__main__":
    unittest.main()
