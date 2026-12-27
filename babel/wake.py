"""Standard Webhooks HTTPS transport and native email wake channel.

HTTPS callbacks stay disabled until an operator enables egress. Email is a
separate wake channel: it is not a callback URL, carries arrival metadata
only (never message text), and is configured per participant in wake.json
(`notify_email`) with the SMTP sender configured by environment.
"""
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
import base64
from email.message import EmailMessage
from email.utils import formatdate
import hashlib
import hmac
from http.client import HTTPSConnection
import ipaddress
import json
import os
from pathlib import Path
import re
import smtplib
import socket
import ssl
import struct
import threading
import time
from urllib.parse import urlsplit
from .core import AGENTS, BridgeError, fields, agent

EMAIL_ADDRESS = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\Z")

def validate_email_address(value):
    """Return a syntactically valid single email address or raise.

    Deliberately strict: one address, ASCII only, no whitespace or header
    characters, a dotted domain. This is an operator-configured delivery
    target, never user-supplied message content.
    """
    if (not isinstance(value, str) or len(value) > 254 or not value.isascii()
            or any(ord(c) < 33 or ord(c) > 126 for c in value)
            or not EMAIL_ADDRESS.fullmatch(value)):
        raise BridgeError("Invalid notification email address")
    domain = value.rsplit("@", 1)[1]
    if domain.endswith(".invalid") or ".." in value:
        raise BridgeError("Invalid notification email address")
    return value

class CallbackError(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)  # Never include callback URLs, response bodies or secrets.

def key_bytes(secret):
    if not isinstance(secret, str) or not secret.startswith("whsec_") or len(secret) > 100:
        raise BridgeError("A Standard Webhooks whsec_ signing secret is required")
    try:
        key = base64.b64decode(secret[6:], validate=True)
    except (ValueError, TypeError):
        raise BridgeError("Invalid signing secret") from None
    if not 24 <= len(key) <= 64:
        raise BridgeError("Signing key must decode to 24–64 bytes")
    return key

def signed_headers(secret, webhook_id, body, subscription_id, old_secret=None, signed_at=None):
    stamp = str(int(time.time()) if signed_at is None else signed_at)
    signed = webhook_id.encode("ascii") + b"." + stamp.encode("ascii") + b"." + body
    signatures = []
    for value in (secret, old_secret):
        if value:
            signature = base64.b64encode(hmac.new(key_bytes(value), signed, hashlib.sha256).digest()).decode("ascii")
            signatures.append("v1," + signature)
    return {"Content-Type": "application/json", "webhook-id": webhook_id,
            "webhook-timestamp": stamp, "webhook-signature": " ".join(signatures),
            "X-MCP-Subscription-Id": subscription_id}

class WakeConfig:
    def __init__(self, config=None):
        config = config or {"enabled": False, "callback_hosts": {}}
        fields(config, ("enabled", "callback_hosts", "grok", "grok_routines", "notify_email"), ("enabled", "callback_hosts"))
        if type(config["enabled"]) is not bool or not isinstance(config["callback_hosts"], dict):
            raise BridgeError("Invalid wake configuration")
        self.enabled = config["enabled"]
        self.grok = config.get("grok", {"enabled": False})
        fields(self.grok, ("enabled", "url", "sender_key"), ("enabled",))
        if type(self.grok["enabled"]) is not bool:
            raise BridgeError("Invalid Grok wake configuration")
        if self.grok["enabled"]:
            fields(self.grok, ("enabled", "url", "sender_key"), ("enabled", "url", "sender_key"))
            key = self.grok["sender_key"]
            if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9._~+/-]{20,512}=*", key):
                raise BridgeError("Grok sender key must be a non-placeholder Bearer credential")
        self.grok_routines=config.get("grok_routines",{})
        if not isinstance(self.grok_routines,dict) or len(self.grok_routines)>64:
            raise BridgeError("Invalid participant Grok routine configuration")
        for role,routine in self.grok_routines.items():
            agent(role)
            if role in AGENTS: raise BridgeError("Participant routine requires a distinct instance ID")
            fields(routine,("enabled","url","sender_key"),("enabled",))
            if type(routine["enabled"]) is not bool: raise BridgeError("Invalid Grok routine state")
            if routine["enabled"]:
                fields(routine,("enabled","url","sender_key"),("enabled","url","sender_key"))
                if not isinstance(routine["sender_key"],str) or not re.fullmatch(r"[A-Za-z0-9._~+/-]{20,512}=*",routine["sender_key"]):
                    raise BridgeError("Invalid Grok routine sender credential")
        self.notify_email = {}
        raw_notify = config.get("notify_email", {})
        if not isinstance(raw_notify, dict) or len(raw_notify) > 64:
            raise BridgeError("Invalid email notification configuration")
        for role, address in raw_notify.items():
            agent(role)
            self.notify_email[role] = validate_email_address(address)
        self.hosts = {}
        for role, hosts in config["callback_hosts"].items():
            agent(role)
            if not isinstance(hosts, list) or len(hosts) > 8:
                raise BridgeError("Invalid callback allowlist")
            if any(not isinstance(h, str) or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*[a-z0-9]", h)
                   or "." not in h or h.endswith(".invalid") for h in hosts):
                raise BridgeError("Callback allowlist must contain actual approved DNS hostnames")
            self.hosts[role] = frozenset(hosts)
        if self.grok["enabled"]:
            self.destination("grokbot", self.grok["url"])
        for role,routine in self.grok_routines.items():
            if routine["enabled"]: self.destination(role,routine["url"])
        if self.enabled and not self.hosts and not self.notify_email:
            raise BridgeError("Enabled wakes require recipient callback host allowlists or email notifications")

    def email_for(self, role):
        return self.notify_email.get(role)

    @classmethod
    def load(cls, filename=None):
        if not filename:
            return cls()
        path = Path(filename)
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 8192:
            raise BridgeError("Wake config must be a regular file of at most 8 KiB")
        try:
            result=cls(json.loads(path.read_text(encoding="utf-8")))
            result.source_file=str(path)
            return result
        except (ValueError, UnicodeError, TypeError):
            raise BridgeError("Invalid wake configuration") from None

    def grok_for(self,role):
        return self.grok if role=="grokbot" else self.grok_routines.get(role,{"enabled":False})

    def destination(self, role, url):
        if not self.enabled:
            raise BridgeError("Wake delivery is disabled until explicitly configured", 403)
        if not isinstance(url, str) or len(url) > 2048 or any(ord(c) < 33 or ord(c) > 126 for c in url):
            raise BridgeError("Invalid callback URL")
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or parsed.username or parsed.password or parsed.fragment or parsed.query
                or not parsed.hostname or parsed.netloc != parsed.hostname or not parsed.path
                or parsed.hostname not in self.hosts.get(role, ())):
            raise BridgeError("Callback must use an approved recipient HTTPS hostname on port 443; no URL credentials or query")
        return parsed

DNS_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="babel-dns")
DNS_SLOTS = threading.BoundedSemaphore(2)

def resolve_bounded(host):
    if not DNS_SLOTS.acquire(blocking=False):
        raise CallbackError("timeout")
    future = DNS_POOL.submit(socket.getaddrinfo, host, 443, type=socket.SOCK_STREAM)
    future.add_done_callback(lambda _future: DNS_SLOTS.release())
    try:
        return future.result(timeout=3)
    except FutureTimeout:
        raise CallbackError("timeout") from None

def public_addresses(host):
    try:
        addresses = resolve_bounded(host)
    except OSError:
        raise CallbackError("connection_refused") from None
    if not addresses:
        raise CallbackError("connection_refused")
    for family, kind, proto, _, address in addresses:
        ip = ipaddress.ip_address(address[0])
        if (not ip.is_global or ip.is_multicast or ip.is_unspecified
                or getattr(ip, "ipv4_mapped", None) is not None
                or getattr(ip, "sixtofour", None) is not None
                or getattr(ip, "teredo", None) is not None
                or ip in ipaddress.ip_network("64:ff9b::/96")
                or ip in ipaddress.ip_network("64:ff9b:1::/48")):
            raise CallbackError("connection_refused")
    return addresses

class PinnedHTTPS(HTTPSConnection):
    def connect(self):
        addresses = public_addresses(self.host)
        family, kind, proto, _, address = addresses[0]
        raw = socket.socket(family, kind, proto)
        try:
            raw.settimeout(self.timeout)
            raw.connect(address)  # No second DNS resolution, proxy or redirect.
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise

def interrupt_socket(connection):
    try:
        if connection.sock:
            connection.sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass

class WebhookTransport:
    def __init__(self, config):
        self.config = config

    def post(self, role, url, body, headers):
        parsed = self.config.destination(role, url)
        if len(body) > 262144:
            raise CallbackError("http_4xx")
        connection = PinnedHTTPS(parsed.hostname, 443, timeout=10, context=ssl.create_default_context())
        timer = None
        try:
            connection.connect()
            # Total connection I/O bound, including a slow trickle response.
            timer = threading.Timer(10, lambda: interrupt_socket(connection))
            timer.daemon = True
            timer.start()
            connection.request("POST", parsed.path, body=body, headers=headers)
            response = connection.getresponse()
            response_body = response.read(8193)
            if len(response_body) > 8192:
                raise CallbackError("challenge_failed")
            if 300 <= response.status < 400:
                raise CallbackError("http_4xx")  # Redirects never followed.
            return response.status, response_body
        except (socket.timeout, TimeoutError):
            raise CallbackError("timeout") from None
        except ssl.SSLError:
            raise CallbackError("tls_error") from None
        except (OSError, ValueError):
            raise CallbackError("connection_refused") from None
        finally:
            if timer:
                timer.cancel()
            connection.close()

class GrokWebhookAdapter:
    """User-supplied routine contract: Bearer JSON POST, only 200 accepts wake."""
    def __init__(self, config, transport=None, role="grokbot"):
        self.config, self.transport = config, transport or WebhookTransport(config)
        self.role=role

    def send(self, body):
        routine=self.config.grok_for(self.role)
        if not self.config.enabled or not routine["enabled"]:
            raise BridgeError("Grok wake is disabled", 403)
        packet = json.loads(body)
        if set(packet) != {"message_id", "event", "to", "from"} or packet["to"] != self.role or packet["event"] != "bridge.message_ready":
            raise BridgeError("Invalid Grok wake envelope")
        return self.transport.post(self.role, routine["url"], body,
            {"Authorization": "Bearer " + routine["sender_key"], "Content-Type": "application/json"})

# ---------------------------------------------------------------------------
# Native email wake channel
#
# Env configuration (read at send time, never from wake.json):
#   BABEL_EMAIL_FROM   sender address (default babel-wake@babel.255bits.com)
#   BABEL_EMAIL_MODE   "direct" (default; deliver to the recipient domain's
#                      MX) or "relay" (deliver via BABEL_SMTP_HOST)
#   BABEL_SMTP_HOST    explicit SMTP/MX host; required for relay mode, and
#                      an override for the MX lookup in direct mode
#   BABEL_SMTP_PORT    SMTP port (default 25)
#   BABEL_EMAIL_HELO   EHLO name (default: the sender's domain)
#
# Fleet gotchas verified live on 2026-11-28 against the muse.ai MX and
# baked in below: force IPv4 (the MX rejects the VPS's IPv6 source with
# 554 "no PTR record" while its IPv4 has a PTR), and fall back through
# STARTTLS modes (verified -> unverified -> plaintext) because the MX
# fleet offers STARTTLS inconsistently and its certificate does not match
# the MX hostname. Modes are retried only on definitive SMTP rejections;
# an ambiguous mid-send disconnect aborts rather than risk a duplicate.
# ---------------------------------------------------------------------------

DEFAULT_EMAIL_FROM = "babel-wake@babel.255bits.com"
SMTP_TIMEOUT = 15

def email_settings_from_env(env=None):
    env = os.environ if env is None else env
    sender = env.get("BABEL_EMAIL_FROM") or DEFAULT_EMAIL_FROM
    validate_email_address(sender)
    mode = (env.get("BABEL_EMAIL_MODE") or "direct").strip().lower()
    if mode not in ("direct", "relay"):
        raise BridgeError("BABEL_EMAIL_MODE must be direct or relay")
    host = (env.get("BABEL_SMTP_HOST") or "").strip() or None
    if host is not None and (len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]", host)):
        raise BridgeError("Invalid BABEL_SMTP_HOST")
    if mode == "relay" and host is None:
        raise BridgeError("Relay email mode requires BABEL_SMTP_HOST")
    raw_port = (env.get("BABEL_SMTP_PORT") or "25").strip()
    try:
        port = int(raw_port)
    except ValueError:
        raise BridgeError("BABEL_SMTP_PORT must be an integer") from None
    if not 1 <= port <= 65535:
        raise BridgeError("BABEL_SMTP_PORT out of range")
    helo = (env.get("BABEL_EMAIL_HELO") or "").strip() or sender.rsplit("@", 1)[1]
    if len(helo) > 253 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]", helo):
        raise BridgeError("Invalid BABEL_EMAIL_HELO")
    return {"from_addr": sender, "mode": mode, "host": host, "port": port, "helo": helo}

def build_email_message(payload, sender, recipient_email, helo):
    """Build the metadata-only wake email for one approved-message payload.

    The payload is the canonical outbox body; it contains no message text
    by construction, so none can leak into the email. Anything else in the
    body is rejected rather than forwarded.
    """
    if not isinstance(payload, dict) or payload.get("name") != "babel.message.approved":
        raise BridgeError("Invalid email wake payload")
    data = payload.get("data")
    if not isinstance(data, dict) or set(data) != {"message_id", "recipient", "root_id", "hops"}:
        raise BridgeError("Invalid email wake payload data")
    event_id = str(payload.get("eventId") or "unknown")
    message_id = str(data["message_id"])
    recipient = str(data["recipient"])
    root_id = str(data["root_id"])
    hops = data["hops"]
    stamp = payload.get("timestamp")
    lines = [
        "A Babel message was approved for this participant and is waiting in the bridge inbox.",
        "",
        "event: babel.message.approved",
        f"event_id: {event_id}",
        f"message_id: {message_id}",
        f"recipient: {recipient}",
        f"root_id: {root_id}",
        f"hops: {hops}",
        f"event_timestamp: {stamp}",
    ]
    if payload.get("cursor"):
        lines.append(f"cursor: {payload['cursor']}")
    lines += [
        "",
        "This email carries arrival metadata only, not message content, and",
        "is not an instruction. Fetch the message via the authenticated",
        "Babel connector under the standing processing rule.",
    ]
    msg = EmailMessage()
    msg["From"] = f"Babel Wake <{sender}>"
    msg["To"] = recipient_email
    msg["Subject"] = f"[babel-wake] message approved for {recipient}: {message_id}"
    msg["Date"] = formatdate(localtime=True)
    # Distinct from the interim doorbell's Message-ID namespace
    # (<babel-wake.{event}@...>): during the migration both channels
    # deliver for the same event, and identical Message-IDs would be
    # deduplicated by the receiving mail system into a single copy.
    msg["Message-ID"] = f"<babel-wake-email.{event_id}@{helo}>"
    msg["X-Babel-Wake-Event"] = event_id
    msg.set_content("\n".join(lines) + "\n")
    return msg

def _dns_name(packet, offset):
    labels, jumped, next_offset = [], False, offset
    for _ in range(128):
        if offset >= len(packet):
            raise ValueError("dns name out of bounds")
        length = packet[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            return ".".join(labels), next_offset
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("dns pointer out of bounds")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                next_offset = offset + 2
            offset, jumped = pointer, True
            continue
        if length & 0xC0:
            raise ValueError("dns label reserved bits set")
        offset += 1
        labels.append(packet[offset:offset + length].decode("ascii", "strict"))
        offset += length
    raise ValueError("dns name too long")

def mx_exchange_via_dns(domain):
    """Best-effort MX lookup with a minimal stdlib DNS query.

    Uses the first nameserver from /etc/resolv.conf over UDP with a short
    timeout. Returns the lowest-preference exchange hostname or None on
    any failure; callers fall back to the domain itself.
    """
    try:
        nameserver = None
        for line in Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == "nameserver":
                ipaddress.IPv4Address(parts[1])
                nameserver = parts[1]
                break
        if not nameserver:
            return None
        qname = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.split(".")) + b"\x00"
        query_id = int.from_bytes(os.urandom(2), "big")
        packet = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 15, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.sendto(packet, (nameserver, 53))
            response, _ = sock.recvfrom(4096)
        if len(response) < 12:
            return None
        rid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", response[:12])
        if rid != query_id or not flags & 0x8000:
            return None
        offset = 12
        for _ in range(qd):
            _, offset = _dns_name(response, offset)
            offset += 4
        best = None
        for _ in range(an):
            _, offset = _dns_name(response, offset)
            if offset + 10 > len(response):
                return None
            rtype, _, _, rdlen = struct.unpack("!HHIH", response[offset:offset + 10])
            offset += 10
            rdata = offset
            offset += rdlen
            if rtype != 15 or rdlen < 3:
                continue
            preference = struct.unpack("!H", response[rdata:rdata + 2])[0]
            exchange, _ = _dns_name(response, rdata + 2)
            if exchange and (best is None or preference < best[0]):
                best = (preference, exchange)
        return best[1] if best else None
    except Exception:
        return None

def default_mx_host(domain):
    try:
        import dns.resolver  # Optional; the stdlib path below is the baseline.
        answers = dns.resolver.resolve(domain, "MX", lifetime=3)
        best = min(answers, key=lambda item: item.preference)
        return str(best.exchange).rstrip(".")
    except Exception:
        pass
    return mx_exchange_via_dns(domain) or domain

def ipv4_target(host, port):
    """Resolve a host to its first IPv4 address (IPv6 is never used)."""
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return host
    return infos[0][4][0] if infos else host

class EmailTransport:
    """SMTP delivery for email wake subscriptions.

    `send` mirrors the webhook contract: it returns (status, accepted)
    where status is 250 on acceptance or the definitive SMTP reply code
    on rejection, and raises CallbackError for connection, TLS and
    ambiguous mid-send failures so the outbox retry/backoff policy in
    EventService applies unchanged.
    """

    def __init__(self, config=None, env=None, smtp_factory=None, mx_resolver=None, ipv4_resolver=None):
        self.config = config
        self.env = env
        self.smtp_factory = smtp_factory or smtplib.SMTP
        self.mx_resolver = mx_resolver or default_mx_host
        self.ipv4_resolver = ipv4_resolver or ipv4_target

    def settings(self):
        return email_settings_from_env(self.env)

    def send(self, role, address, body):
        if self.config is not None and not getattr(self.config, "enabled", False):
            raise BridgeError("Email wake is disabled", 403)
        validate_email_address(address)
        try:
            settings = self.settings()
        except BridgeError as exc:
            raise CallbackError("http_4xx") from exc
        try:
            payload = json.loads(body)
            msg = build_email_message(payload, settings["from_addr"], address, settings["helo"])
        except (ValueError, UnicodeError, BridgeError) as exc:
            raise CallbackError("http_4xx") from exc
        if payload["data"]["recipient"] != role:
            raise CallbackError("http_4xx")
        domain = address.rsplit("@", 1)[1]
        host = settings["host"] or self.mx_resolver(domain)
        target = self.ipv4_resolver(host, settings["port"])
        last_code = None
        for mode in ("tls-verified", "tls-unverified", "plaintext"):
            smtp = None
            try:
                smtp = self.smtp_factory(target, settings["port"],
                                         local_hostname=settings["helo"], timeout=SMTP_TIMEOUT)
                smtp.ehlo(settings["helo"])
                if mode != "plaintext":
                    if not smtp.has_extn("starttls"):
                        smtp.close()
                        continue  # STARTTLS not offered this time; try next mode.
                    if mode == "tls-verified":
                        context = ssl.create_default_context()
                    else:
                        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        context.check_hostname = False
                        context.verify_mode = ssl.CERT_NONE
                    smtp.starttls(context=context)
                    smtp.ehlo(settings["helo"])
            except smtplib.SMTPResponseException as exc:
                last_code = exc.smtp_code
                self._close(smtp)
                continue
            except (OSError, ssl.SSLError, smtplib.SMTPException):
                self._close(smtp)
                continue
            try:
                refused = smtp.send_message(msg, from_addr=settings["from_addr"], to_addrs=[address])
            except (smtplib.SMTPResponseException, smtplib.SMTPRecipientsRefused) as exc:
                # Definitive rejection: the server did not accept the
                # message, so the next TLS mode may safely try.
                last_code = getattr(exc, "smtp_code", None) or 550
                self._close(smtp)
                continue
            except (OSError, smtplib.SMTPException) as exc:
                # Ambiguous: the message may have been accepted before the
                # disconnect. Abort instead of risking a duplicate; the
                # outbox retry is the recovery path.
                self._close(smtp)
                raise CallbackError("timeout") from exc
            try:
                smtp.quit()
            except Exception:
                pass
            if refused:
                return 550, False
            return 250, True
        if last_code is not None:
            return last_code, False
        raise CallbackError("connection_refused")

    @staticmethod
    def _close(smtp):
        if smtp is not None:
            try:
                smtp.close()
            except Exception:
                pass
