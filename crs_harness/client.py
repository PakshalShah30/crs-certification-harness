"""HTTP client that signs in, retries safely, and records every exchange."""
from __future__ import annotations

import hashlib
import json
import random
import shlex
import threading
import time
from http.cookiejar import DefaultCookiePolicy
from dataclasses import dataclass, field

import requests
from urllib3.exceptions import NewConnectionError

from . import xmltools
from .config import Target
from .signin import Credentials, Session

TEMPORARY = {429, 502, 503, 504}
READABLE = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded", "graphql", "yaml")
PRIVATE_HEADERS = {"authorization", "x-api-key", "cookie", "set-cookie", "proxy-authorization"}
HIDDEN = "[hidden]"


@dataclass
class Exchange:
    """One request and what came back. `status` is None if nothing did."""

    method: str
    path: str
    url: str
    request_headers: dict = field(default_factory=dict)
    request_body: str = ""
    status: int | None = None
    response_headers: dict = field(default_factory=dict)
    response_body: str = ""
    elapsed_ms: int = 0
    attempts: int = 1
    error: str = ""
    check_id: str = ""
    contract_errors: list = field(default_factory=list)
    operation: str = ""  # for GraphQL and SOAP, where every request has the same address
    request_args: str = ""  # curl options for a body that isn't plain JSON
    sha256: str = ""  # of the bytes that came back
    size: int = 0
    sign_in: str = ""  # the kind used

    @property
    def content_type(self) -> str:
        return next((v for k, v in self.response_headers.items() if k.lower() == "content-type"), "").lower()

    @property
    def data(self):
        """The answer as plain values, whether it came as JSON or as XML."""
        return self.json if not self.response_body.lstrip().startswith("<") else xmltools.as_data(self.response_body)

    @property
    def json(self):
        try:
            return json.loads(self.response_body)
        except ValueError:
            return None

    def get(self, key, default=None):
        body = self.json
        return body.get(key, default) if isinstance(body, dict) else default

    @property
    def summary(self) -> str:
        return f"{self.operation or f'{self.method} {self.path}'} returned {self.status if self.status else 'nothing: ' + self.error}"


class Client:
    def __init__(self, target: Target, on_exchange=None):
        self.target = target
        self.base_url = target.base_url.rstrip("/")
        self.secrets: set[str] = set()
        self.verify = str(target.find(target.ca_file)) if target.ca_file else True
        self.main = Credentials(target.auth, self.base_url, target.timeout, self.secrets, self.verify)
        self.other = (
            Credentials(target.second_partner, self.base_url, target.timeout, self.secrets, self.verify)
            if target.second_partner
            else None
        )
        self.planted = []
        self.on_exchange = on_exchange or (lambda exchange: None)
        self._local = threading.local()
        self._pace_lock = threading.Lock()
        self._next_slot = 0.0

    @property
    def stranger(self):
        """For what anyone may use. A service that asks for certificates still needs one."""
        return "main" if self.target.auth.type == "certificate" else None

    # -- sending ----------------------------------------------------------

    def send(self, method: str, path: str, *, json_body=None, params=None, auth="main", headers=None, retry=True, pace=True,
             form=None, files=None, raw=None, operation="") -> Exchange:  # fmt: skip
        """Send a request. `auth` is "main", "other", None, or credentials of its own.

        The body is one of `json_body`, `form` (alone, or with `files` for an
        upload) or `raw`. A file is (name, bytes, content type).
        """
        parts = None
        if files is not None:
            # Text fields go in the same way, so that an upload without its file is still an upload.
            parts = [(k, (None, str(v))) for k, v in (form or {}).items()] + list(files)
        credentials = {"main": self.main, "other": self.other}.get(auth) if isinstance(auth, str) else auth
        own_headers = headers or {}
        attempts = self.target.retry.attempts if retry else 1
        renewed = False
        started = time.monotonic()
        attempt = 0
        while True:
            attempt += 1
            headers = {"Accept": "application/json", "User-Agent": "crs-certification-harness"} | own_headers

            def finish(prepared, headers=headers):
                if credentials:
                    before = dict(prepared.headers)
                    credentials.apply(prepared, own_headers)
                    headers |= {k: v for k, v in prepared.headers.items() if before.get(k) != v}
                return prepared

            if pace:
                self._wait_for_slot()
            response, error = None, None
            try:
                response = self._session(credentials).request(
                    method, self.base_url + path, json=json_body, params=params, headers=headers,
                    data=raw if raw is not None else None if parts else form, files=parts, auth=finish,
                    timeout=self.target.timeout, allow_redirects=False,
                )  # fmt: skip
            except requests.RequestException as problem:
                error = problem

            # A token can be revoked early. Sign in again once before giving up.
            if response is not None and response.status_code == 401 and credentials and not renewed:
                if credentials.renewable:
                    credentials.forget(" ".join(map(str, headers.values())))
                    renewed = True
                    continue
            if attempt < attempts and self._worth_retrying(method, response, error):
                time.sleep(self._delay(attempt, response))
                continue
            break

        exchange = self._record(method, path, headers, json_body, response, error)
        exchange.operation = operation
        exchange.sign_in = credentials.auth.type if credentials else ""
        if json_body is None:
            exchange.request_body, exchange.request_args = self._describe(form, files, raw, headers)
        exchange.elapsed_ms = round((time.monotonic() - started) * 1000)
        exchange.attempts = attempt
        for failure in self.planted:
            if failure.matches(exchange):
                failure.apply(exchange)
        self.on_exchange(exchange)
        return exchange

    @staticmethod
    def _worth_retrying(method: str, response, error) -> bool:
        """Retry only when a second copy of the request can't do harm.

        A POST that timed out may have made a booking. Sending it again could
        make two, so a POST is only repeated when we know it was never handled:
        the connection was refused, or the server said it was rate-limited.
        """
        if error is not None:
            if method != "POST":
                return isinstance(error, (requests.ConnectionError, requests.Timeout))
            reason = getattr(error.args[0], "reason", None) if error.args else None
            return isinstance(error, requests.ConnectTimeout) or isinstance(reason, NewConnectionError)
        if method == "POST":
            return response.status_code == 429
        return response.status_code in TEMPORARY

    def _delay(self, attempt: int, response) -> float:
        settings = self.target.retry
        wait = settings.base_delay * 2 ** (attempt - 1) * random.uniform(0.75, 1.25)
        if response is not None:
            try:
                wait = max(wait, float(response.headers.get("Retry-After", 0)))
            except ValueError:
                pass  # Retry-After can also be a date; the backoff is good enough
        return min(wait, settings.max_delay)

    def _wait_for_slot(self) -> None:
        with self._pace_lock:
            now = time.monotonic()
            slot = max(now, self._next_slot)
            self._next_slot = slot + 1 / self.target.max_requests_per_second
        time.sleep(max(0.0, slot - now))

    def _session(self, credentials) -> requests.Session:
        """One per certificate, so a request without one never borrows a connection that has it."""
        certificate = credentials.certificate if credentials else None
        sessions = self._local.__dict__.setdefault("sessions", {})
        if certificate not in sessions:
            session = sessions[certificate] = Session()
            session.cert, session.verify = certificate, self.verify
            # A cookie picked up on the way would sign in requests that are meant to be from a stranger.
            session.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))
        return sessions[certificate]

    # -- recording --------------------------------------------------------

    def hide(self, text: str) -> str:
        for secret in sorted(self.secrets, key=len, reverse=True):
            text = text.replace(secret, HIDDEN)
        return text

    def hide_headers(self, headers) -> dict:
        private = PRIVATE_HEADERS.union(*(c.private_headers for c in (self.main, self.other) if c))
        return {k: HIDDEN if k.lower() in private else self.hide(str(v)) for k, v in dict(headers).items()}

    def _describe(self, form, files, raw, headers) -> tuple[str, str]:
        """What was sent, for a person to read, and as options for curl."""
        if raw is not None:
            text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
            text = self.hide(text) if len(text) < 20_000 and "\0" not in text else f"({len(raw)} bytes)"
            kind = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
            action = next((v for k, v in headers.items() if k.lower() == "soapaction"), "")
            extra = f"-H {shlex.quote('SOAPAction: ' + action)} " if action else ""
            return text, f"-H {shlex.quote('Content-Type: ' + kind)} {extra}--data-binary {shlex.quote(text)}"
        fields = [f"{k}={self.hide(str(v))}" for k, v in (form or {}).items()]
        if files is None:
            return "&".join(fields), " ".join(f"--data-urlencode {shlex.quote(f)}" for f in fields)
        lines = fields + [f"{field}=({name}, {len(content)} bytes, {kind})" for field, (name, content, kind) in files]
        sent = fields + [f"{field}=@{name};type={kind}" for field, (name, _, kind) in files]
        return "\n".join(lines), " ".join(f"-F {shlex.quote(f)}" for f in sent)

    def _record(self, method, path, headers, json_body, response, error) -> Exchange:
        exchange = Exchange(method, path, self.hide(self.base_url + path), self.hide_headers(headers))
        if json_body is not None:
            exchange.request_body = self.hide(json.dumps(json_body, ensure_ascii=False))
        if response is not None:
            exchange.url = self.hide(response.request.url)
            exchange.status = response.status_code
            exchange.response_headers = self.hide_headers(response.headers)
            exchange.size, exchange.sha256 = len(response.content), hashlib.sha256(response.content).hexdigest()
            kind = response.headers.get("Content-Type", "").lower()
            if response.content and kind and not any(word in kind for word in READABLE):
                exchange.response_body = f"({exchange.size} bytes of {kind.split(';')[0]})"
            else:
                exchange.response_body = self.hide(response.text)
        else:
            exchange.error = self.hide(f"{type(error).__name__}")
        return exchange
