"""HTTP client that signs in, retries safely, and records every exchange."""
from __future__ import annotations

import base64
import json
import os
import random
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import quote, urljoin

import requests
from urllib3.exceptions import NewConnectionError

from .config import Auth, Target

TEMPORARY = {429, 502, 503, 504}
PRIVATE_HEADERS = {"authorization", "x-api-key", "cookie", "set-cookie", "proxy-authorization"}
HIDDEN = "[hidden]"


class SignInError(Exception):
    """The target didn't give us an access token."""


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
        return f"{self.method} {self.path} returned {self.status if self.status else 'nothing: ' + self.error}"


class Credentials:
    """Turns an auth profile into request headers, renewing tokens when needed."""

    def __init__(self, auth: Auth, base_url: str, timeout: float, secrets: set[str]):
        self.auth, self.base_url, self.timeout, self.secrets = auth, base_url, timeout, secrets
        self._lock = threading.Lock()
        self._token, self._expires_at = "", 0.0
        for name in (auth.key_env, auth.token_env, auth.client_secret_env):
            if name and os.environ.get(name):
                secrets.add(os.environ[name])

    def headers(self) -> dict:
        if self.auth.type == "api_key":
            return {self.auth.header: os.environ[self.auth.key_env]}
        if self.auth.type == "bearer":
            return {"Authorization": f"Bearer {os.environ[self.auth.token_env]}"}
        if self.auth.type == "oauth2":
            return {"Authorization": f"Bearer {self.token()}"}
        return {}

    def token(self) -> str:
        with self._lock:
            if time.monotonic() >= self._expires_at:
                self._fetch()
            return self._token

    def forget(self, rejected: str) -> None:
        """Drop a token the server refused, unless it has been renewed already."""
        with self._lock:
            if self._token and self._token in rejected:
                self._expires_at = 0.0

    def _fetch(self) -> None:
        client_id = os.environ[self.auth.client_id_env]
        secret = os.environ[self.auth.client_secret_env]
        form, headers = {"grant_type": "client_credentials"}, {}
        if self.auth.scope:
            form["scope"] = self.auth.scope
        if self.auth.send_as == "basic":
            pair = f"{quote(client_id, safe='')}:{quote(secret, safe='')}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        else:
            form.update(client_id=client_id, client_secret=secret)
        url = urljoin(self.base_url.rstrip("/") + "/", self.auth.token_url)
        try:
            response = requests.post(url, data=form, headers=headers, timeout=self.timeout, allow_redirects=False)
            body = response.json() if response.status_code == 200 else {}
        except (requests.RequestException, ValueError) as error:
            raise SignInError(f"couldn't get a token from {url}: {type(error).__name__}") from None
        if not isinstance(body, dict) or not body.get("access_token"):
            raise SignInError(f"couldn't get a token from {url}: it answered {response.status_code}")
        self._token = body["access_token"]
        self.secrets.add(self._token)
        lifetime = float(body.get("expires_in") or 300)
        self._expires_at = time.monotonic() + max(lifetime - 30, lifetime / 2)


class Client:
    def __init__(self, target: Target, on_exchange=None):
        self.target = target
        self.base_url = target.base_url.rstrip("/")
        self.secrets: set[str] = set()
        self.main = Credentials(target.auth, self.base_url, target.timeout, self.secrets)
        self.other = (
            Credentials(target.second_partner, self.base_url, target.timeout, self.secrets)
            if target.second_partner
            else None
        )
        self.planted = []
        self.on_exchange = on_exchange or (lambda exchange: None)
        self._local = threading.local()
        self._pace_lock = threading.Lock()
        self._next_slot = 0.0

    # -- sending ----------------------------------------------------------

    def send(self, method: str, path: str, *, json_body=None, params=None, auth="main", headers=None, retry=True, pace=True) -> Exchange:
        """Send a request. `auth` is "main", "other", None, or a dict of headers."""
        credentials = {"main": self.main, "other": self.other}.get(auth) if isinstance(auth, str) else None
        own_headers = headers or {}
        attempts = self.target.retry.attempts if retry else 1
        renewed = False
        started = time.monotonic()
        attempt = 0
        while True:
            attempt += 1
            headers = {"Accept": "application/json", "User-Agent": "crs-certification-harness"}
            headers |= credentials.headers() if credentials else (auth if isinstance(auth, dict) else {})
            headers |= own_headers
            if pace:
                self._wait_for_slot()
            response, error = None, None
            try:
                response = self._session().request(
                    method, self.base_url + path, json=json_body, params=params, headers=headers,
                    timeout=self.target.timeout, allow_redirects=False,
                )  # fmt: skip
            except requests.RequestException as problem:
                error = problem

            # A token can be revoked early. Sign in again once before giving up.
            if response is not None and response.status_code == 401 and credentials and not renewed:
                if credentials.auth.type == "oauth2":
                    credentials.forget(headers.get("Authorization", ""))
                    renewed = True
                    continue
            if attempt < attempts and self._worth_retrying(method, response, error):
                time.sleep(self._delay(attempt, response))
                continue
            break

        exchange = self._record(method, path, headers, json_body, response, error)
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

    def _session(self) -> requests.Session:
        if not hasattr(self._local, "session"):
            self._local.session = requests.Session()
        return self._local.session

    # -- recording --------------------------------------------------------

    def hide(self, text: str) -> str:
        for secret in sorted(self.secrets, key=len, reverse=True):
            text = text.replace(secret, HIDDEN)
        return text

    def hide_headers(self, headers) -> dict:
        private = PRIVATE_HEADERS | {self.target.auth.header.lower()}
        return {k: HIDDEN if k.lower() in private else self.hide(str(v)) for k, v in dict(headers).items()}

    def _record(self, method, path, headers, json_body, response, error) -> Exchange:
        exchange = Exchange(method, path, self.hide(self.base_url + path), self.hide_headers(headers))
        if json_body is not None:
            exchange.request_body = self.hide(json.dumps(json_body, ensure_ascii=False))
        if response is not None:
            exchange.url = self.hide(response.request.url)
            exchange.status = response.status_code
            exchange.response_headers = self.hide_headers(response.headers)
            exchange.response_body = self.hide(response.text)
        else:
            exchange.error = self.hide(f"{type(error).__name__}")
        return exchange
