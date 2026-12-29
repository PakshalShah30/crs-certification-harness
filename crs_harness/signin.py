"""Signing in: keys, passwords, tokens, and the two kinds that need a person.

`browser` opens the sign-in page and waits for it to come back to this computer
(OAuth authorization code with PKCE). `device` shows a short code to type on any
device. A person does either once, with `crs-harness login`. After that the saved
refresh token keeps runs going without anyone present.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets as random_secrets
import threading
import time
import webbrowser
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlparse

import requests

from .config import Auth

PERSONAL = ("browser", "device")
RENEWABLE = ("oauth2", *PERSONAL)
WAIT_SECONDS = 300


class SignInError(Exception):
    """The target didn't give us an access token."""


def token_folder() -> Path:
    home = os.environ.get("CRS_HARNESS_HOME") or Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "crs-harness"
    return Path(home)


class Credentials:
    """Turns an auth profile into request headers, renewing tokens when needed."""

    def __init__(self, auth: Auth, base_url: str, timeout: float, secrets: set[str]):
        self.auth, self.base_url, self.timeout, self.secrets = auth, base_url, timeout, secrets
        self._lock = threading.Lock()
        self._token, self._expires_at, self._refresh = "", 0.0, ""
        for name in (auth.key_env, auth.token_env, auth.client_secret_env, auth.password_env):
            if name and os.environ.get(name):
                secrets.add(os.environ[name])
        if auth.type == "basic":
            self._basic = base64.b64encode(f"{os.environ[auth.username_env]}:{os.environ[auth.password_env]}".encode()).decode()
            secrets.add(self._basic)
        if auth.type in PERSONAL:
            self._load()

    def headers(self) -> dict:
        kind = self.auth.type
        if kind == "api_key":
            return {self.auth.header: os.environ[self.auth.key_env]}
        if kind == "basic":
            return {"Authorization": f"Basic {self._basic}"}
        if kind == "bearer":
            return {"Authorization": f"Bearer {os.environ[self.auth.token_env]}"}
        if kind in RENEWABLE:
            return {"Authorization": f"Bearer {self.token()}"}
        return {}  # none, or wsse, which goes inside the message

    def token(self) -> str:
        with self._lock:
            if time.time() >= self._expires_at:
                self._renew()
            return self._token

    def forget(self, rejected: str) -> None:
        """Drop a token the server refused, unless it has been renewed already."""
        with self._lock:
            if self._token and self._token in rejected:
                self._expires_at = 0.0

    def _renew(self) -> None:
        if self.auth.type == "oauth2":
            form = {"grant_type": "client_credentials"}
            if self.auth.scope:
                form["scope"] = self.auth.scope
            self._keep(self._ask(self.auth.token_url, form))
            return
        if not self._refresh:
            raise SignInError("nobody is signed in, or the sign-in has run out. Run: crs-harness login --target <your target file>")
        try:
            self._keep(self._ask(self.auth.token_url, {"grant_type": "refresh_token", "refresh_token": self._refresh}))
        except SignInError as error:
            raise SignInError(f"{error}. Sign in again with: crs-harness login --target <your target file>") from None

    # -- talking to the sign-in server ------------------------------------

    def _address(self, url: str) -> str:
        return urljoin(self.base_url.rstrip("/") + "/", url)

    def _post(self, url: str, form: dict) -> tuple[int, dict]:
        client_id = os.environ[self.auth.client_id_env]
        secret = os.environ.get(self.auth.client_secret_env, "") if self.auth.client_secret_env else ""
        headers = {"Accept": "application/json"}
        if self.auth.send_as == "basic":
            pair = f"{quote(client_id, safe='')}:{quote(secret, safe='')}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        else:
            form = form | {"client_id": client_id} | ({"client_secret": secret} if secret else {})
        try:
            response = requests.post(self._address(url), data=form, headers=headers, timeout=self.timeout, allow_redirects=False)
        except requests.RequestException as error:
            raise SignInError(f"couldn't get a token from {self._address(url)}: {type(error).__name__}") from None
        try:
            body = response.json()
        except ValueError:
            body = {}
        return response.status_code, body if isinstance(body, dict) else {}

    def _ask(self, url: str, form: dict) -> dict:
        status, body = self._post(url, form)
        if status != 200 or not body.get("access_token"):
            reason = f" ({body['error']})" if isinstance(body.get("error"), str) else ""
            raise SignInError(f"couldn't get a token from {self._address(url)}: it answered {status}{reason}")
        return body

    def _keep(self, body: dict) -> None:
        self._token = body["access_token"]
        self._refresh = body.get("refresh_token") or self._refresh
        self.secrets.update(t for t in (self._token, self._refresh) if t)
        lifetime = float(body.get("expires_in") or 300)
        self._expires_at = time.time() + max(lifetime - 30, lifetime / 2)
        if self.auth.type in PERSONAL:
            self._save()

    # -- remembering a person's sign-in -----------------------------------

    @property
    def saved_in(self) -> Path:
        who = [self.base_url, self.auth.token_url, os.environ.get(self.auth.client_id_env, ""), self.auth.scope, self.auth.account]
        return token_folder() / f"{hashlib.sha256(json.dumps(who).encode()).hexdigest()[:24]}.json"

    def _load(self) -> None:
        try:
            saved = json.loads(self.saved_in.read_text(encoding="utf-8"))
            self._token, self._expires_at, self._refresh = saved["token"], float(saved["expires_at"]), saved["refresh"]
        except (OSError, ValueError, KeyError, TypeError):
            return
        self.secrets.update(t for t in (self._token, self._refresh) if t)

    def _save(self) -> None:
        path = self.saved_in
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        draft = path.with_name(f"{path.name}.{random_secrets.token_hex(4)}")
        # Made readable by this user alone before anything is written to it.
        with os.fdopen(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
            json.dump({"token": self._token, "expires_at": self._expires_at, "refresh": self._refresh}, file)
        os.replace(draft, path)

    def log_out(self) -> bool:
        found = self.saved_in.exists()
        self.saved_in.unlink(missing_ok=True)
        return found

    # -- signing in as a person -------------------------------------------

    def log_in(self, say=print, open_page=webbrowser.open, wait: float = WAIT_SECONDS) -> None:
        self._refresh = ""
        (self._by_browser if self.auth.type == "browser" else self._by_device)(say, open_page, time.monotonic() + wait)

    def _by_browser(self, say, open_page, deadline: float) -> None:
        verifier, state = random_secrets.token_urlsafe(48), random_secrets.token_urlsafe(24)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        back = urlparse(self.auth.redirect_url)
        answer: dict = {}

        class Page(BaseHTTPRequestHandler):
            def do_GET(self):
                here = urlparse(self.path)
                given = {k: v[0] for k, v in parse_qs(here.query).items()}
                # Anything can call this address, so only an answer to our own question counts.
                if here.path != back.path or not random_secrets.compare_digest(given.get("state", "").encode(), state.encode()):
                    self.send_error(404)
                    return
                answer.update(given)
                text = "You're signed in. You can close this page." if "code" in given else f"Sign-in didn't work: {given.get('error', 'no reason given')}"
                page = f"<!doctype html><meta charset=utf-8><title>Sign-in</title><p style='font:18px sans-serif;margin:3em'>{escape(text)}</p>".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)

            def log_message(self, *_):
                pass  # the address holds the code

        try:
            server = HTTPServer(("127.0.0.1", back.port or 80), Page)
        except OSError as error:
            raise SignInError(f"couldn't listen on port {back.port}: {error.strerror}. Close what uses it, or change redirect_url") from None
        question = {
            "response_type": "code", "client_id": os.environ[self.auth.client_id_env], "redirect_uri": self.auth.redirect_url,
            "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
        } | ({"scope": self.auth.scope} if self.auth.scope else {})  # fmt: skip
        address = self._address(self.auth.authorize_url)
        address += ("&" if "?" in address else "?") + urlencode(question)
        with server:
            say(f"Opening your browser to sign in. If it doesn't open, go to:\n\n  {address}\n")
            open_page(address)
            server.timeout = 0.5
            while not answer and time.monotonic() < deadline:
                server.handle_request()
        if not answer:
            raise SignInError("nobody finished signing in")
        if "code" not in answer:
            raise SignInError(f"the sign-in page refused: {answer.get('error_description') or answer.get('error')}")
        form = {"grant_type": "authorization_code", "code": answer["code"], "redirect_uri": self.auth.redirect_url, "code_verifier": verifier}
        self._keep(self._ask(self.auth.token_url, form))

    def _by_device(self, say, open_page, deadline: float) -> None:
        status, body = self._post(self.auth.device_url, {"scope": self.auth.scope} if self.auth.scope else {})
        if status != 200 or not body.get("device_code") or not body.get("user_code"):
            raise SignInError(f"couldn't get a code from {self._address(self.auth.device_url)}: it answered {status}")
        say(f"On any device, go to {body.get('verification_uri') or body.get('verification_url')} and enter this code:\n\n  {body['user_code']}\n")
        pause = float(body.get("interval") or 5)
        deadline = min(deadline, time.monotonic() + float(body.get("expires_in") or WAIT_SECONDS))
        form = {"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "device_code": body["device_code"]}
        while time.monotonic() < deadline:
            time.sleep(pause)
            status, answer = self._post(self.auth.token_url, form)
            if status == 200 and answer.get("access_token"):
                self._keep(answer)
                return
            if answer.get("error") == "slow_down":
                pause += 5
            elif answer.get("error") != "authorization_pending":
                raise SignInError(f"sign-in failed: {answer.get('error') or status}")
        raise SignInError("nobody entered the code in time")
