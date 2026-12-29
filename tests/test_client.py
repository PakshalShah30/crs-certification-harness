"""Retries, sign-in and hidden credentials, against a small scripted server."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from crs_harness.client import Client
from crs_harness.signin import SignInError
from crs_harness.config import Auth, Retry, Target


@pytest.fixture
def server():
    """Answers each request with the next (status, body, headers) in `script`."""
    script, seen = [], []

    class Handler(BaseHTTPRequestHandler):
        def answer(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            seen.append((self.command, self.path, dict(self.headers), body))
            status, answer, headers = script.pop(0) if script else (200, {}, {})
            if status is None:  # hang up without answering
                self.connection.close()
                return
            data = json.dumps(answer).encode()
            self.send_response(status)
            for name, value in ({"Content-Type": "application/json", "Content-Length": str(len(data))} | headers).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = answer

        def log_message(self, *_):
            pass

    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    http.script, http.seen, http.address = script, seen, f"http://127.0.0.1:{http.server_port}"
    yield http
    http.shutdown()
    http.server_close()


def client(server, **settings):
    return Client(Target("t", base_url=server.address, max_requests_per_second=1000, retry=Retry(3, 0.01, 0.05), **settings))


def test_a_get_is_retried_until_it_works(server):
    server.script += [(503, {}, {}), (None, None, None), (200, {"ok": True}, {})]
    result = client(server).send("GET", "/rates")
    assert (result.status, result.attempts) == (200, 3)


def test_retries_give_up(server):
    server.script += [(503, {}, {})] * 5
    result = client(server).send("GET", "/rates")
    assert (result.status, result.attempts, len(server.seen)) == (503, 3, 3)


@pytest.mark.parametrize("trouble", [(503, {}, {}), (504, {}, {}), (None, None, None)])
def test_a_booking_is_never_sent_twice_when_the_outcome_is_unknown(server, trouble):
    server.script.append(trouble)
    result = client(server).send("POST", "/reservations", json_body={})
    assert len(server.seen) == 1
    assert result.status == trouble[0]


def test_a_booking_is_sent_again_after_a_rate_limit(server):
    server.script += [(429, {}, {"Retry-After": "0"}), (201, {}, {})]
    assert client(server).send("POST", "/reservations", json_body={}).status == 201


def test_redirects_are_not_followed_so_credentials_stay_put(server, monkeypatch):
    monkeypatch.setenv("KEY", "very-secret-key")
    server.script.append((302, {}, {"Location": "http://elsewhere.invalid/"}))
    assert client(server, auth=Auth("api_key", key_env="KEY")).send("GET", "/rates").status == 302


OAUTH = Auth("oauth2", token_url="/oauth/token", client_id_env="ID", client_secret_env="SECRET")


@pytest.fixture
def oauth_env(monkeypatch):
    monkeypatch.setenv("ID", "the-client")
    monkeypatch.setenv("SECRET", "the-secret-value")


def test_one_token_is_reused_and_never_recorded(server, oauth_env):
    server.script += [(200, {"access_token": "token-one-abc", "expires_in": 900}, {}), (200, {"echo": "token-one-abc"}, {}), (200, {}, {})]
    c = client(server, auth=OAUTH)
    first = c.send("GET", "/rates")
    c.send("GET", "/rates")
    assert [path for _, path, _, _ in server.seen] == ["/oauth/token", "/rates", "/rates"]
    assert server.seen[1][2]["Authorization"] == "Bearer token-one-abc"
    assert "token-one-abc" not in repr(first)


def test_a_revoked_token_is_renewed_once(server, oauth_env):
    server.script += [
        (200, {"access_token": "old-token", "expires_in": 900}, {}), (401, {}, {}),
        (200, {"access_token": "new-token", "expires_in": 900}, {}), (200, {}, {}),
    ]  # fmt: skip
    assert client(server, auth=OAUTH).send("GET", "/rates").status == 200
    assert server.seen[3][2]["Authorization"] == "Bearer new-token"


def test_a_failed_sign_in_says_so_without_the_secret(server, oauth_env):
    server.script.append((401, {"error": "invalid_client"}, {}))
    with pytest.raises(SignInError, match="401") as error:
        client(server, auth=OAUTH).send("GET", "/rates")
    assert "the-secret-value" not in str(error.value)


def test_no_answer_is_recorded_not_raised():
    c = Client(Target("t", base_url="http://127.0.0.1:9", retry=Retry(2, 0.01, 0.01)))
    result = c.send("GET", "/health")
    assert (result.status, result.error, result.attempts) == (None, "ConnectionError", 2)
