"""Every kind of sign-in gets in, is refused when it's wrong, and stays out of the report."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests
from helpers import HERE, failed, results, serve

from crs_harness import signing
from crs_harness.__main__ import main
from crs_harness.config import Auth
from crs_harness.signin import Credentials, find_token

SECRET = "gate-secret/+value"
BASE = """
name: Gate
base_url: {address}
spec: {address}/openapi.json
max_requests_per_second: 500
allow_writes: true
examples: {{"POST /rooms": {{name: Cellar}}}}
params: {{floor: "2 & 3"}}
"""
LOGIN = "type: login, login_url: /login, username_env: G_USER, password_env: G_SECRET, login_body: {email: '{{username}}', secret: '{{password}}'}"
GATES = {
    "headers": "{type: api_key, header: X-API-Key, key_env: G_SECRET, headers_env: {X-Partner: G_PARTNER}}",
    "query": "{type: api_key, query: api_key, key_env: G_SECRET}",
    "token": "{" + LOGIN + ", token_header: X-Token, token_prefix: Token}",
    "cookie": "{" + LOGIN + ", login_as: form, keep: cookie}",
    "signed": r'''{type: signed, key_env: G_KEY, secret_env: G_SECRET, encoding: base64,
        message: "{{method}}\n{{path}}\n{{query}}\n{{timestamp}}\n{{body}}",
        sign_headers: {X-Key: "{{key}}", X-Timestamp: "{{timestamp}}", X-Signature: "{{signature}}"}}''',
    "aws": "{type: aws, key_env: G_KEY, secret_env: G_SECRET, region: eu-west-1}",
}
OWN_CHECK = """
checks:
  - name: A room can be added
    steps: [{send: POST /rooms, body: {name: "Zoë"}, expect: {status: 201, body: {name: "Zoë"}}}]
"""


@pytest.fixture(autouse=True)
def place(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name, value in {"G_SECRET": SECRET, "G_KEY": "gate-key", "G_USER": "ada", "G_PARTNER": "42"}.items():
        monkeypatch.setenv(name, value)
    Path("checks.yaml").write_text(OWN_CHECK, encoding="utf-8")


def write(address: str, auth: str, more: str = "") -> None:
    Path("target.yaml").write_text(BASE.format(address=address) + f"checks: checks.yaml\nauth: {auth}\n{more}", encoding="utf-8")


@pytest.mark.parametrize("gate", GATES)
def test_each_sign_in_works_and_stays_private(gate, tmp_path):
    with serve("gate_api", "/health", GATE=gate) as address:
        write(address, GATES[gate])
        assert main(["run", "--target", "target.yaml", "--no-history"]) == 0
    _, checks = results(tmp_path, "gate")
    assert failed(checks) == set()
    for name in ("Every endpoint needs credentials", "Made-up credentials are refused", "A room can be added"):
        assert checks[name]["status"] == "pass", name
    if gate in ("signed", "aws"):
        assert checks["Signatures can't be reused"]["status"] == "pass"
    for page in Path("reports").rglob("certification-report.*"):
        text = page.read_text(encoding="utf-8")
        for secret in (SECRET, "gate-secret%2F%2Bvalue", "gate-key", "session-"):
            assert secret not in text, f"{secret} in {page}"


@pytest.mark.parametrize("gate", GATES)
def test_a_wrong_secret_stops_early_and_blames_the_sign_in(gate, monkeypatch, capsys):
    monkeypatch.setenv("G_SECRET", "something-else")
    with serve("gate_api", "/health", GATE=gate) as address:
        write(address, GATES[gate])
        assert main(["run", "--target", "target.yaml"]) == 3
    said = capsys.readouterr().err
    assert "Couldn't sign in" in said and "says nothing about the API itself" in said
    assert "something-else" not in said
    assert not Path("reports").exists() and not Path("history").exists()


def test_forgetting_to_set_a_sign_in_is_explained(capsys):
    with serve("gate_api", "/health", GATE="query") as address:
        write(address, "{type: none}")
        assert main(["run", "--target", "target.yaml"]) == 3
    assert "none is set" in capsys.readouterr().err


@pytest.mark.parametrize("flaw", ["old-signatures", "any-address"])
def test_careless_signature_checks_are_caught(flaw, tmp_path):
    with serve("gate_api", "/health", GATE="signed", FLAWS=flaw) as address:
        write(address, GATES["signed"])
        assert main(["run", "--target", "target.yaml", "--no-history"]) == 1
    _, checks = results(tmp_path, "gate")
    assert "Signatures can't be reused" in failed(checks)
    assert failed(checks) <= {"Signatures can't be reused", "Made-up credentials are refused"}


def test_a_login_that_runs_out_is_renewed():
    with serve("gate_api", "/health", GATE="token") as address:
        auth = Auth("login", login_url="/login", username_env="G_USER", password_env="G_SECRET", token_header="X-Token", token_prefix="Token",
                    login_body={"email": "{{username}}", "secret": "{{password}}"})  # fmt: skip
        from crs_harness.client import Client
        from crs_harness.config import Target

        client = Client(Target("x", base_url=address, auth=auth))
        assert client.send("GET", "/rooms").status == 200
        requests.post(address + "/_forget", timeout=5)
        assert client.send("GET", "/rooms").status == 200


# -- certificates --------------------------------------------------------------


def openssl(*words):
    subprocess.run(["openssl", *map(str, words)], check=True, capture_output=True)


@pytest.fixture
def certificates(tmp_path):
    """A private authority, the server's certificate, ours, and one from somebody else."""
    for who in ("ca", "stranger-ca"):
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{who}.key", "-out", f"{who}.pem", "-days", 90, "-subj", f"/CN={who}",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")  # fmt: skip
    Path("names").write_text("subjectAltName=DNS:localhost\nauthorityKeyIdentifier=keyid\n")
    for who, authority in (("server", "ca"), ("us", "ca"), ("them", "stranger-ca")):
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{who}.key", "-out", f"{who}.csr", "-subj", f"/CN={who}")
        openssl("x509", "-req", "-in", f"{who}.csr", "-CA", f"{authority}.pem", "-CAkey", f"{authority}.key", "-CAcreateserial", "-days", 90, "-extfile", "names", "-out", f"{who}.pem")  # fmt: skip
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "gate_api:app", "--port", str(port), "--log-level", "critical", "--ssl-certfile", tmp_path / "server.pem",
         "--ssl-keyfile", tmp_path / "server.key", "--ssl-ca-certs", tmp_path / "ca.pem", "--ssl-cert-reqs", "2"],
        cwd=HERE / "samples", env=os.environ | {"GATE": "certificate", "PYTHONPATH": str(HERE.parent)},
    )  # fmt: skip
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            break
        except OSError:
            time.sleep(0.1)
    yield f"https://localhost:{port}"
    process.kill()  # it would wait for open connections
    process.wait(5)


def test_a_certificate_gets_in(certificates, tmp_path, capsys):
    write(certificates, "{type: certificate, client_cert: us.pem, client_key: us.key}", "ca_file: ca.pem\n")
    assert main(["run", "--target", "target.yaml", "--no-history"]) == 0, capsys.readouterr()
    _, checks = results(tmp_path, "gate")
    assert checks["Every endpoint needs credentials"]["status"] == "pass"
    assert checks["The connection is secure"]["status"] == "pass"
    assert checks["Made-up credentials are refused"]["status"] == "skip"


def test_the_wrong_certificate_is_explained(certificates, capsys):
    spec = requests.get(certificates + "/openapi.json", cert=("us.pem", "us.key"), verify="ca.pem", timeout=5).text
    Path("spec.json").write_text(spec)
    write(certificates, "{type: certificate, client_cert: them.pem, client_key: them.key}", "ca_file: ca.pem\n")
    Path("target.yaml").write_text(Path("target.yaml").read_text().replace(f"spec: {certificates}/openapi.json", "spec: spec.json"))
    assert main(["run", "--target", "target.yaml"]) == 3
    assert "client_cert" in capsys.readouterr().err


# -- the small parts -----------------------------------------------------------


def test_aws_signature_matches_amazons_own_library():
    """The expected value came from botocore's SigV4Auth for this same request."""
    request = signing.Request("POST", "api.eu.example:443", "/a%20b/%C3%BC", "q=a%20b%26c%3Dd&A=&a=x%2By", b'{"a":1}', "application/json", 1767225600.0)
    assert signing.aws(request, "AKID", "secret/Key", "eu-west-1", "execute-api", "SESSION")["Authorization"].endswith("Signature=c04accca9deed6c718a60757b87727828734aed2a5bc03c233476bf32e5670a2")


def test_a_contract_elsewhere_never_gets_the_credentials():
    credentials = Credentials(Auth("api_key", key_env="G_SECRET"), "https://api.example", 5, set())
    session = credentials.session()
    for address, sent in (("https://api.example/x", True), ("https://other.example/x", False), ("https://api.example.other.example/x", False), ("http://api.example/x", False)):
        assert ("X-API-Key" in session.prepare_request(requests.Request("GET", address)).headers) == sent, address


@pytest.mark.parametrize(
    "answer, path, token",
    [({"access_token": "a"}, "", "a"), ({"data": {"token": "b"}}, "", "b"), ({"x": {"y": "c"}}, "x.y", "c"), ("d", "", "d"), ({"token": 5}, "", ""), ([], "a.b", "")],
)
def test_finding_the_token(answer, path, token):
    assert find_token(answer, path) == token


@pytest.mark.parametrize(
    "auth, complaint",
    [
        ("{type: signed, key_env: G_KEY, secret_env: G_SECRET, message: '{{pth}}', sign_headers: {X: '{{signature}}'}}", "doesn't know {{pth}}"),
        ("{type: signed, key_env: G_KEY, secret_env: G_SECRET, message: a, sign_headers: {X: a}}", "holds {{signature}}"),
        ("{type: certificate, client_cert: absent.pem}", "client_cert file not found"),
        ("{type: certificate, client_cert: checks.yaml}", "must be a PEM file"),
        ("{type: none, headers_env: {X: G_KEY}}", "type is none"),
        ("{type: api_key, key_env: G_KEY, headers_env: {X: NOT_SET}}", "NOT_SET is not set"),
        ("{type: login, login_url: 'http://far.example/login', username_env: G_USER, password_env: G_KEY}", "login_url must use https"),
    ],
)
def test_mistakes_are_explained_before_anything_is_sent(auth, complaint, capsys):
    write("http://localhost:1", auth)
    Path("target.yaml").write_text(Path("target.yaml").read_text().replace("http://localhost:1/openapi.json", "checks.yaml"))
    assert main(["check", "--target", "target.yaml"]) == 2
    assert complaint in capsys.readouterr().err
