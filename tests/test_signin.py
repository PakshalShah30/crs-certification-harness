"""Signing in as a person, with a stand-in for the browser."""
import json
import threading
from pathlib import Path

import pytest
import requests
from helpers import results, serve

from crs_harness import signin
from crs_harness.__main__ import main

TARGET = """
name: Diary
base_url: {address}
spec: {address}/openapi.json
undocumented_ok: [404, 405]
health_path: /openapi.json
auth: {{type: {kind}, authorize_url: /authorize, device_url: /device, token_url: /token, client_id_env: DIARY_CLIENT, redirect_url: "http://localhost:{port}/callback"}}
"""


@pytest.fixture
def diary(tmp_path, monkeypatch, unused_port):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DIARY_CLIENT", "harness")
    monkeypatch.setenv("CRS_HARNESS_HOME", str(tmp_path / "saved"))
    monkeypatch.setattr(signin.Credentials.log_in, "__defaults__", (print, visit, 5))
    with serve("sign_in_server", "/openapi.json") as address:

        def target(kind):
            Path("target.yaml").write_text(TARGET.format(address=address, kind=kind, port=unused_port))
            return address

        yield target


@pytest.fixture
def unused_port():
    import socket

    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        return free.getsockname()[1]


def visit(address):
    threading.Thread(target=lambda: requests.get(address, timeout=5), daemon=True).start()


@pytest.mark.parametrize("kind", ["browser", "device"])
def test_sign_in_once_then_run_unattended(diary, tmp_path, kind, capsys):
    address = diary(kind)
    assert main(["run", "--target", "target.yaml"]) == 3
    assert "crs-harness login" in capsys.readouterr().err

    assert main(["login", "--target", "target.yaml"]) == 0
    shown = capsys.readouterr().out
    assert ("WDJB-MJHT" in shown) == (kind == "device")
    saved = next((tmp_path / "saved").iterdir())
    assert saved.stat().st_mode & 0o077 == 0, "only this user may read it"
    first = json.loads(saved.read_text())

    assert main(["run", "--target", "target.yaml"]) == 0
    requests.post(address + "/_forget", timeout=5)  # the token stops working, so the refresh token has to take over
    assert main(["run", "--target", "target.yaml"]) == 0
    assert json.loads(saved.read_text())["refresh"] != first["refresh"]

    text = (tmp_path / "reports/diary/certification-report.html").read_text()
    assert "access-" not in text and "refresh-" not in text and first["token"] not in text
    result, _ = results(tmp_path, "diary")
    assert result["verdict"] == "PASS"

    assert main(["logout", "--target", "target.yaml"]) == 0
    assert not saved.exists()


def test_a_refusal_is_explained(diary, monkeypatch, capsys):
    diary("browser")
    monkeypatch.setenv("DIARY_CLIENT", "refused")
    assert main(["login", "--target", "target.yaml"]) == 3
    assert "access_denied" in capsys.readouterr().err


def test_an_answer_nobody_asked_for_is_ignored(diary, monkeypatch, capsys):
    diary("browser")

    def meddle(address):
        port = address.split("localhost%3A")[1].split("%2F")[0]
        threading.Thread(target=lambda: requests.get(f"http://localhost:{port}/callback?code=stolen&state=guess", timeout=5), daemon=True).start()

    monkeypatch.setattr(signin.Credentials.log_in, "__defaults__", (print, meddle, 1.5))
    assert main(["login", "--target", "target.yaml"]) == 3
    assert "nobody finished" in capsys.readouterr().err


def test_basic_sign_in(monkeypatch):
    from crs_harness.config import Auth

    monkeypatch.setenv("U", "ada")
    monkeypatch.setenv("P", "pass:word")
    secrets = set()
    assert signin.Credentials(Auth("basic", username_env="U", password_env="P"), "http://x.example", 1, secrets).headers() == {"Authorization": "Basic YWRhOnBhc3M6d29yZA=="}
    assert {"pass:word", "YWRhOnBhc3M6d29yZA=="} <= secrets
