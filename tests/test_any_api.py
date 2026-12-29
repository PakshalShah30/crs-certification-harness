"""An unrelated API: your own checks, planted failures and your own certificate."""
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests

from crs_harness.__main__ import main
from crs_harness.config import ConfigError
from crs_harness.planted import Planted, change, load_planted
from crs_harness.suites.your_checks import fill, load_checks, look_up, status_matches

TARGET = """
name: Shop
base_url: {address}
spec: {address}/openapi.json
health_path: /status
auth: {{type: api_key, header: X-Shop-Key, key_env: SHOP_KEY}}
allow_writes: true
max_requests_per_second: 500
checks: checks.yaml
prepared_by: A & B
examples:
  POST /customers: {{name: Ada, email: ada@example.com, age: 36}}
"""
CHECKS = """
checks:
  - name: A new customer can be read back
    steps:
      - send: POST /customers
        body: {name: Ada, email: "ada-{{random}}@example.com", age: 36}
        expect: {status: 201, has: [id], missing: [password]}
        save: {customer: id}
      - send: GET /customers/{{customer}}
        expect: {body: {name: Ada, id: "{{customer}}"}}
    clean_up:
      - send: DELETE /customers/{{customer}}
"""


@pytest.fixture(scope="module")
def shop():
    port = 8137
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "shop_api:app", "--port", str(port), "--log-level", "error"], cwd=Path(__file__).parent
    )
    address = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(address + "/status", timeout=1)
            break
        except requests.RequestException:
            time.sleep(0.1)
    yield address
    process.terminate()
    process.wait(5)


@pytest.fixture
def project(shop, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SHOP_KEY", "shop-key-123")
    Path("target.yaml").write_text(TARGET.format(address=shop))
    Path("checks.yaml").write_text(CHECKS)
    return tmp_path


def results(project):
    result = json.loads((project / "reports/shop/certification-report.json").read_text())
    return result, {c["name"]: c for c in result["checks"]}


def test_another_api_is_certified_from_its_openapi_file(project, shop):
    assert main(["run", "--target", "target.yaml"]) == 0
    result, checks = results(project)
    assert result["verdict"] == "PASS"
    assert checks["POST /customers refuses invalid values"]["assertions"] >= 12
    assert checks["Every endpoint needs credentials"]["assertions"] == 5
    assert "GET /rates - list all rates" not in checks, "hotel checks don't belong here"
    leftovers = requests.get(shop + "/customers/1", headers={"X-Shop-Key": "shop-key-123"}, timeout=5)
    assert leftovers.status_code == 404, "clean_up should have removed the customer"
    assert "A &amp; B" in (project / "reports/shop/certificate.html").read_text()


def test_reading_only_never_changes_anything(project, shop):
    Path("target.yaml").write_text(TARGET.format(address=shop).replace("allow_writes: true", "allow_writes: false"))
    assert main(["run", "--target", "target.yaml"]) == 0
    _, checks = results(project)
    assert checks["A new customer can be read back"]["note"] == "allow_writes is off for this target"
    assert "2 responses" not in checks["POST /customers responses match the contract"]["note"]
    assert checks["POST /customers responses match the contract"]["status"] == "skip"


def test_planted_failures_are_credited_to_the_right_check(project):
    Path("planted.yaml").write_text(
        """
failures:
  - {name: wrong customer, on: "GET /customers/{id}", when_status: 200, set: {name: Someone Else}}
  - {name: prices as text, on: GET /products, when_status: 200, set: {"*.price": free}}
"""
    )
    assert main(["run", "--target", "target.yaml", "--plant", "planted.yaml"]) == 0
    result, _ = results(project)
    assert result["planted"] == [
        {"name": "wrong customer", "result": "Caught", "caught_by": ["A new customer can be read back"]},
        {"name": "prices as text", "result": "Caught", "caught_by": ["GET /products responses match the contract"]},
    ]
    assert result["verdict"] == "TEST RUN"
    assert not (project / "reports/shop/certificate.html").exists()
    assert not (project / "history").exists()


def test_a_planted_failure_nobody_notices_is_reported(project, capsys):
    Path("planted.yaml").write_text(
        'failures:\n  - {name: relabelled, on: GET /categories, set: {name: Other}}\n  - {name: nowhere, on: GET /nothing, status: 500}\n'
    )
    assert main(["run", "--target", "target.yaml", "--plant", "planted.yaml"]) == 1
    result, _ = results(project)
    assert [p["result"] for p in result["planted"]] == ["Missed", "Never came up"]


def test_the_certificate_uses_your_html_and_only_for_a_pass(project, capsys):
    Path("mine.html").write_text("<h1>{{ system }}: {{ passed }}</h1>{% for a in areas %}<i>{{ a.name }}</i>{% endfor %}")
    assert main(["run", "--target", "target.yaml"]) == 0
    saved = project / "reports/shop/certification-report.json"
    assert main(["certificate", "--template", "mine.html"]) == 0
    assert (project / "reports/shop/certificate.html").read_text().startswith("<h1>Shop: 1")

    Path("mine.html").write_text("{{ sistem }}")
    assert main(["certificate", "--template", "mine.html"]) == 2
    assert "Available: address, areas" in capsys.readouterr().err
    assert not (project / "reports/shop/certificate.html").exists(), "an old certificate must not linger"
    assert main(["certificate", "--template", "mine.html", "--out", "mine.html"]) == 2

    saved.write_text(saved.read_text().replace('"target": "Shop"', '"target": "Another shop"'))
    assert main(["certificate"]) == 1
    assert "changed after the run" in capsys.readouterr().out
    assert not (project / "reports/shop/certificate.html").exists(), "an old certificate must not linger"


def test_a_failing_run_removes_the_old_certificate(project):
    assert main(["run", "--target", "target.yaml"]) == 0
    Path("checks.yaml").write_text("checks: [{name: never true, steps: [{send: GET /status, expect: {body: {state: down}}}]}]")
    assert main(["run", "--target", "target.yaml"]) == 1
    assert not (project / "reports/shop/certificate.html").exists()


def test_init_makes_files_that_load_and_never_overwrites(tmp_path):
    assert main(["init", str(tmp_path / "new")]) == 0
    load_checks(tmp_path / "new/checks.yaml")
    load_planted(tmp_path / "new/planted.yaml")
    assert main(["init", str(tmp_path / "new")]) == 2


# -- the small parts ---------------------------------------------------------


def test_placeholders():
    saved = {"id": 7, "odd": "a/b"}
    assert fill("{{id}}", saved) == 7
    assert fill("/x/{{odd}}", saved, in_path=True) == "/x/a%2Fb"
    assert fill({"on": ["{{today}}"]}, saved)["on"][0][:2] == "20"


def test_look_up_and_change_reach_into_lists():
    body = {"items": [{"price": 1}, {"price": 2}]}
    assert look_up(body, "items.1.price") == 2
    change(body, ["items", "*", "price"], 0)
    change(body, ["items", "0"])
    assert body == {"items": [{"price": 0}]}
    change(body, ["missing", "deep"], 1)
    assert body == {"items": [{"price": 0}]}


@pytest.mark.parametrize("status, wanted, ok", [(201, 201, True), (204, [200, 204], True), (404, "4xx", True), (500, "4xx", False), (None, 200, False)])
def test_statuses(status, wanted, ok):
    assert status_matches(status, wanted) is ok


@pytest.mark.parametrize(
    "text, message",
    [
        ("checks: [{name: a, steps: [{send: FETCH /x}]}]", "something to send"),
        ("checks: [{name: a, steps: [{send: GET /x, expects: {}}]}]", "unknown setting expects"),
        ("checks: [{name: a, steps: [{send: GET /x, expect: {code: 200}}]}]", "unknown setting code"),
        ("nothing: here", "a list called checks"),
    ],
)
def test_mistakes_in_a_checks_file_are_explained(tmp_path, text, message):
    (tmp_path / "c.yaml").write_text(text)
    with pytest.raises(ConfigError, match=message):
        load_checks(tmp_path / "c.yaml")


def test_a_planted_failure_must_change_something(tmp_path):
    (tmp_path / "p.yaml").write_text("failures: [{name: a, on: GET /x}]")
    with pytest.raises(ConfigError, match="doesn't change anything"):
        load_planted(tmp_path / "p.yaml")
    assert Planted("x", "GET /a/*", status=500)._path.match("/a/b/c")
