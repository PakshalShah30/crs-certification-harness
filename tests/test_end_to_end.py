"""Certifies the bundled API with known defects switched on and off.

This is what shows the harness can be trusted: it must catch every defect, name
the right one, and pass an API that has none.
"""
import json
import re

import pytest

from crs_harness.__main__ import main

ALL_DEFECTS = range(1, 10)


@pytest.fixture
def certify(tmp_path):
    def run(*extra, name="r"):
        out = tmp_path / name
        code = main(["run", "--engine", "python", "--history", str(tmp_path / "runs.db"), "--out", str(out), *extra])
        return code, json.loads((out / "certification-report.json").read_text()), out / "certification-report.html"

    return run


def test_an_api_without_defects_passes(certify):
    code, result, _ = certify("--defects", "none")
    assert (code, result["verdict"]) == (0, "PASS")
    assert not [c["name"] for c in result["checks"] if c["status"] != "pass"]
    assert result["left_behind"] == []


def test_all_defects_are_caught_and_nothing_else(certify):
    code, result, page = certify("--expect-defects")
    assert (code, result["verdict"]) == (0, "FAIL")
    assert {d for c in result["checks"] for d in c["defects"]} == {f"CRS-DEFECT-{n}" for n in ALL_DEFECTS}

    html = page.read_text()
    assert "<script" not in html
    for secret in ("demo-secret", "other-secret"):
        assert secret not in html
    assert not re.search(r"Bearer [A-Za-z0-9_-]{20,}", html)


@pytest.mark.parametrize("number", ALL_DEFECTS)
def test_each_defect_is_caught_on_its_own(certify, number):
    code, result, _ = certify("--defects", str(number), "--expect-defects")
    assert code == 0, [c["name"] for c in result["checks"] if c["status"] != "pass"]


def test_without_expect_defects_a_failing_api_fails(certify):
    assert certify("--defects", "1", "--only", "booking-flow")[0] == 1


def test_a_flaky_network_does_not_cause_false_failures(certify, tmp_path):
    from crs_harness.__main__ import DEFAULT_TARGET

    flaky = tmp_path / "flaky.yaml"
    flaky.write_text(DEFAULT_TARGET.read_text().replace("flaky_every: 0", "flaky_every: 4"))
    code, _, page = certify("--target", str(flaky), "--defects", "none", "--only", "booking-flow", "data")
    assert code == 0
    assert "<td>2</td></tr>" in page.read_text(), "expected some requests to need a second attempt"


def test_progress_and_new_failures_are_reported(certify):
    assert certify("--defects", "1,6", name="a")[1]["changes"] is None
    _, second, _ = certify("--defects", "6,8", "--fail-on-new", name="b")
    assert second["changes"]["fixed"] == ["POST /reservations - checkout before checkin should be rejected"]
    assert "Hostile text is handled safely" in second["changes"]["new"]
    assert second["changes"]["still"] == ["An expired token is refused"]
    code, third, page = certify("--defects", "6,8", "--fail-on-new", name="c")
    assert code == 0 and third["changes"]["new"] == []
    assert "Pass rate over 3 runs" in page.read_text()


def test_a_partner_api_the_harness_did_not_start(tmp_path, monkeypatch):
    """The route a real partner takes: a running system, an API key, no extras."""
    from crs_harness.config import Mock
    from crs_harness.mock_server import mock_server

    monkeypatch.setenv("PARTNER_KEY", "demo-api-key")
    with mock_server(Mock(defects="none", rate_limit=0)) as address:
        target = tmp_path / "partner.yaml"
        settings = f"""
name: Partner staging
base_url: {address}
auth: {{type: api_key, key_env: PARTNER_KEY}}
max_requests_per_second: 200
data: {{property_id: HTL-002, rate_id: RATE-STE-002, room_type: suite}}
"""

        def certify(text):
            target.write_text(text)
            code = main(["run", "--target", str(target), "--out", str(tmp_path), "--history", str(tmp_path / "h.db")])
            return code, json.loads((tmp_path / "certification-report.json").read_text())

        code, reading = certify(settings)
        skipped = {c["name"]: c["note"] for c in reading["checks"] if c["status"] == "skip"}
        assert code == 0 and reading["engine"] == "python"
        assert skipped["POST /reservations - create valid reservation"] == "allow_writes is off for this target"

        code, writing = certify(settings + "allow_writes: true\nallow_load: true\n")
        skipped = {c["name"] for c in writing["checks"] if c["status"] == "skip"}
        assert code == 0
        assert skipped == {
            "The last room can't be sold twice", "An altered token is refused", "An expired token is refused",
            "One partner can't see another's bookings", "Too many requests are slowed down politely",
        }  # fmt: skip
    page = (tmp_path / "certification-report.html").read_text()
    assert "not a full certification" in page and "demo-api-key" not in page


def test_an_address_nobody_answers_is_not_a_failed_certification(tmp_path):
    target = tmp_path / "gone.yaml"
    target.write_text("name: Gone\nbase_url: http://127.0.0.1:9\nretry: {attempts: 1}\ndata: {property_id: a, rate_id: b, room_type: c}\n")
    assert main(["run", "--target", str(target), "--out", str(tmp_path), "--no-history"]) == 3
