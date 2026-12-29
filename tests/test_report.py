"""The report shows text from the API being tested, which can't be trusted."""
import pytest

from crs_harness.client import Exchange
from crs_harness.config import ROOT, Target
from crs_harness.contract import Contract
from crs_harness.history import History
from crs_harness.report import as_curl, render_html, render_markdown
from crs_harness.run import DATA, Run

NASTY = "</pre><script>alert(1)</script>"


@pytest.fixture
def run():
    run = Run(Target(f"Partner {NASTY}", base_url="https://example.com"), Contract(ROOT / "spec/crs-openapi.yaml"), log=lambda *_: None)
    with run.check(DATA, f"check {NASTY}", why=NASTY) as c:
        run.record(Exchange("POST", "/reservations", f"https://example.com/{NASTY}", request_body=NASTY, status=201, response_body=NASTY))
        c.expect(False, f"a problem | {NASTY}")
        c.note = NASTY
    run.contract.extra_fields["GET /rates"] = {NASTY}
    return run


def test_nothing_from_the_api_can_run_in_the_report(run):
    with History(":memory:") as history:
        for label in ("", NASTY):
            run_id = history.save(run, label)
        past, changes = history.runs(run.target.name), history.changes(run.target.name, run_id)
    html = render_html(run, past, changes, [])
    assert "<script" not in html
    assert html.count("&lt;script&gt;alert(1)") >= 8
    markdown = render_markdown(run, past, changes, [])
    assert "<script" not in markdown
    assert "a problem \\| " in markdown, "a pipe would break the table"


def test_the_curl_command_is_quoted_and_uses_a_placeholder():
    exchange = Exchange("GET", "/x", "https://example.com/x?a=1&b='; rm -rf ~", request_headers={"Authorization": "[hidden]"})
    assert as_curl(exchange) == """curl -i -X GET 'https://example.com/x?a=1&b='"'"'; rm -rf ~' -H "Authorization: Bearer $TOKEN\""""


def test_a_check_skipped_last_time_is_neither_new_nor_fixed(run):
    with History(":memory:") as history:
        run.checks[0].status = "skip"
        history.save(run)
        run.checks[0].status = "fail"
        changes = history.changes(run.target.name, history.save(run))
    assert (changes.new, changes.fixed, changes.still) == ([], [], [])
