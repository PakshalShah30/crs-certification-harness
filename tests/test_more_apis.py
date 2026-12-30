"""Uploads, GraphQL, SOAP and wider security checks. Every fault must be caught, and by the right check."""
import os
import sys
from pathlib import Path

import pytest
from helpers import HERE, failed, results, serve

sys.path.insert(0, str(HERE / "samples"))
import notes_api  # noqa: E402

from crs_harness.__main__ import main  # noqa: E402

COMMON = """
base_url: {address}
allow_writes: true
allow_load: true
max_requests_per_second: 500
checks: checks.yaml
"""
NOTES = COMMON + """
name: Notes
spec: {address}/openapi.json
auth: {{type: bearer, token_env: ADA}}
second_partner: {{type: bearer, token_env: BO}}
expired_token_env: OLD
upload_limit_mb: 0.2
undocumented_ok: [401, 422, 405]
admin_only: [GET /admin/people]
examples:
  POST /notes: {{title: "Hello {{{{random}}}}", link_url: "https://example.com/"}}
  POST /files: {{caption: A picture}}
"""
BOOKS = COMMON + """
name: Books
spec: introspection
auth: {{type: api_key, header: X-Key, key_env: BOOK_KEY}}
public: [query health]
examples:
  query book: {{id: "1"}}
  query books: {{search: Frank}}
  mutation addBook: {{book: {{title: Dracula, pages: 400, shelf: FICTION}}}}
"""
WEATHER = COMMON + """
name: Weather
spec: {samples}/weather.wsdl
auth: {{type: wsse, username_env: WEATHER_USER, password_env: WEATHER_PASS}}
reads: [GetForecast]
examples:
  GetForecast: {{city: Oslo, day: 2027-01-05}}
  SaveReport: {{text: Windy, celsius: "4.5"}}
"""
NOTES_CHECKS = """
checks:
  - name: A picture comes back unchanged
    steps:
      - {send: POST /files, form: {caption: Mine}, files: {file: mine.png}, expect: {status: 201}, save: {file: id}}
      - {send: "GET /files/{{file}}", expect: {file: mine.png, headers: [content-type]}}
"""
BOOKS_CHECKS = """
checks:
  - name: A book can be added and removed
    steps:
      - graphql: "mutation Add($book: NewBook!) { addBook(book: $book) { id title } }"
        variables: {book: {title: Emma, pages: 474, shelf: FICTION}}
        expect: {body: {data.addBook.title: Emma}}
        save: {book: data.addBook.id}
      - graphql: "query One($id: ID!) { book(id: $id) { title author { name } } }"
        variables: {id: "{{book}}"}
        expect: {body: {data.book.title: Emma}}
      - {graphql: "{ nothing }", expect: {errors: true}}
    clean_up:
      - {graphql: "mutation Gone($id: ID!) { removeBook(id: $id) }", variables: {id: "{{book}}"}}
"""
WEATHER_CHECKS = """
checks:
  - name: Oslo has a forecast
    steps:
      - {soap: GetForecast, body: {city: Oslo, day: "{{today+1}}"}, expect: {body: {city: Oslo, celsius: 21.5}}}
      - {soap: GetForecast, auth: none, body: {city: Oslo, day: "{{today}}"}, expect: {errors: true}}
"""
SAMPLES = {
    "notes": ("notes_api", "/health", NOTES, NOTES_CHECKS),
    "books": ("books_graphql", "/graphql", BOOKS, BOOKS_CHECKS),
    "weather": ("weather_soap", "/health", WEATHER, WEATHER_CHECKS),
}


@pytest.fixture
def certify(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name, value in {"BOOK_KEY": "book-key", "WEATHER_USER": "ada", "WEATHER_PASS": "weather-pass"}.items():
        monkeypatch.setenv(name, value)

    def go(name, flaws="", *options, change=lambda text: text):
        app, health, target, checks = SAMPLES[name]
        monkeypatch.setattr(notes_api, "FLAWS", set(flaws.split(",")))
        monkeypatch.setattr(notes_api, "KEY", b"secret" if flaws == "weak-key" else b"9f2c-only-for-tests-71aa")
        for person, token in (("ADA", notes_api.token("ada")), ("BO", notes_api.token("bo")), ("OLD", notes_api.token("ada", -60))):
            monkeypatch.setenv(person, token)
        from crs_harness.samples import png

        Path("mine.png").write_bytes(png())
        Path("checks.yaml").write_text(checks)
        with serve(app, health, FLAWS=flaws) as address:
            Path("target.yaml").write_text(change(target.format(address=address, samples=HERE / "samples")))
            code = main(["run", "--target", "target.yaml", "--no-history", *options])
        return code, *results(tmp_path, name)

    return go


@pytest.mark.parametrize("name", SAMPLES)
def test_a_correct_api_passes(certify, name):
    code, result, checks = certify(name)
    assert (code, result["verdict"], failed(checks)) == (0, "PASS", set())
    assert not result["left_behind"]


@pytest.mark.parametrize(
    "name, flaw, caught_by",
    [
        ("notes", "other-accounts", {"One account can't see another's records"}),
        ("notes", "others-can-delete", {"One account can't see another's records"}),
        ("notes", "shared-list", {"One account can't see another's records"}),
        ("notes", "mass-assignment", {"Fields callers shouldn't set are ignored"}),
        ("notes", "password-in-answer", {"Answers don't contain secrets"}),
        ("notes", "ssrf", {"Addresses inside your network are refused"}),
        ("notes", "cors", {"Other websites can't read private answers"}),
        ("notes", "unsigned-tokens", {"Tokens can't be forged"}),
        ("notes", "weak-key", {"Tokens can't be forged"}),
        ("notes", "no-expiry", {"Tokens can't be forged", "An expired token is refused"}),
        ("notes", "open-admin", {"Admin endpoints refuse ordinary accounts"}),
        ("notes", "no-page-limit", {"Page sizes have a limit"}),
        ("notes", "env-file", {"Private files aren't exposed"}),
        ("notes", "extra-method", {"Methods outside the contract are refused"}),
        ("notes", "any-file", {"Uploads are checked"}),
        ("notes", "file-path", {"Uploads are checked"}),
        ("notes", "any-size", {"Oversized uploads are refused"}),
        ("notes", "wrong-type", {"GET /files/{file_id} responses match the contract"}),
        ("books", "no-sign-in", {"Every operation needs credentials", "Made-up credentials are refused", "Strangers can't see the schema"}),
        ("books", "open-schema", {"Strangers can't see the schema"}),
        ("books", "get-changes", {"A link can't make changes"}),
        ("books", "any-size", {"Oversized queries are refused"}),
        ("books", "leaky-error", {"Hostile text is handled safely"}),
        ("books", "wrong-shape", {"query books responses match the contract"}),
        ("books", "null-pages", {"query books answers"}),
        ("weather", "no-sign-in", {"Every operation needs credentials", "Oslo has a forecast"}),
        ("weather", "entities", {"XML can't be used to reach other files"}),
        ("weather", "no-rules", {"GetForecast refuses invalid values", "SaveReport refuses invalid values"}),
        ("weather", "wrong-sky", {"GetForecast responses match the contract"}),
        ("weather", "thin-fault", {"GetForecast responses match the contract", "SaveReport responses match the contract"}),
        ("weather", "crash", {"Broken requests are refused cleanly", "GetForecast responses match the contract"}),
    ],
)
def test_each_fault_is_caught_by_the_right_check(certify, name, flaw, caught_by):
    code, _, checks = certify(name, flaw)
    assert code == 1
    assert failed(checks) == caught_by


@pytest.mark.parametrize(
    "name, planted, caught_by",
    [
        ("books", '{name: x, on: "query books", set: {data.books.0.pages: many}}', "query books responses match the contract"),
        ("weather", "{name: x, on: GetForecast, set: {celsius: warm}}", "GetForecast responses match the contract"),
        ("weather", "{name: x, on: GetForecast, when_status: 200, set: {city: Rome}}", "Oslo has a forecast"),
    ],
)
def test_planting_works_for_every_kind_of_api(certify, name, planted, caught_by):
    Path("planted.yaml").write_text(f"failures:\n  - {planted}\n")
    code, result, _ = certify(name, "", "--plant", "planted.yaml")
    assert code == 0
    assert caught_by in result["planted"][0]["caught_by"]


def test_reading_only_sends_no_changes(certify):
    for name, untouched in (("books", "mutation addBook"), ("weather", "SaveReport")):
        _, _, checks = certify(name, change=lambda text: text.replace("allow_writes: true", "allow_writes: false"))
        assert checks[f"{untouched} responses match the contract"]["status"] == "skip"


def test_an_accepted_risk_is_shown_and_not_hidden(certify):
    risk = 'accepted: {"Strangers can\'t see the schema": This API is public knowledge}\n'
    code, result, checks = certify("books", "open-schema", change=lambda text: text + risk)
    assert code == 0
    assert checks["Strangers can't see the schema"]["note"] == "accepted: This API is public knowledge"
    assert "Strangers can&#39;t see the schema" in Path("reports/books/certificate.html").read_text()


def test_passwords_never_reach_the_report(certify):
    certify("notes", "password-in-answer")
    certify("weather")
    for page in Path("reports").rglob("certification-report.*"):
        text = page.read_text()
        for secret in ("correct horse battery", "weather-pass", os.environ["ADA"], os.environ["BO"]):
            assert secret not in text, page


@pytest.mark.parametrize("name, variable", [("books", "BOOK_KEY"), ("weather", "WEATHER_PASS")])
def test_a_wrong_key_stops_early_for_every_kind_of_api(tmp_path, monkeypatch, capsys, name, variable):
    monkeypatch.chdir(tmp_path)
    for each, value in {"BOOK_KEY": "book-key", "WEATHER_USER": "ada", "WEATHER_PASS": "weather-pass", variable: "wrong"}.items():
        monkeypatch.setenv(each, value)
    app, health, target, checks = SAMPLES[name]
    Path("checks.yaml").write_text(checks)
    with serve(app, health, FLAWS="open-schema") as address:
        Path("target.yaml").write_text(target.format(address=address, samples=HERE / "samples"))
        assert main(["run", "--target", "target.yaml"]) == 3
    assert "Couldn't sign in" in capsys.readouterr().err
    assert not Path("reports").exists()
