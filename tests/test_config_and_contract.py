import json

import pytest

from crs_harness.__main__ import DEFAULT_TARGET, main
from crs_harness.client import Exchange
from crs_harness.config import ROOT, ConfigError, load_target
from crs_harness.contract import Contract, ContractError
from crs_harness.suites.data import exact_total, invalid_values

PARTNER = """
name: Example partner
base_url: https://staging.example.com/crs
data: {property_id: P1, rate_id: R1, room_type: king}
"""


def problems(tmp_path, text):
    path = tmp_path / "t.yaml"
    path.write_text(text)
    return " ".join(load_target(path).problems())


def test_a_minimal_partner_file_is_enough_and_read_only(tmp_path):
    assert problems(tmp_path, PARTNER) == ""
    target = load_target(tmp_path / "t.yaml")
    assert (target.allow_writes, target.allow_load) == (False, False)


@pytest.mark.parametrize(
    "change, expected",
    [
        (("https://", "http://"), "must use https"),
        (("name:", "environment: production\nname:"), "won't run against production"),
        (("name:", "auth: {type: api_key}\nname:"), "auth.key_env is required"),
        (("name:", "auth: {type: api_key, key_env: NOT_SET_ANYWHERE}\nname:"), "NOT_SET_ANYWHERE is not set"),
    ],
)
def test_unsafe_or_incomplete_files_are_refused(tmp_path, change, expected):
    assert expected in problems(tmp_path, PARTNER.replace(*change))


def test_hotel_targets_need_a_room_to_book(tmp_path, capsys):
    (tmp_path / "t.yaml").write_text(PARTNER.replace("rate_id: R1, ", ""))
    assert main(["check", "--target", str(tmp_path / "t.yaml")]) == 2
    assert "data.rate_id" in capsys.readouterr().err


def test_typos_are_pointed_out(tmp_path):
    with pytest.raises(ConfigError, match="allow_write.*Known settings.*allow_writes"):
        problems(tmp_path, PARTNER + "allow_write: true\n")


def test_every_target_file_in_the_repo_loads():
    for path in (ROOT / "targets").glob("*.yaml"):
        load_target(path)


def test_setup_mistakes_have_their_own_exit_code(tmp_path, capsys):
    assert main(["check", "--target", str(tmp_path / "missing.yaml")]) == 2
    assert "no such target file" in capsys.readouterr().err


def test_known_defects_point_at_checks_that_exist():
    from crs_harness.run import slug

    contract = Contract(ROOT / "spec/crs-openapi.yaml")
    from_contract = {f"contract.{slug(op.name + ' responses match the contract')}" for op in contract.operations}
    listed = {c for d in load_target(DEFAULT_TARGET).known_defects.values() for c in d["checks"] if c.startswith("contract.")}
    assert listed <= from_contract


def test_both_engines_use_the_same_check_names():
    collection = json.loads((ROOT / "collection/crs-certification.postman_collection.json").read_text())
    source = (ROOT / "crs_harness/suites/booking_flow.py").read_text()
    names = [item["name"] for folder in collection["item"][1:] for item in folder["item"]]
    assert len(names) == 14
    assert [n for n in names if f'"{n}"' not in source] == []


# -- contract ---------------------------------------------------------------


@pytest.fixture
def contract():
    return Contract(ROOT / "spec/crs-openapi.yaml")


def answer(method, path, status, body, **headers):
    return Exchange(method, path, "", status=status, response_body=json.dumps(body), response_headers={"content-type": "application/json", **headers})


PROPERTY = {"property_id": "P1", "name": "Inn", "city": "Rome", "country": "IT", "star_rating": 4}


def test_a_matching_response_has_no_problems(contract):
    assert contract.check(answer("GET", "/properties", 200, {"count": 1, "properties": [PROPERTY]})) == []


@pytest.mark.parametrize(
    "body, expected",
    [
        ({"count": "1", "properties": []}, "count: '1' is not of type 'integer'"),
        ({"count": 1, "properties": [PROPERTY | {"star_rating": 9}]}, "properties.[].star_rating: 9 is greater than the maximum of 5"),
        ({"count": 1}, "'properties' is a required property"),
    ],
)
def test_wrong_shapes_are_described(contract, body, expected):
    assert expected in contract.check(answer("GET", "/properties", 200, body))[0]


def test_statuses_and_headers_the_contract_requires(contract):
    assert "status 500 is not in the contract" in contract.check(answer("GET", "/properties", 500, {}))[0]
    assert "must include a Retry-After header" in contract.check(answer("GET", "/properties", 429, {}))[0]
    assert contract.check(answer("GET", "/properties", 429, {}, **{"retry-after": "1"})) == []


def test_unlisted_fields_are_noted_not_failed(contract):
    assert contract.check(answer("GET", "/properties", 200, {"count": 1, "properties": [PROPERTY | {"pool": True}]})) == []
    assert contract.extra_fields == {"GET /properties": {"properties.pool"}}


def test_paths_with_ids_are_matched(contract):
    assert contract.operation_for("GET", "/reservations/RES-1").name == "GET /reservations/{reservation_id}"
    assert contract.operation_for("GET", "/reservations/RES-1/extra") is None


def test_an_invalid_spec_is_refused():
    with pytest.raises(ContractError):
        Contract({"openapi": "3.0.3", "paths": {}})


# -- data -------------------------------------------------------------------


@pytest.mark.parametrize("rate, nights, currency, total", [(18500, 3, "JPY", "55500"), (92.35, 3, "EUR", "277.05"), (10.1255, 1, "KWD", "10.126")])
def test_totals_use_the_currency_s_own_decimals(rate, nights, currency, total):
    assert str(exact_total(rate, nights, currency)) == total


def test_invalid_values_follow_the_contract_s_rules():
    assert ("too long", "x" * 51) in invalid_values({"type": "string", "maxLength": 50})
    assert ("too low", 0) in invalid_values({"type": "integer", "minimum": 1})
    assert invalid_values({"type": "boolean"}) == []
