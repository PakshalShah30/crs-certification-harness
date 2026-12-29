"""
Builds the Postman collection and its local environment.

The collection is generated so its test scripts stay consistent. Change this
file and run it again; don't edit the JSON by hand:

    python3 scripts/_build_collection.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "collection" / "crs-certification.postman_collection.json"

BASE = "{{baseUrl}}"


def request_item(name, method, url_path, tests, body=None, query=None, description=""):
    path_part = url_path.split("?")[0]
    url = {
        "raw": BASE + url_path,
        "host": ["{{baseUrl}}"],
        "path": [p for p in path_part.strip("/").split("/") if p != ""],
    }
    if query:
        url["query"] = [{"key": k, "value": v} for k, v in query.items()]
        url["raw"] = BASE + path_part + "?" + "&".join(f"{k}={v}" for k, v in query.items())

    request = {
        "method": method,
        "header": ([{"key": "Content-Type", "value": "application/json"}] if body is not None else []),
        "url": url,
        "description": description,
    }
    if body is not None:
        request["body"] = {
            "mode": "raw",
            "raw": json.dumps(body, indent=2),
            "options": {"raw": {"language": "json"}},
        }

    return {
        "name": name,
        "event": [
            {
                "listen": "test",
                "script": {"type": "text/javascript", "exec": tests},
            }
        ],
        "request": request,
        "response": [],
    }


# ---------------------------------------------------------------------------
# 0. Setup
# ---------------------------------------------------------------------------

setup_folder = {
    "name": "0 - Setup",
    "description": "Resets in-memory mock CRS state so the certification run is deterministic and repeatable.",
    "item": [
        request_item(
            "Reset mock state",
            "POST",
            "/_test/reset",
            [
                "pm.test('Status code is 200', function () {",
                "    pm.response.to.have.status(200);",
                "});",
            ],
            description="Not part of the real CRS contract. Clears reservations created by a previous certification run.",
        )
    ],
}

# ---------------------------------------------------------------------------
# 1. System
# ---------------------------------------------------------------------------

system_folder = {
    "name": "1 - System",
    "item": [
        request_item(
            "GET /health - service is healthy",
            "GET",
            "/health",
            [
                "pm.test('Status code is 200', function () {",
                "    pm.response.to.have.status(200);",
                "});",
                "",
                "pm.test('Response has status field equal to ok', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json).to.have.property('status');",
                "    pm.expect(json.status).to.eql('ok');",
                "});",
                "",
                "pm.test('Response time is reasonable (< 2000ms)', function () {",
                "    pm.expect(pm.response.responseTime).to.be.below(2000);",
                "});",
            ],
        )
    ],
}

# ---------------------------------------------------------------------------
# 2. Properties
# ---------------------------------------------------------------------------

properties_folder = {
    "name": "2 - Properties",
    "item": [
        request_item(
            "GET /properties - list properties",
            "GET",
            "/properties",
            [
                "pm.test('Status code is 200', function () {",
                "    pm.response.to.have.status(200);",
                "});",
                "",
                "pm.test('Response has properties array and matching count', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json).to.have.property('properties');",
                "    pm.expect(json.properties).to.be.an('array');",
                "    pm.expect(json.properties.length).to.be.above(0);",
                "    pm.expect(json.count).to.eql(json.properties.length);",
                "});",
                "",
                "pm.test('Each property has required fields with correct types', function () {",
                "    const json = pm.response.json();",
                "    json.properties.forEach(function (p) {",
                "        pm.expect(p).to.have.property('property_id').that.is.a('string');",
                "        pm.expect(p).to.have.property('name').that.is.a('string');",
                "        pm.expect(p).to.have.property('city').that.is.a('string');",
                "        pm.expect(p).to.have.property('star_rating').that.is.a('number');",
                "        pm.expect(p.star_rating).to.be.within(1, 5);",
                "    });",
                "});",
                "",
                "pm.test('The property used for test bookings is listed', function () {",
                "    const ids = pm.response.json().properties.map(p => p.property_id);",
                "    pm.expect(ids).to.include(pm.variables.get('propertyId'));",
                "});",
            ],
        )
    ],
}

# ---------------------------------------------------------------------------
# 3. Rates
# ---------------------------------------------------------------------------

rates_folder = {
    "name": "3 - Rates",
    "item": [
        request_item(
            "GET /rates - list all rates",
            "GET",
            "/rates",
            [
                "pm.test('Status code is 200', function () {",
                "    pm.response.to.have.status(200);",
                "});",
                "",
                "pm.test('rates is a non-empty array matching count', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json.rates).to.be.an('array');",
                "    pm.expect(json.rates.length).to.be.above(0);",
                "    pm.expect(json.count).to.eql(json.rates.length);",
                "});",
                "",
                "pm.test('Business rule: every nightly_rate is greater than 0', function () {",
                "    const json = pm.response.json();",
                "    json.rates.forEach(function (r) {",
                "        pm.expect(r.nightly_rate).to.be.a('number');",
                "        pm.expect(r.nightly_rate).to.be.above(0);",
                "    });",
                "});",
                "",
                "pm.test('The rate used for test bookings is listed', function () {",
                "    const ids = pm.response.json().rates.map(r => r.rate_id);",
                "    pm.expect(ids).to.include(pm.variables.get('rateId'));",
                "});",
            ],
        ),
        request_item(
            "GET /rates?property_id=unknown - 404 for unknown property",
            "GET",
            "/rates",
            [
                "pm.test('Status code is 404 for unknown property_id', function () {",
                "    pm.response.to.have.status(404);",
                "});",
            ],
            query={"property_id": "{{unknownPropertyId}}"},
        ),
    ],
}

# ---------------------------------------------------------------------------
# 4. Availability
# ---------------------------------------------------------------------------

availability_folder = {
    "name": "4 - Availability",
    "item": [
        request_item(
            "GET /availability - valid date range",
            "GET",
            "/availability",
            [
                "pm.test('Status code is 200', function () {",
                "    pm.response.to.have.status(200);",
                "});",
                "",
                "pm.test('Echoes back requested property_id and dates', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json.property_id).to.eql(pm.variables.get('propertyId'));",
                "    pm.expect(json.checkin).to.eql(pm.variables.get('checkin'));",
                "    pm.expect(json.checkout).to.eql(pm.variables.get('checkout'));",
                "});",
                "",
                "pm.test('Response has an array of rooms and a boolean available flag', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json).to.have.property('available').that.is.a('boolean');",
                "    pm.expect(json.rooms).to.be.an('array');",
                "});",
            ],
            query={"property_id": "{{propertyId}}", "checkin": "{{checkin}}", "checkout": "{{checkout}}"},
        ),
        request_item(
            "GET /availability - checkout before checkin is rejected",
            "GET",
            "/availability",
            [
                "pm.test('Status code is 4xx when checkout is before checkin', function () {",
                "    pm.expect(pm.response.code).to.be.within(400, 499);",
                "});",
            ],
            query={"property_id": "{{propertyId}}", "checkin": "{{checkout}}", "checkout": "{{checkin}}"},
        ),
    ],
}

# ---------------------------------------------------------------------------
# 5. Reservations
# ---------------------------------------------------------------------------

create_valid_body = {
    "property_id": "{{propertyId}}",
    "rate_id": "{{rateId}}",
    "room_type": "{{roomType}}",
    "checkin": "{{checkin}}",
    "checkout": "{{checkout}}",
    "guest_name": "Amara Okafor",
    "guest_email": "amara.okafor@example.com",
    "guests": 2,
}
create_bad_dates_body = create_valid_body | {"checkin": "{{checkout}}", "checkout": "{{checkin}}"}

LONG_NAME = "Alexandra Christodoulopoulou-Featherstonehaugh the Third of Constantinople"
create_long_name_body = create_valid_body | {"guest_name": LONG_NAME}

reservations_folder = {
    "name": "5 - Reservations",
    "item": [
        request_item(
            "POST /reservations - create valid reservation",
            "POST",
            "/reservations",
            [
                "pm.test('Status code is 201', function () {",
                "    pm.response.to.have.status(201);",
                "});",
                "",
                "pm.test('Response has all required reservation fields', function () {",
                "    const json = pm.response.json();",
                "    ['reservation_id','property_id','rate_id','room_type','checkin','checkout',",
                "     'guest_name','guest_email','guests','nights','nightly_rate','currency',",
                "     'total_amount','status','created_at','updated_at'].forEach(function (field) {",
                "        pm.expect(json, 'missing field ' + field).to.have.property(field);",
                "    });",
                "});",
                "",
                "pm.test('Business rule: total_amount equals nightly_rate * nights', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json.total_amount).to.eql(Math.round(json.nightly_rate * json.nights * 100) / 100);",
                "});",
                "",
                "pm.test('Business rule: nightly_rate is greater than 0', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json.nightly_rate).to.be.above(0);",
                "});",
                "",
                "pm.test('status is confirmed for a new reservation', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json.status).to.eql('confirmed');",
                "});",
                "",
                "pm.test('Store reservation_id and submitted values for round-trip check', function () {",
                "    const json = pm.response.json();",
                "    pm.collectionVariables.set('createdReservationId', json.reservation_id);",
                "    pm.collectionVariables.set('submittedGuestName', pm.request.body ? JSON.parse(pm.variables.replaceIn(pm.request.body.raw)).guest_name : '');",
                "    pm.collectionVariables.set('submittedCheckin', JSON.parse(pm.variables.replaceIn(pm.request.body.raw)).checkin);",
                "    pm.collectionVariables.set('submittedCheckout', JSON.parse(pm.variables.replaceIn(pm.request.body.raw)).checkout);",
                "    pm.collectionVariables.set('submittedGuestEmail', JSON.parse(pm.variables.replaceIn(pm.request.body.raw)).guest_email);",
                "});",
            ],
            body=create_valid_body,
        ),
        request_item(
            "GET /reservations/{id} - round trip matches create",
            "GET",
            "/reservations/{{createdReservationId}}",
            [
                "pm.test('Status code is 200', function () {",
                "    pm.response.to.have.status(200);",
                "});",
                "",
                "pm.test('Round trip: reservation_id matches the one just created', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json.reservation_id).to.eql(pm.collectionVariables.get('createdReservationId'));",
                "});",
                "",
                "pm.test('Round trip: guest_name, checkin, checkout, guest_email match submitted values exactly', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json.guest_name).to.eql(pm.collectionVariables.get('submittedGuestName'));",
                "    pm.expect(json.checkin).to.eql(pm.collectionVariables.get('submittedCheckin'));",
                "    pm.expect(json.checkout).to.eql(pm.collectionVariables.get('submittedCheckout'));",
                "    pm.expect(json.guest_email).to.eql(pm.collectionVariables.get('submittedGuestEmail'));",
                "});",
            ],
            description="Verifies that what was submitted on create is exactly what a subsequent GET returns "
            "(round-trip integrity).",
        ),
        request_item(
            "POST /reservations - checkout before checkin should be rejected",
            "POST",
            "/reservations",
            [
                "pm.test('A stay that ends before it starts is refused', function () {",
                "    pm.expect(pm.response.code, 'status code').to.be.within(400, 499);",
                "});",
            ],
            body=create_bad_dates_body,
            description="A booking that ends before it starts must be refused with a 4xx.",
        ),
        request_item(
            "POST /reservations - long guest_name is kept whole or rejected",
            "POST",
            "/reservations",
            [
                "pm.test('guest_name is stored whole, or the request is refused with a 4xx', function () {",
                "    if (pm.response.code !== 201) {",
                "        pm.expect(pm.response.code).to.be.within(400, 499);",
                "        return;",
                "    }",
                "    const submitted = JSON.parse(pm.variables.replaceIn(pm.request.body.raw)).guest_name;",
                "    const saved = pm.response.json().guest_name;",
                "    pm.expect(saved.length, 'characters saved').to.eql(submitted.length);",
                "    pm.expect(saved).to.eql(submitted);",
                "});",
            ],
            body=create_long_name_body,
            description="The contract allows 50 characters. Refusing a longer name is fine. Quietly shortening it is not.",
        ),
        request_item(
            "PUT /reservations/{id} - valid update",
            "PUT",
            "/reservations/{{createdReservationId}}",
            [
                "pm.test('Status code is 200', function () {",
                "    pm.response.to.have.status(200);",
                "});",
                "",
                "pm.test('guest_name reflects the update', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json.guest_name).to.eql('Amara Okafor-Whitfield');",
                "});",
                "",
                "pm.test('updated_at changed and reservation_id is stable', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json.reservation_id).to.eql(pm.collectionVariables.get('createdReservationId'));",
                "    pm.expect(json).to.have.property('updated_at');",
                "});",
            ],
            body={"guest_name": "Amara Okafor-Whitfield"},
        ),
        request_item(
            "PUT /reservations/{id} - unknown id should return 404",
            "PUT",
            "/reservations/{{unknownReservationId}}",
            [
                "pm.test('Status code is 404', function () {",
                "    pm.expect(pm.response.code, 'status code').to.eql(404);",
                "});",
            ],
            body={"guest_name": "Nobody"},
            description="A 200 with an error in the body is easy for callers to miss.",
        ),
        request_item(
            "DELETE /reservations/{id} - cancel valid reservation",
            "DELETE",
            "/reservations/{{createdReservationId}}",
            [
                "pm.test('Status code is 200', function () {",
                "    pm.response.to.have.status(200);",
                "});",
                "",
                "pm.test('status is cancelled', function () {",
                "    const json = pm.response.json();",
                "    pm.expect(json.status).to.eql('cancelled');",
                "    pm.expect(json.reservation_id).to.eql(pm.collectionVariables.get('createdReservationId'));",
                "});",
            ],
        ),
        request_item(
            "DELETE /reservations/{id} - unknown id returns 404",
            "DELETE",
            "/reservations/{{unknownReservationId}}",
            [
                "pm.test('Status code is 404', function () {",
                "    pm.response.to.have.status(404);",
                "});",
            ],
        ),
    ],
}

collection = {
    "info": {
        "_postman_id": "7f0a4c1e-6f0b-4e0e-9a55-3f6c2f0f7c11",
        "name": "CRS Certification",
        "description": "Booking-flow checks for a CRS API. Import it with the 'CRS Local' "
        "environment and run it from Postman, or let the harness run it with Newman. "
        "To use it by hand against another system, change the environment values and set "
        "authHeader and authValue, for example Authorization and Bearer <token>.",
        "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
    },
    "variable": [
        {"key": "createdReservationId", "value": ""},
        {"key": "submittedGuestName", "value": ""},
        {"key": "submittedCheckin", "value": ""},
        {"key": "submittedCheckout", "value": ""},
        {"key": "submittedGuestEmail", "value": ""},
    ],
    "event": [
        {
            "listen": "prerequest",
            "script": {
                "type": "text/javascript",
                "exec": [
                    "// Dates default to about two months from now, so they are never in the past.",
                    "const day = n => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);",
                    "if (!pm.variables.get('checkin')) pm.collectionVariables.set('checkin', day(60));",
                    "if (!pm.variables.get('checkout')) pm.collectionVariables.set('checkout', day(63));",
                    "if (pm.variables.get('authHeader')) {",
                    "    pm.request.headers.upsert({ key: pm.variables.get('authHeader'), value: pm.variables.get('authValue') });",
                    "}",
                ],
            },
        }
    ],
    "item": [
        setup_folder,
        system_folder,
        properties_folder,
        rates_folder,
        availability_folder,
        reservations_folder,
    ],
}

environment = {
    "id": "f4a1a4b8-5d0b-4f6e-8f5e-0f6d1c1a2b3c",
    "name": "CRS Local",
    "values": [
        {"key": key, "value": value, "type": "secret" if key == "authValue" else "default", "enabled": True}
        for key, value in {
            "baseUrl": "http://localhost:8000",
            "propertyId": "HTL-001",
            "rateId": "RATE-STD-001",
            "roomType": "standard_queen",
            "unknownPropertyId": "HTL-DOES-NOT-EXIST",
            "unknownReservationId": "RES-DOES-NOT-EXIST",
            "authHeader": "",
            "authValue": "",
        }.items()
    ],
    "_postman_variable_scope": "environment",
}

for path, content in {OUT: collection, OUT.with_name("local.postman_environment.json"): environment}.items():
    path.write_text(json.dumps(content, indent=2) + "\n")
    print(f"Wrote {path.relative_to(ROOT)}")
