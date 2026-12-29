"""The same steps as the Postman collection, for targets that need retries.

Names match the collection's request names, so results from either engine can be
compared from one run to the next.
"""
from ..run import FUNCTIONAL, Run, Skip

LONG_NAME = "Alexandra Christodoulopoulou-Featherstonehaugh the Third of Constantinople"


def run(run: Run) -> None:
    send, data = run.client.send, run.target.data

    with run.check(FUNCTIONAL, "GET /health - service is healthy") as c:
        r = send("GET", "/health")
        c.expect(r.status == 200, r.summary)
        c.expect(r.get("status") == "ok", "status is not 'ok'")

    with run.check(FUNCTIONAL, "GET /properties - list properties") as c:
        r = send("GET", "/properties")
        c.expect(r.status == 200, r.summary)
        items = r.get("properties") or []
        c.expect(items, "no properties were returned")
        c.expect(r.get("count") == len(items), "count doesn't match the number of properties")
        c.expect(any(p.get("property_id") == data.property_id for p in items), f"{data.property_id} is not listed")

    with run.check(FUNCTIONAL, "GET /rates - list all rates") as c:
        r = send("GET", "/rates")
        c.expect(r.status == 200, r.summary)
        rates = r.get("rates") or []
        c.expect(rates, "no rates were returned")
        c.expect(r.get("count") == len(rates), "count doesn't match the number of rates")
        c.expect(all(rate["nightly_rate"] > 0 for rate in rates), "a nightly_rate is zero or less")
        c.expect(any(rate["rate_id"] == data.rate_id for rate in rates), f"{data.rate_id} is not listed")

    with run.check(FUNCTIONAL, "GET /rates?property_id=unknown - 404 for unknown property") as c:
        r = send("GET", "/rates", params={"property_id": data.unknown_property_id})
        c.expect(r.status == 404, f"expected 404, but {r.summary}")

    checkin, checkout = run.stay()
    with run.check(FUNCTIONAL, "GET /availability - valid date range") as c:
        r = send("GET", "/availability", params={"property_id": data.property_id, "checkin": checkin, "checkout": checkout})
        c.expect(r.status == 200, r.summary)
        c.expect(r.get("property_id") == data.property_id, "property_id is not the one asked for")
        c.expect((r.get("checkin"), r.get("checkout")) == (checkin, checkout), "dates are not the ones asked for")

    with run.check(FUNCTIONAL, "GET /availability - checkout before checkin is rejected") as c:
        r = send("GET", "/availability", params={"property_id": data.property_id, "checkin": checkout, "checkout": checkin})
        c.expect(r.status and 400 <= r.status < 500, f"expected a 4xx, but {r.summary}")

    created = None
    with run.check(FUNCTIONAL, "POST /reservations - create valid reservation") as c:
        run.need_writes()
        sent = run.booking()
        r = send("POST", "/reservations", json_body=sent)
        c.expect(r.status == 201, r.summary)
        c.expect(r.get("status") == "confirmed", "a new booking should be confirmed")
        c.expect(r.get("nights") == 3, f"a 3-night stay came back as {r.get('nights')} nights")
        c.expect(r.get("total_amount") == round(r.json["nightly_rate"] * 3, 2), "total is not nightly rate x nights")
        created = r.get("reservation_id")

    def need_booking():
        run.need_writes()
        if not created:
            raise Skip("no booking could be created")

    with run.check(FUNCTIONAL, "GET /reservations/{id} - round trip matches create") as c:
        need_booking()
        r = send("GET", f"/reservations/{created}")
        c.expect(r.status == 200, r.summary)
        for key in ("guest_name", "guest_email", "checkin", "checkout", "guests", "property_id", "rate_id"):
            c.expect(r.get(key) == sent[key], f"{key} was sent as {sent[key]!r} but saved as {r.get(key)!r}")

    with run.check(FUNCTIONAL, "POST /reservations - checkout before checkin should be rejected") as c:
        run.need_writes()
        r = send("POST", "/reservations", json_body=run.booking(offset=10, checkin=checkout, checkout=checkin))
        c.expect(r.status and 400 <= r.status < 500, f"expected a 4xx, but {r.summary}")

    with run.check(FUNCTIONAL, "POST /reservations - long guest_name is kept whole or rejected") as c:
        run.need_writes()
        r = send("POST", "/reservations", json_body=run.booking(offset=20, guest_name=LONG_NAME))
        if r.status == 201:
            c.expect(r.get("guest_name") == LONG_NAME, f"a {len(LONG_NAME)}-character name was cut to {len(r.get('guest_name', ''))}")
        else:
            c.expect(r.status and 400 <= r.status < 500, f"expected a 4xx or an exact copy, but {r.summary}")

    with run.check(FUNCTIONAL, "PUT /reservations/{id} - valid update") as c:
        need_booking()
        r = send("PUT", f"/reservations/{created}", json_body={"guest_name": "Amara Okafor-Whitfield"})
        c.expect(r.status == 200, r.summary)
        c.expect(r.get("guest_name") == "Amara Okafor-Whitfield", "the new name was not saved")
        c.expect(r.get("reservation_id") == created, "the reservation id changed")

    with run.check(FUNCTIONAL, "PUT /reservations/{id} - unknown id should return 404") as c:
        run.need_writes()
        r = send("PUT", f"/reservations/{data.unknown_reservation_id}", json_body={"guest_name": "Nobody"})
        c.expect(r.status == 404, f"expected 404, but {r.summary}")

    with run.check(FUNCTIONAL, "DELETE /reservations/{id} - cancel valid reservation") as c:
        need_booking()
        r = send("DELETE", f"/reservations/{created}")
        c.expect(r.status == 200, r.summary)
        c.expect(r.get("status") == "cancelled", "status is not 'cancelled'")

    with run.check(FUNCTIONAL, "DELETE /reservations/{id} - unknown id returns 404") as c:
        run.need_writes()
        r = send("DELETE", f"/reservations/{data.unknown_reservation_id}")
        c.expect(r.status == 404, f"expected 404, but {r.summary}")
