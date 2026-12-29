"""Every property, every currency, and values the contract doesn't allow."""
from __future__ import annotations

import random
from decimal import ROUND_HALF_UP, Decimal

from ..run import DATA, Run, Skip

# Decimal places by currency (ISO 4217), where it isn't 2.
DECIMALS = dict.fromkeys(["JPY", "KRW", "VND", "CLP", "ISK", "XAF", "XOF", "XPF", "PYG", "UGX", "RWF"], 0) | dict.fromkeys(
    ["BHD", "KWD", "OMR", "JOD", "TND", "IQD", "LYD"], 3
)
NAMES = ["Zoë Brontë", "José Ángel Núñez", "Nguyễn Thị Ánh", "山田 太郎", "O'Brien-Smith", "Ольга Иванова", "محمد علي", "Bo Li"]


def exact_total(nightly_rate, nights: int, currency: str) -> Decimal:
    unit = Decimal(1).scaleb(-DECIMALS.get(currency, 2))
    return (Decimal(str(nightly_rate)) * nights).quantize(unit, ROUND_HALF_UP)


def invalid_values(schema: dict) -> list[tuple[str, object]]:
    """Values that break each rule a field has in the contract."""
    kind, found = schema.get("type"), []
    if kind == "string":
        found.append(("a number", 12345))
        if schema.get("minLength"):
            found.append(("too short", "x" * (schema["minLength"] - 1)))
        if schema.get("maxLength"):
            found.append(("too long", "x" * (schema["maxLength"] + 1)))
        if schema.get("format") == "date":
            found += [("a day that doesn't exist", "2027-02-30"), ("not a date", "next Friday")]
        if schema.get("format") == "email":
            found.append(("not an email address", "amara.okafor"))
        if schema.get("enum"):
            found.append(("not on the list", "something-else"))
    if kind == "integer":
        found += [("words", "two"), ("a fraction", 1.5)]
        if "minimum" in schema:
            found.append(("too low", schema["minimum"] - 1))
        if "maximum" in schema:
            found.append(("too high", schema["maximum"] + 1))
    return found


def run(run: Run) -> None:
    send, settings = run.client.send, run.target.fuzz
    rates = []

    booked = []
    with run.check(DATA, "Every rate books in its own currency", "A hotel in Kyoto quoted in yen must not be charged in dollars.") as c:
        run.need_writes()
        rates = (send("GET", "/rates").get("rates") or [])[: settings.max_rates]
        if not rates:
            raise Skip("no rates were returned")
        sold_out = 0
        for rate in rates:
            r = send("POST", "/reservations", json_body=run.booking(offset=30, nights=3, **{k: rate[k] for k in ("property_id", "rate_id", "room_type")}))
            label = f"{rate['rate_id']} ({rate['property_id']})"
            if r.status == 409:
                sold_out += 1  # a full hotel is a correct answer, just not a useful one
                continue
            if c.expect(r.status == 201, f"{label}: {r.summary}"):
                booked.append((label, rate, r))
                c.expect(r.get("currency") == rate["currency"], f"{label} is priced in {rate['currency']} but was booked in {r.get('currency')}")
                c.expect(r.get("nightly_rate") == rate["nightly_rate"], f"{label}: nightly rate changed from {rate['nightly_rate']} to {r.get('nightly_rate')}")
        if sold_out == len(rates):
            raise Skip("every room was sold out on the dates tried")
        currencies = sorted({rate["currency"] for rate in rates})
        c.note = f"{len(rates)} rates, {len({r['property_id'] for r in rates})} properties, {', '.join(currencies)}" + (f", {sold_out} sold out" if sold_out else "")

    with run.check(DATA, "Totals are exact in every currency", "Yen has no decimals and dinar has three, so rounding to two is not always right.") as c:
        run.need_writes()
        if not booked:
            raise Skip("no bookings to check")
        for label, rate, r in booked:
            expected = exact_total(rate["nightly_rate"], 3, rate["currency"])
            c.expect(Decimal(str(r.get("total_amount"))) == expected, f"{label}: 3 nights came to {r.get('total_amount')}, expected {expected}")

    with run.check(DATA, "Changing the dates updates nights and total") as c:
        run.need_writes()
        r = run.book(offset=40, nights=2)
        checkin, checkout = run.stay(offset=40, nights=5)
        r = send("PUT", f"/reservations/{r.get('reservation_id')}", json_body={"checkin": checkin, "checkout": checkout})
        c.expect(r.status == 200, r.summary)
        c.expect(r.get("nights") == 5, f"a stay changed to 5 nights still says {r.get('nights')}")
        expected = exact_total(r.get("nightly_rate"), 5, r.get("currency"))
        c.expect(Decimal(str(r.get("total_amount"))) == expected, f"total is {r.get('total_amount')}, expected {expected}")

    create = next((op for op in run.contract.operations if op.name == "POST /reservations"), None)
    schema = (create and create.request_schema) or {}
    for name, rules in schema.get("properties", {}).items():
        with run.check(DATA, f"Invalid {name} is rejected", "These values come from the rules in the contract.") as c:
            run.need_writes()
            attempts = [(f"{name} was {label}", {name: value}, None) for label, value in invalid_values(rules)]
            if name in schema.get("required", []):
                attempts.append((f"{name} was missing", {}, name))
            for label, change, drop in attempts:
                body = run.booking(offset=50) | change
                body.pop(drop, None)
                r = send("POST", "/reservations", json_body=body)
                c.expect(r.status and 400 <= r.status < 500, f"{label}, but it {r.summary.split(' ', 2)[2]}")

    with run.check(DATA, "Random valid bookings are saved exactly", "Guest names in several scripts, 1 to 14 nights, up to 10 guests.") as c:
        run.need_writes()
        dice = random.Random(settings.seed)
        last = run.target.last_room
        choices = [x for x in rates if not (last and x["rate_id"] == last.rate_id)] or [None]
        limits = schema.get("properties", {}).get("guests", {})
        sold_out = 0
        for _ in range(settings.samples):
            rate = dice.choice(choices)
            sent = run.booking(
                offset=dice.randint(60, 200), nights=dice.randint(1, 14), guest_name=dice.choice(NAMES),
                guests=dice.randint(limits.get("minimum", 1), limits.get("maximum", 4)),
                **({k: rate[k] for k in ("property_id", "rate_id", "room_type")} if rate else {}),
            )  # fmt: skip
            r = send("POST", "/reservations", json_body=sent)
            if r.status == 409:
                sold_out += 1
                continue
            if not c.expect(r.status == 201, f"{sent['guest_name']}, {sent['guests']} guests, {sent['checkin']} to {sent['checkout']}: {r.summary}"):
                continue
            saved = send("GET", f"/reservations/{r.get('reservation_id')}")
            for key, value in sent.items():
                c.expect(saved.get(key) == value, f"{key} was sent as {value!r} but saved as {saved.get(key)!r}")
        if sold_out == settings.samples:
            raise Skip("every room was sold out on the dates tried")
        c.note = f"{settings.samples} bookings, seed {settings.seed}" + (f", {sold_out} sold out" if sold_out else "")
