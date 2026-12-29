"""Sign-in, separation between partners, hostile input and rate limits.

These are certification checks, not a penetration test. They send a handful of
harmless, well-known strings and look at how the API answers.
"""
from __future__ import annotations

import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import requests

from ..run import SECURITY, Run, Skip

HOSTILE = ["' OR '1'='1", "'; DROP TABLE reservations; --", "<script>alert(1)</script>", "../../etc/passwd", "${7*7}{{7*7}}"]
LEAKS = re.compile(
    r"Traceback \(most recent|sqlite3?\.|psycopg|SQLSTATE|ORA-\d{5}|syntax error (at|near|in)|near \".*\": syntax"
    r"|\bat [\w.$]+\([\w]+\.java:\d+\)|SELECT .+ FROM |/usr/(lib|local)/|root:x:0",
    re.IGNORECASE,
)


def run(run: Run) -> None:
    client, target = run.client, run.target
    send = client.send
    protected = [op for op in run.contract.operations if not op.public]

    def need_auth():
        if target.auth.type == "none":
            raise Skip("this target has no sign-in configured")

    def try_everything(c, auth, description):
        """Call each protected endpoint with the given credentials."""
        for op in protected:
            path = op.path.replace("{reservation_id}", target.data.unknown_reservation_id)
            # The body is deliberately empty, so a missing check can't make a booking.
            body = {} if op.request_schema else None
            r = send(op.method, path, json_body=body, auth=auth)
            c.expect(r.status == 401, f"{op.name} with {description}: expected 401, got {r.status or r.error}")

    with run.check(SECURITY, "Every endpoint needs credentials", "The list comes from the contract, so new endpoints are covered too.") as c:
        need_auth()
        try_everything(c, None, "no credentials")

    with run.check(SECURITY, "Made-up credentials are refused") as c:
        need_auth()
        header = target.auth.header if target.auth.type == "api_key" else "Authorization"
        fake = "not-a-real-key" if target.auth.type == "api_key" else "Bearer not.a.real.token"
        try_everything(c, {header: fake}, "made-up credentials")

    with run.check(SECURITY, "An altered token is refused", "Changing one character must break the token's signature.") as c:
        need_auth()
        if target.auth.type not in ("oauth2", "bearer"):
            raise Skip("this target doesn't use tokens")
        token = client.main.headers()["Authorization"].removeprefix("Bearer ")
        spot = len(token) - 10
        altered = token[:spot] + ("A" if token[spot] != "A" else "B") + token[spot + 1 :]
        client.secrets.add(altered)
        r = send("GET", "/properties", auth={"Authorization": f"Bearer {altered}"})
        c.expect(r.status == 401, f"expected 401, but {r.summary}")

    with run.check(SECURITY, "An expired token is refused", "Otherwise a leaked token works for ever.") as c:
        need_auth()
        token = os.environ.get(target.expired_token_env, "") if target.expired_token_env else ""
        if target.mock:
            token = requests.post(client.base_url + "/_test/expired-token", timeout=5).json()["access_token"]
        if not token:
            raise Skip("no expired token was supplied (expired_token_env)")
        client.secrets.add(token)
        r = send("GET", "/properties", auth={"Authorization": f"Bearer {token}"})
        c.expect(r.status == 401, f"expected 401, but {r.summary}")

    with run.check(SECURITY, "One partner can't see another's bookings") as c:
        need_auth()
        run.need_writes()
        if client.other is None:
            raise Skip("no second_partner is set for this target")
        path = f"/reservations/{run.book(offset=5).get('reservation_id')}"
        r = send("GET", path, auth="other")
        c.expect(r.status in (403, 404), f"another partner could read the booking: expected 403 or 404, but {r.summary}")
        # Look at the booking itself. A status code alone can be misleading.
        send("PUT", path, json_body={"guest_name": "Changed By Someone Else"}, auth="other")
        c.expect(send("GET", path).get("guest_name") == "Amara Okafor", "another partner could change the guest's name")
        send("DELETE", path, auth="other")
        c.expect(send("GET", path).get("status") == "confirmed", "another partner could cancel the booking")

    with run.check(SECURITY, "Hostile text is handled safely", "It should be refused or stored as plain text. It should never cause a crash or show how the system is built.") as c:
        for text in HOSTILE:
            tries = [
                ("in a property_id", send("GET", "/rates", params={"property_id": text})),
                ("in a reservation id", send("GET", f"/reservations/{quote(text, safe='')}")),
            ]
            if target.allow_writes:
                r = send("POST", "/reservations", json_body=run.booking(offset=6, guest_name=text))
                tries.append(("in a guest name", r))
                if r.status == 201:
                    c.expect(r.get("guest_name") == text, f"{text!r} was changed to {r.get('guest_name')!r} instead of stored or refused")
            for where, r in tries:
                c.expect(r.status and r.status < 500, f"{text!r} {where}: {'got a ' + str(r.status) if r.status else 'no answer'}")
                c.expect(not LEAKS.search(r.response_body), f"{text!r} {where}: the answer gives away internal details")

    with run.check(SECURITY, "Too many requests are slowed down politely", "A 429 should say how long to wait, and service should come back afterwards.") as c:
        run.need_load()
        if target.rate_limit is None:
            raise Skip("no rate_limit is set for this target")
        burst = target.rate_limit.burst
        with ThreadPoolExecutor(16) as pool:
            results = list(pool.map(lambda _: send("GET", "/properties", retry=False, pace=False), range(burst)))
        slowed = [r for r in results if r.status == 429]
        others = sorted({str(r.status or r.error) for r in results if r.status not in (200, 429)})
        c.expect(slowed, f"{burst} requests at once were all accepted, so no limit was reached")
        c.expect(not others, f"some requests got {', '.join(others)} instead of 200 or 429")
        waits = [next((v for k, v in r.response_headers.items() if k.lower() == "retry-after"), None) for r in slowed]
        c.expect(all(waits), "429 responses don't include Retry-After, so partners can't tell when to try again")
        time.sleep(min(max([int(w) for w in waits if w and w.isdigit()] or [1]), target.retry.max_delay) + 0.1)
        c.expect(send("GET", "/properties").status == 200, "requests still failed after waiting")
        c.note = f"{burst} requests, {len(slowed)} slowed down"
