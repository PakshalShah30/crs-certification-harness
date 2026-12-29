"""Sign-in, separation between partners, hostile input and rate limits.

These are certification checks, not a penetration test. They send a handful of
harmless, well-known strings and look at how the API answers.
"""
from __future__ import annotations

import os
import re
import time
from concurrent.futures import ThreadPoolExecutor

import requests

from ..run import SECURITY, Run, Skip
from . import hardening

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

    # The simplest endpoint that needs credentials, for checks that need just one.
    readable = [(op, run.address(op)) for op in protected if op.method == "GET"]
    probe = min(((a[0], a[1]) for op, a in readable if not a[2]), key=lambda a: (len(a[1]), len(a[0])), default=None)

    def need_probe():
        need_auth()
        if probe is None:
            raise Skip("no protected endpoint can be read without parameters; add params to the target file")

    def try_everything(c, auth, description):
        """Call each protected endpoint with the given credentials."""
        tested = [op for op in protected if op.method == "GET" or target.allow_writes]
        if not tested:
            raise Skip("no endpoint in the contract asks for credentials")
        if len(tested) < len(protected):
            c.note = "reading only, because allow_writes is off"
        for op in tested:
            path, query, _ = run.address(op)
            # The body is deliberately empty, so a missing check can't make a booking.
            body = {} if op.request_schema else None
            r = send(op.method, path, params=query, json_body=body, auth=auth)
            c.expect(r.status == 401, f"{op.name} with {description}: expected 401, got {r.status or r.error}")

    with run.check(SECURITY, "Every endpoint needs credentials", "The list comes from the contract, so new endpoints are covered too.", "API2") as c:
        need_auth()
        try_everything(c, None, "no credentials")

    with run.check(SECURITY, "Made-up credentials are refused", owasp="API2") as c:
        need_auth()
        header = target.auth.header if target.auth.type == "api_key" else "Authorization"
        fake = "not-a-real-key" if target.auth.type == "api_key" else "Bearer not.a.real.token"
        try_everything(c, {header: fake}, "made-up credentials")

    with run.check(SECURITY, "An altered token is refused", "Changing one character must break the token's signature.", "API2") as c:
        need_probe()
        if target.auth.type not in ("oauth2", "bearer"):
            raise Skip("this target doesn't use tokens")
        token = client.main.headers()["Authorization"].removeprefix("Bearer ")
        spot = len(token) - 10
        altered = token[:spot] + ("A" if token[spot] != "A" else "B") + token[spot + 1 :]
        client.secrets.add(altered)
        r = send("GET", probe[0], params=probe[1], auth={"Authorization": f"Bearer {altered}"})
        c.expect(r.status == 401, f"expected 401, but {r.summary}")

    with run.check(SECURITY, "An expired token is refused", "Otherwise a leaked token works for ever.", "API2") as c:
        need_probe()
        token = os.environ.get(target.expired_token_env, "") if target.expired_token_env else ""
        if target.mock:
            token = requests.post(client.base_url + "/_test/expired-token", timeout=5).json()["access_token"]
        if not token:
            raise Skip("no expired token was supplied (expired_token_env)")
        client.secrets.add(token)
        r = send("GET", probe[0], params=probe[1], auth={"Authorization": f"Bearer {token}"})
        c.expect(r.status == 401, f"expected 401, but {r.summary}")

    if run.contract.is_crs:
        partners_apart(run)

    with run.check(SECURITY, "Hostile text is handled safely", "It should be refused or stored as plain text. It should never cause a crash or show how the system is built.", "API8") as c:
        places = [
            (op, p["name"])
            for op in run.contract.operations
            if op.method == "GET"
            for p in op.parameters
            if p.get("schema", {}).get("type") == "string" and not p["schema"].get("format")
        ][:5]
        bodies = [
            (op, name)
            for op in run.contract.operations
            if target.allow_writes and not run.contract.is_crs and op.method == "POST" and (target.examples.get(op.name) or op.example)
            for name, s in ((op.request_schema or {}).get("properties") or {}).items()
            if s.get("type") == "string" and not s.get("format") and not s.get("enum") and name not in op.files
        ][:10]
        if not places and not bodies and not (run.contract.is_crs and target.allow_writes):
            raise Skip("no endpoint takes free text, or allow_writes is off")
        for text in HOSTILE:
            tries = []
            for op, name in places:
                path, query, _ = run.address(op, {name: text})
                tries.append((f"as {name} in {op.name}", send("GET", path, params=query)))
            for op, name in bodies:
                tries.append((f"as {name} in {op.name}", run.send_body(op, run.body_for(op) | {name: text})))
            if run.contract.is_crs and target.allow_writes:
                r = send("POST", "/reservations", json_body=run.booking(offset=6, guest_name=text))
                tries.append(("in a guest name", r))
                if r.status == 201:
                    c.expect(r.get("guest_name") == text, f"{text!r} was changed to {r.get('guest_name')!r} instead of stored or refused")
            for where, r in tries:
                c.expect(r.status and r.status < 500, f"{text!r} {where}: {'got a ' + str(r.status) if r.status else 'no answer'}")
                c.expect(not LEAKS.search(r.response_body), f"{text!r} {where}: the answer gives away internal details")

    everything = [run.address(op) for op in run.contract.operations if op.method == "GET"]
    simple = probe or min(((a[0], a[1]) for a in everything if not a[2]), key=lambda a: len(a[1]), default=None)
    slowed_down(run, (lambda auth="main", headers=None, **extra: send("GET", simple[0], params=simple[1], auth=auth, headers=headers, **extra)) if simple else None)
    hardening.rest(run)
    hardening.shared(run, (lambda auth="main", headers=None: send("GET", probe[0], params=probe[1], auth=auth, headers=headers)) if probe else None)
    hardening.secrets_in_answers(run)


def partners_apart(run: Run) -> None:
    client, send = run.client, run.client.send
    with run.check(SECURITY, "One partner can't see another's bookings", owasp="API1") as c:
        if run.target.auth.type == "none":
            raise Skip("this target has no sign-in configured")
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


def slowed_down(run: Run, read) -> None:
    target = run.target
    with run.check(SECURITY, "Too many requests are slowed down politely", "A 429 should say how long to wait, and service should come back afterwards.", "API4") as c:
        if not target.allow_load:
            raise Skip("allow_load is off for this target")
        if target.rate_limit is None:
            raise Skip("no rate_limit is set for this target")
        if read is None:
            raise Skip("nothing can be read without more values in the target file")
        burst = target.rate_limit.burst
        with ThreadPoolExecutor(16) as pool:
            results = list(pool.map(lambda _: read(retry=False, pace=False), range(burst)))
        slowed = [r for r in results if r.status == 429]
        others = sorted({str(r.status or r.error) for r in results if r.status not in (200, 429)})
        c.expect(slowed, f"{burst} requests at once were all accepted, so no limit was reached")
        c.expect(not others, f"some requests got {', '.join(others)} instead of 200 or 429")
        waits = [next((v for k, v in r.response_headers.items() if k.lower() == "retry-after"), None) for r in slowed]
        c.expect(all(waits), "429 responses don't include Retry-After, so partners can't tell when to try again")
        time.sleep(min(max([int(w) for w in waits if w and w.isdigit()] or [1]), target.retry.max_delay) + 0.1)
        c.expect(read().status == 200, "requests still failed after waiting")
        c.note = f"{burst} requests, {len(slowed)} slowed down"
