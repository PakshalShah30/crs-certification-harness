"""What happens when several requests arrive at the same moment."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from ..run import CONCURRENCY, Run, Skip


def together(run: Run, jobs: list) -> list:
    """Start every job at the same instant and return the results in order.

    A rate limit would hide what these checks look for, so a round that gets
    slowed down doesn't count. It is cleaned up and tried again after a pause.
    """

    def start(job):
        gate.wait()
        return job()

    for pause in (1.1, 2.5, 5):
        time.sleep(pause)
        gate = threading.Barrier(len(jobs))
        with ThreadPoolExecutor(len(jobs)) as pool:
            results = list(pool.map(start, jobs))
        if not any(r.status == 429 for r in results):
            return results
        time.sleep(1.1)
        run.clean_up()
    raise Skip("the rate limit is too low to send requests at the same moment")


def run(run: Run) -> None:
    client = run.client

    with run.check(CONCURRENCY, "The last room can't be sold twice", "Several guests press Book at once. Only as many as there are rooms may succeed.") as c:
        run.need_load()
        room = run.target.last_room
        if room is None:
            raise Skip("no last_room is set for this target")
        where = {"property_id": room.property_id, "rate_id": room.rate_id, "room_type": room.room_type}
        rounds = 0
        for offset in range(210, 240, 3):
            checkin, checkout = run.stay(offset, nights=2)
            free = client.send("GET", "/availability", params={"property_id": room.property_id, "checkin": checkin, "checkout": checkout})
            if not any(r.get("rate_id") == room.rate_id for r in free.get("rooms") or []):
                continue
            body = run.booking(offset=offset, nights=2, **where)
            guests = room.units + 7
            results = together(run, [lambda: client.send("POST", "/reservations", json_body=body, retry=False, pace=False)] * guests)
            sold = sum(r.status == 201 for r in results)
            c.expect(sold == room.units, f"{guests} guests tried to book {room.units} room(s) for the same nights and {sold} got a confirmation")
            others = sorted({str(r.status) for r in results if r.status not in (201, 409)})
            c.expect(not others, f"guests who miss out should get 409, but some got {', '.join(others)}")
            rounds += 1
            if rounds == 3:
                break
        if not rounds:
            raise Skip(f"{room.room_type} at {room.property_id} was never free on the dates tried")
        c.note = f"{rounds} rounds of {guests} simultaneous guests"

    with run.check(CONCURRENCY, "Simultaneous bookings stay separate", "Each guest gets their own reservation number and their own details.") as c:
        run.need_load()
        names = [f"Guest Number {n}" for n in range(1, 11)]
        jobs = [
            lambda n=n, name=name: client.send(
                "POST", "/reservations", json_body=run.booking(offset=250 + n * 3, nights=1, guest_name=name), retry=False, pace=False
            )
            for n, name in enumerate(names)
        ]
        results = together(run, jobs)
        made = [r for r in results if r.status == 201]
        c.expect(len(made) == len(names), f"{len(names)} bookings were sent and {len(made)} were confirmed")
        c.expect(len({r.get("reservation_id") for r in made}) == len(made), "two guests were given the same reservation number")
        for name, r in zip(names, results):
            if r.status == 201:
                saved = client.send("GET", f"/reservations/{r.get('reservation_id')}")
                c.expect(saved.get("guest_name") == name, f"{name}'s booking was saved under {saved.get('guest_name')!r}")
