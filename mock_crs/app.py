"""
Mock CRS (Central Reservation System) API.

This is a deliberately imperfect implementation of a hotel-industry style
reservation API. It exists so the certification harness in this repo has
something realistic to certify against, offline, with no external services.

It implements a realistic subset of a CRS surface:
    GET    /health
    GET    /properties
    GET    /rates
    GET    /availability
    POST   /reservations
    GET    /reservations/{id}
    PUT    /reservations/{id}
    DELETE /reservations/{id}

Deliberate defects (see README.md "Deliberate API defects" for why each one is
realistic and which check catches it). All are on by default. Set CRS_DEFECTS to
a comma-separated list of numbers to keep only those, or to "none" for a mock
that follows the contract.

  1  POST accepts a checkout that is not after checkin.
  2  PUT on an unknown reservation returns 200 with an error body, not 404.
  3  Guest names over 50 characters are silently cut short.
  4  Two simultaneous requests can both book the last room.
  5  Bookings always come back in USD, whatever currency the rate is in.
  6  Expired access tokens still work.
  7  Rate-limited responses don't say when to try again.
  8  A quote mark in a reservation id causes a 500 that shows database details.
  9  One partner can read and cancel another partner's reservations.

Other settings, all off by default so the API is easy to poke at by hand:

  CRS_AUTH=on          require an OAuth token or API key
  CRS_RATE_LIMIT=60    requests allowed per partner per second
  CRS_FLAKY_EVERY=5    every 5th GET fails with a 503, to exercise retries

Everything is in-memory. Restarting the process resets all state.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import itertools
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import date, datetime, timezone
from typing import Literal, Optional
from urllib.parse import parse_qs

from fastapi import FastAPI, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field, model_validator

app = FastAPI(
    title="Mock CRS API",
    description="Offline mock Central Reservation System API used to exercise the "
    "CRS Certification Harness.",
    version="1.0.0",
)

GUEST_NAME_MAX_LEN = 50
ALL_DEFECTS = set(range(1, 10))


def _read_defects() -> set[int]:
    raw = os.environ.get("CRS_DEFECTS", "all").strip().lower()
    if raw == "all":
        return set(ALL_DEFECTS)
    if raw in ("", "none"):
        return set()
    return {int(n) for n in raw.split(",")} & ALL_DEFECTS


DEFECTS = _read_defects()
AUTH_REQUIRED = os.environ.get("CRS_AUTH", "off").lower() == "on"
RATE_LIMIT = int(os.environ.get("CRS_RATE_LIMIT", "0"))
FLAKY_EVERY = int(os.environ.get("CRS_FLAKY_EVERY", "0"))


def has_defect(number: int) -> bool:
    return number in DEFECTS


# ---------------------------------------------------------------------------
# Partners and access tokens. These credentials are made up and only work here.
# ---------------------------------------------------------------------------

CLIENTS = {"demo-partner": "demo-secret", "other-partner": "other-secret"}
API_KEYS = {"demo-api-key": "demo-partner", "other-api-key": "other-partner"}
TOKEN_LIFETIME_SECONDS = 900
_SIGNING_KEY = secrets.token_bytes(32)


def _sign(payload: str) -> str:
    return hmac.new(_SIGNING_KEY, payload.encode(), hashlib.sha256).hexdigest()


def issue_token(partner: str, lifetime: int = TOKEN_LIFETIME_SECONDS) -> str:
    claims = json.dumps({"sub": partner, "exp": time.time() + lifetime})
    payload = base64.urlsafe_b64encode(claims.encode()).decode().rstrip("=")
    return f"{payload}.{_sign(payload)}"


def partner_from_token(token: str) -> Optional[str]:
    payload, _, signature = token.partition(".")
    if not hmac.compare_digest(signature.encode(), _sign(payload).encode()):
        return None
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    # DEFECT 6: the expiry time is in the token, but nobody looks at it.
    if claims["exp"] < time.time() and not has_defect(6):
        return None
    return claims["sub"]


def _identify(request: Request) -> Optional[str]:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() == "bearer":
        return partner_from_token(token)
    return API_KEYS.get(request.headers.get("x-api-key", ""))


_recent_requests: dict[str, deque] = defaultdict(deque)
_get_counter = itertools.count(1)
OPEN_PATHS = ("/health", "/oauth/", "/_test/", "/docs", "/openapi.json")


@app.middleware("http")
async def gatekeeper(request: Request, call_next):
    """Authentication, rate limiting and simulated outages, in that order."""
    request.state.partner = "anonymous"
    if request.url.path.startswith(OPEN_PATHS):
        return await call_next(request)

    if AUTH_REQUIRED:
        partner = _identify(request)
        if partner is None:
            return JSONResponse(
                {"detail": "Missing, invalid or expired credentials"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        request.state.partner = partner

    if RATE_LIMIT:
        window, now = _recent_requests[request.state.partner], time.monotonic()
        while window and window[0] <= now - 1:
            window.popleft()
        if len(window) >= RATE_LIMIT:
            # DEFECT 7: the caller is told to stop, but not for how long.
            headers = {} if has_defect(7) else {"Retry-After": "1"}
            return JSONResponse({"detail": "Too many requests"}, status_code=429, headers=headers)
        window.append(now)

    if FLAKY_EVERY and request.method == "GET" and next(_get_counter) % FLAKY_EVERY == 0:
        return JSONResponse({"detail": "Temporarily unavailable"}, status_code=503)

    return await call_next(request)


@app.post("/oauth/token", include_in_schema=False)
async def create_token(request: Request):
    form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
    client_id, secret = form.get("client_id", ""), form.get("client_secret", "")
    if form.get("grant_type") != "client_credentials":
        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)
    if client_id not in CLIENTS or not hmac.compare_digest(CLIENTS[client_id].encode(), secret.encode()):
        return JSONResponse({"error": "invalid_client"}, status_code=401)
    return {"access_token": issue_token(client_id), "token_type": "Bearer", "expires_in": TOKEN_LIFETIME_SECONDS}


# ---------------------------------------------------------------------------
# Seed data
# ---------------------------------------------------------------------------

PROPERTIES = [
    {
        "property_id": "HTL-001",
        "name": "Harborview Grand Hotel",
        "city": "Boston",
        "country": "US",
        "star_rating": 4,
    },
    {
        "property_id": "HTL-002",
        "name": "Desert Palms Resort",
        "city": "Scottsdale",
        "country": "US",
        "star_rating": 5,
    },
    {
        "property_id": "HTL-003",
        "name": "Old Town Inn",
        "city": "Prague",
        "country": "CZ",
        "star_rating": 3,
    },
    {
        "property_id": "HTL-004",
        "name": "Kamo River Ryokan",
        "city": "Kyoto",
        "country": "JP",
        "star_rating": 4,
    },
]
PROPERTY_IDS = {p["property_id"] for p in PROPERTIES}

RATES = [
    {
        "rate_id": "RATE-STD-001",
        "property_id": "HTL-001",
        "room_type": "standard_queen",
        "nightly_rate": 189.00,
        "currency": "USD",
        "refundable": True,
    },
    {
        "rate_id": "RATE-DLX-001",
        "property_id": "HTL-001",
        "room_type": "deluxe_king",
        "nightly_rate": 249.00,
        "currency": "USD",
        "refundable": True,
    },
    {
        "rate_id": "RATE-STD-002",
        "property_id": "HTL-002",
        "room_type": "standard_queen",
        "nightly_rate": 329.00,
        "currency": "USD",
        "refundable": False,
    },
    {
        "rate_id": "RATE-STE-002",
        "property_id": "HTL-002",
        "room_type": "suite",
        "nightly_rate": 599.00,
        "currency": "USD",
        "refundable": True,
    },
    {
        "rate_id": "RATE-STD-003",
        "property_id": "HTL-003",
        "room_type": "standard_double",
        "nightly_rate": 92.00,
        "currency": "EUR",
        "refundable": True,
    },
    {
        "rate_id": "RATE-TWN-004",
        "property_id": "HTL-004",
        "room_type": "tatami_twin",
        "nightly_rate": 18500,
        "currency": "JPY",
        "refundable": True,
    },
    {
        "rate_id": "RATE-GDN-004",
        "property_id": "HTL-004",
        "room_type": "garden_suite",
        "nightly_rate": 64000,
        "currency": "JPY",
        "refundable": False,
    },
]

# Rooms of each type. The garden suite is the only one of its kind, which makes
# it the natural place to look for double-bookings.
ROOMS_PER_TYPE = 25
ROOM_COUNT = {("HTL-004", "garden_suite"): 1}

# Rooms held back as "sold out" for a couple of dates, purely so
# /availability has something interesting to report.
SOLD_OUT_DATES = {"HTL-002": {"2026-12-31", "2027-01-01"}}

_reservation_id_seq = itertools.count(1001)
RESERVATIONS: dict[str, dict] = {}
_owners: dict[str, str] = {}  # reservation id -> the partner that made it
_booking_lock = threading.Lock()


def _new_reservation_id() -> str:
    return f"RES-{next(_reservation_id_seq)}"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


class ReservationCreate(BaseModel):
    property_id: str
    rate_id: str
    room_type: str
    checkin: date
    checkout: date
    guest_name: str = Field(..., min_length=1)
    guest_email: EmailStr
    guests: int = Field(default=1, ge=1, le=10)


class ReservationUpdate(BaseModel):
    checkin: Optional[date] = None
    checkout: Optional[date] = None
    guest_name: Optional[str] = None
    guest_email: Optional[EmailStr] = None
    guests: Optional[int] = Field(default=None, ge=1, le=10)
    status: Optional[Literal["confirmed", "cancelled"]] = None

    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data):
        if isinstance(data, dict):
            empty = [k for k, v in data.items() if v is None]
            if empty:
                raise ValueError(f"{', '.join(empty)} cannot be null")
        return data


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


@app.get("/health")
def health():
    return {"status": "ok", "time": _now_iso()}


# ---------------------------------------------------------------------------
# Properties
# ---------------------------------------------------------------------------


@app.get("/properties")
def list_properties():
    return {"properties": PROPERTIES, "count": len(PROPERTIES)}


# ---------------------------------------------------------------------------
# Rates
# ---------------------------------------------------------------------------


@app.get("/rates")
def list_rates(property_id: Optional[str] = Query(default=None)):
    if property_id is not None:
        if property_id not in PROPERTY_IDS:
            raise HTTPException(status_code=404, detail=f"Unknown property_id '{property_id}'")
        rates = [r for r in RATES if r["property_id"] == property_id]
    else:
        rates = RATES
    return {"rates": rates, "count": len(rates)}


# ---------------------------------------------------------------------------
# Availability
# ---------------------------------------------------------------------------


@app.get("/availability")
def get_availability(
    property_id: str = Query(...),
    checkin: date = Query(...),
    checkout: date = Query(...),
):
    if property_id not in PROPERTY_IDS:
        raise HTTPException(status_code=404, detail=f"Unknown property_id '{property_id}'")

    if checkout <= checkin:
        raise HTTPException(
            status_code=422,
            detail="checkout must be strictly after checkin",
        )

    rooms = [
        {
            "room_type": r["room_type"],
            "rate_id": r["rate_id"],
            "nightly_rate": r["nightly_rate"],
            "currency": r["currency"],
        }
        for r in RATES
        if r["property_id"] == property_id and _has_room(property_id, r["room_type"], checkin, checkout)
    ]

    return {
        "property_id": property_id,
        "checkin": checkin.isoformat(),
        "checkout": checkout.isoformat(),
        "available": len(rooms) > 0,
        "rooms": rooms,
    }


def _date_range(start: date, end: date):
    cur = start
    while cur < end:
        yield cur
        cur = date.fromordinal(cur.toordinal() + 1)


def _has_room(property_id: str, room_type: str, checkin: date, checkout: date, ignore_id: str = "") -> bool:
    """True if at least one room of this type is free on every night of the stay."""
    capacity = ROOM_COUNT.get((property_id, room_type), ROOMS_PER_TYPE)
    booked = [
        r
        for r in list(RESERVATIONS.values())
        if r["property_id"] == property_id
        and r["room_type"] == room_type
        and r["status"] == "confirmed"
        and r["reservation_id"] != ignore_id
    ]
    for night in (d.isoformat() for d in _date_range(checkin, checkout)):
        if night in SOLD_OUT_DATES.get(property_id, set()):
            return False
        if sum(r["checkin"] <= night < r["checkout"] for r in booked) >= capacity:
            return False
    return True


def _require_dates_in_order(checkin: date, checkout: date) -> None:
    # DEFECT 1: this rule exists, but bookings are saved without applying it.
    if checkout <= checkin and not has_defect(1):
        raise HTTPException(status_code=422, detail="checkout must be strictly after checkin")


def _clean_guest_name(name: str) -> str:
    if len(name) > GUEST_NAME_MAX_LEN and not has_defect(3):
        raise HTTPException(status_code=422, detail=f"guest_name is longer than {GUEST_NAME_MAX_LEN} characters")
    # DEFECT 3: the caller sees a successful booking under a shortened name.
    return name[:GUEST_NAME_MAX_LEN]


def _price(nightly_rate: float, checkin: date, checkout: date) -> dict:
    nights = max((checkout - checkin).days, 0)
    return {"nights": nights, "total_amount": round(nightly_rate * nights, 2)}


def _find_reservation(reservation_id: str, partner: str) -> Optional[dict]:
    if "'" in reservation_id and has_defect(8):
        # DEFECT 8: what an API that builds SQL by hand tends to do.
        raise HTTPException(
            status_code=500,
            detail=f"sqlite3.OperationalError: near \"'\": syntax error in SELECT * FROM reservations WHERE id = '{reservation_id}'",
        )
    # DEFECT 9: finds the booking without asking whose it is.
    if _owners.get(reservation_id) != partner and not has_defect(9):
        return None
    return RESERVATIONS.get(reservation_id)


# ---------------------------------------------------------------------------
# Reservations
# ---------------------------------------------------------------------------


@app.post("/reservations", status_code=status.HTTP_201_CREATED)
def create_reservation(payload: ReservationCreate, request: Request):
    if payload.property_id not in PROPERTY_IDS:
        raise HTTPException(status_code=404, detail=f"Unknown property_id '{payload.property_id}'")

    rate = next(
        (r for r in RATES if r["rate_id"] == payload.rate_id and r["property_id"] == payload.property_id),
        None,
    )
    if rate is None:
        raise HTTPException(
            status_code=404,
            detail=f"Unknown rate_id '{payload.rate_id}' for property '{payload.property_id}'",
        )
    if payload.room_type != rate["room_type"]:
        raise HTTPException(status_code=422, detail=f"rate '{payload.rate_id}' is not for a '{payload.room_type}'")

    _require_dates_in_order(payload.checkin, payload.checkout)

    reservation = {
        "property_id": payload.property_id,
        "rate_id": payload.rate_id,
        "room_type": payload.room_type,
        "checkin": payload.checkin.isoformat(),
        "checkout": payload.checkout.isoformat(),
        "guest_name": _clean_guest_name(payload.guest_name),
        "guest_email": payload.guest_email,
        "guests": payload.guests,
        "nightly_rate": rate["nightly_rate"],
        # DEFECT 5: right number, wrong money. 18,500 yen becomes 18,500 dollars.
        "currency": "USD" if has_defect(5) else rate["currency"],
        **_price(rate["nightly_rate"], payload.checkin, payload.checkout),
        "status": "confirmed",
        "created_at": _now_iso(),
        "updated_at": _now_iso(),
    }

    def book() -> dict:
        if not _has_room(payload.property_id, payload.room_type, payload.checkin, payload.checkout):
            raise HTTPException(status_code=409, detail="No rooms left for those dates")
        if has_defect(4):
            time.sleep(0.05)  # stands in for a real database round trip
        reservation_id = _new_reservation_id()
        _owners[reservation_id] = request.state.partner
        RESERVATIONS[reservation_id] = {"reservation_id": reservation_id, **reservation}
        return RESERVATIONS[reservation_id]

    # DEFECT 4: checking for a free room and taking it are two separate steps,
    # so requests that arrive together all see the last room as free.
    if has_defect(4):
        return book()
    with _booking_lock:
        return book()


@app.get("/reservations/{reservation_id}")
def get_reservation(reservation_id: str, request: Request):
    reservation = _find_reservation(reservation_id, request.state.partner)
    if reservation is None:
        raise HTTPException(status_code=404, detail=f"Reservation '{reservation_id}' not found")
    return reservation


@app.put("/reservations/{reservation_id}")
def update_reservation(reservation_id: str, payload: ReservationUpdate, request: Request):
    reservation = _find_reservation(reservation_id, request.state.partner)
    if reservation is None:
        # DEFECT 2: callers that only check for a 2xx status never notice.
        if has_defect(2):
            return JSONResponse(
                status_code=200,
                content={"error": f"Reservation '{reservation_id}' not found", "reservation_id": reservation_id},
            )
        raise HTTPException(status_code=404, detail=f"Reservation '{reservation_id}' not found")

    changes = payload.model_dump(exclude_unset=True)
    if "guest_name" in changes:
        changes["guest_name"] = _clean_guest_name(changes["guest_name"])
    checkin = changes.pop("checkin", None) or date.fromisoformat(reservation["checkin"])
    checkout = changes.pop("checkout", None) or date.fromisoformat(reservation["checkout"])
    _require_dates_in_order(checkin, checkout)

    with _booking_lock:
        if changes.get("status", reservation["status"]) == "confirmed" and not _has_room(
            reservation["property_id"], reservation["room_type"], checkin, checkout, ignore_id=reservation_id
        ):
            raise HTTPException(status_code=409, detail="No rooms left for those dates")
        reservation.update(
            changes,
            checkin=checkin.isoformat(),
            checkout=checkout.isoformat(),
            **_price(reservation["nightly_rate"], checkin, checkout),
            updated_at=_now_iso(),
        )
    return reservation


@app.delete("/reservations/{reservation_id}")
def cancel_reservation(reservation_id: str, request: Request):
    reservation = _find_reservation(reservation_id, request.state.partner)
    if reservation is None:
        raise HTTPException(status_code=404, detail=f"Reservation '{reservation_id}' not found")
    reservation["status"] = "cancelled"
    reservation["updated_at"] = _now_iso()
    return {"reservation_id": reservation_id, "status": "cancelled"}


# ---------------------------------------------------------------------------
# Convenience: reset endpoint for test isolation (not part of the "real"
# CRS contract - not documented in the OpenAPI spec - used only so the
# certification suite can run repeatedly against a clean slate without
# restarting the process).
# ---------------------------------------------------------------------------


@app.post("/_test/reset", include_in_schema=False)
def _reset_state():
    RESERVATIONS.clear()
    _owners.clear()
    global _reservation_id_seq
    _reservation_id_seq = itertools.count(1001)
    return {"reset": True}


@app.post("/_test/expired-token", include_in_schema=False)
def _expired_token():
    """A correctly signed token that ran out an hour ago, for the expiry check."""
    return {"access_token": issue_token("demo-partner", lifetime=-3600)}
