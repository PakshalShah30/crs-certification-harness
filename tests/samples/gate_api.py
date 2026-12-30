"""One small API behind any kind of sign-in. GATE picks the kind, and FLAWS switches on one mistake at a time."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse

from crs_harness import signing

GATE = os.environ.get("GATE", "")
FLAWS = set(os.environ.get("FLAWS", "").split(","))
SECRET = "gate-secret/+value"
app = FastAPI(title="Gate API", version="1.0.0")
sessions: set[str] = set()


def hmac_ok(request: Request, body: bytes) -> bool:
    sent = request.headers.get("x-timestamp", "0")
    fresh = "old-signatures" in FLAWS or abs(time.time() - int(sent)) < 300
    path = "" if "any-address" in FLAWS else request.url.path
    text = f"{request.method}\n{path}\n{request.url.query}\n{sent}\n".encode() + body
    right = base64.b64encode(hmac.new(SECRET.encode(), text, hashlib.sha256).digest()).decode()
    if "any-address" in FLAWS:  # a careless service that never looks at the signature
        return fresh and bool(request.headers.get("x-signature")) and request.headers.get("x-key") == "gate-key"
    return fresh and request.headers.get("x-key") == "gate-key" and hmac.compare_digest(right, request.headers.get("x-signature", ""))


def aws_ok(request: Request, body: bytes) -> bool:
    stamp = request.headers.get("x-amz-date", "")
    if not re.fullmatch(r"\d{8}T\d{6}Z", stamp):
        return False
    moment = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).timestamp()
    again = signing.Request(request.method, request.headers["host"], request.url.path, request.url.query, body, request.headers.get("content-type", ""), moment)
    right = signing.aws(again, "gate-key", SECRET, "eu-west-1", "execute-api")["Authorization"]
    return abs(time.time() - moment) < 300 and hmac.compare_digest(right, request.headers.get("authorization", ""))


async def let_in(request: Request) -> bool:
    headers, body = request.headers, await request.body()
    return {
        "headers": lambda: headers.get("x-api-key") == SECRET and headers.get("x-partner") == "42",
        "query": lambda: request.query_params.get("api_key") == SECRET,
        "token": lambda: headers.get("x-token") in {f"Token {s}" for s in sessions},
        "cookie": lambda: request.cookies.get("sid") in sessions and request.cookies.get("lane") == "a",
        "signed": lambda: hmac_ok(request, body),
        "aws": lambda: aws_ok(request, body),
        "certificate": lambda: True,  # the connection itself was the check
    }[GATE]()


@app.middleware("http")
async def gate(request: Request, go):
    if request.url.path not in ("/health", "/openapi.json", "/login", "/_forget") and not await let_in(request):
        return JSONResponse({"detail": "Who are you?"}, 403 if GATE == "aws" else 401)
    response = await go(request)
    response.set_cookie("tracking", "1")
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/login", include_in_schema=False)
async def login(request: Request):
    sent = dict(await request.form()) if GATE == "cookie" else await request.json()
    if sent != {"email": "ada", "secret": SECRET}:
        return JSONResponse({"detail": "Wrong password"}, 401)
    session = "session-" + secrets.token_hex(12)
    sessions.add(session)
    if GATE == "cookie":
        response = RedirectResponse("/home", 303)
        response.set_cookie("sid", session, httponly=True)
        response.set_cookie("lane", "a")
        return response
    return {"data": {"token": session}}


@app.post("/_forget", include_in_schema=False)
def forget():
    sessions.clear()


@app.get("/rooms", responses={401: {}, 403: {}})
def rooms(floor: str = "1 & 2") -> list[dict[str, str]]:
    return [{"name": "Attic", "floor": floor}]


@app.post("/rooms", status_code=201, responses={401: {}, 403: {}})
def add_room(room: dict[str, str]) -> dict[str, str]:
    return room
