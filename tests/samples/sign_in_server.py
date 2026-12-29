"""A sign-in service that says yes at once, and one page that needs its tokens."""
from __future__ import annotations

import base64
import hashlib
import secrets

from fastapi import FastAPI, Form, Header, HTTPException
from fastapi.responses import JSONResponse, RedirectResponse

app = FastAPI(title="Diary API", version="1.0.0")
codes: dict[str, dict] = {}
devices: dict[str, int] = {}
refresh_tokens: set[str] = set()
tokens: set[str] = set()


def no(error: str):
    return JSONResponse({"error": error}, 400)


def grant():
    access, refresh = "access-" + secrets.token_hex(12), "refresh-" + secrets.token_hex(12)
    tokens.add(access)
    refresh_tokens.add(refresh)
    return {"access_token": access, "refresh_token": refresh, "expires_in": 600}


@app.get("/authorize", include_in_schema=False)
def authorize(client_id: str, redirect_uri: str, state: str, code_challenge: str, code_challenge_method: str, response_type: str):
    if client_id == "refused":
        return RedirectResponse(f"{redirect_uri}?error=access_denied&state={state}")
    code = secrets.token_hex(8)
    codes[code] = {"challenge": code_challenge, "redirect": redirect_uri}
    return RedirectResponse(f"{redirect_uri}?code={code}&state={state}")


@app.post("/device", include_in_schema=False)
def device(client_id: str = Form()):
    code = secrets.token_hex(8)
    devices[code] = 0
    return {"device_code": code, "user_code": "WDJB-MJHT", "verification_uri": "http://localhost/enter", "interval": 0.05, "expires_in": 30}


@app.post("/token", include_in_schema=False)
def token(grant_type: str = Form(), code: str = Form(""), code_verifier: str = Form(""), redirect_uri: str = Form(""), refresh_token: str = Form(""), device_code: str = Form("")):
    if grant_type == "authorization_code":
        known = codes.pop(code, None)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).decode().rstrip("=")
        return grant() if known == {"challenge": challenge, "redirect": redirect_uri} else no("invalid_grant")
    if grant_type == "refresh_token":
        if refresh_token not in refresh_tokens:
            return no("invalid_grant")
        refresh_tokens.discard(refresh_token)  # each one works once
        return grant()
    if grant_type.endswith("device_code"):
        devices[device_code] += 1
        return grant() if devices[device_code] > 2 else no("authorization_pending")
    return no("unsupported_grant_type")


@app.get("/diary", responses={401: {}})
def diary(authorization: str = Header("", include_in_schema=False)) -> dict[str, str]:
    if authorization.removeprefix("Bearer ") not in tokens:
        raise HTTPException(401, "Sign in first")
    return {"today": "Sunny"}


@app.post("/_forget", include_in_schema=False)
def forget():
    tokens.clear()
