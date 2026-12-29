"""Private notes with attachments. FLAWS switches on one mistake at a time."""
from __future__ import annotations

import base64
import hashlib
import hmac
import itertools
import json
import os
import time
from pathlib import PurePosixPath

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import AnyHttpUrl, BaseModel, Field

FLAWS = set(os.environ.get("FLAWS", "").split(","))
KEY = b"secret" if "weak-key" in FLAWS else b"9f2c-only-for-tests-71aa"
LIMIT = 200_000
app = FastAPI(title="Notes API", version="1.0.0")
notes: dict[int, dict] = {}
files: dict[int, dict] = {}
ids = itertools.count(1)


def pack(value) -> str:
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def unpack(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(text: str) -> str:
    return pack(hmac.new(KEY, text.encode(), hashlib.sha256).digest())


def token(who: str, seconds: int = 3600) -> str:
    claims = {"sub": who} | ({} if "no-expiry" in FLAWS else {"exp": int(time.time()) + seconds})
    start = f"{pack({'alg': 'HS256', 'typ': 'JWT'})}.{pack(claims)}"
    return f"{start}.{sign(start)}"


def person(authorization: str = Header("", include_in_schema=False)) -> str:
    try:
        head, claims, signature = authorization.removeprefix("Bearer ").split(".")
        unsigned = "unsigned-tokens" in FLAWS and json.loads(unpack(head))["alg"].lower() == "none"
        if not unsigned and not hmac.compare_digest(signature.encode(), sign(f"{head}.{claims}").encode()):
            raise ValueError
        found = json.loads(unpack(claims))
        if found.get("exp", time.time() + 1) < time.time():
            raise ValueError
        return found["sub"]
    except (ValueError, KeyError):
        raise HTTPException(401, "Sign in first") from None


class Problem(BaseModel):
    detail: str


class NewNote(BaseModel):
    title: str = Field(min_length=1, max_length=60)
    link_url: AnyHttpUrl | str | None = None


class Note(BaseModel):
    id: int
    title: str
    link_url: str | None = None
    owner: str


ERRORS = {code: {"model": Problem} for code in (400, 401, 403, 404)}


@app.middleware("http")
async def edges(request: Request, go):
    if request.url.path == "/.env" and "env-file" in FLAWS:
        return PlainTextResponse("DATABASE_PASSWORD=hunter2\n")
    if request.method == "DELETE" and request.url.path.startswith("/files/") and "extra-method" in FLAWS:
        return JSONResponse({"removed": True})
    response = await go(request)
    if "cors" in FLAWS and "origin" in request.headers:
        response.headers["Access-Control-Allow-Origin"] = request.headers["origin"]
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/notes", responses=ERRORS)
def list_notes(limit: int = 20, who: str = Depends(person)) -> list[Note]:
    mine = [n for n in notes.values() if n["owner"] == who or "shared-list" in FLAWS]
    if "no-page-limit" in FLAWS:
        return [Note(id=10**7 + i, title="x", owner=who) for i in range(min(limit, 5000))]
    return mine[: max(0, min(limit, 100))]


@app.post("/notes", status_code=201, responses=ERRORS)
async def add_note(new: NewNote, request: Request, who: str = Depends(person)) -> Note:
    link = str(new.link_url or "")
    if "ssrf" not in FLAWS and (link.startswith("file:") or any(h in link for h in ("127.0.0.1", "[::1]", "localhost"))):
        raise HTTPException(400, "That address isn't allowed")
    note = {"id": next(ids), "title": new.title, "link_url": link or None, "owner": who}
    if "mass-assignment" in FLAWS:
        note |= {k: v for k, v in (await request.json()).items() if k in ("id", "owner")}
    notes[note["id"]] = note
    if "password-in-answer" in FLAWS:
        return JSONResponse(note | {"password": "correct horse battery"}, 201)
    return Note(**note)


def find(note_id: int, who: str) -> dict:
    note = notes.get(note_id)
    if note is None or (note["owner"] != who and "other-accounts" not in FLAWS):
        raise HTTPException(404, "No such note")
    return note


@app.get("/notes/{note_id}", responses=ERRORS)
def get_note(note_id: int, who: str = Depends(person)) -> Note:
    return Note(**find(note_id, who))


@app.delete("/notes/{note_id}", status_code=204, responses=ERRORS)
def remove_note(note_id: int, who: str = Depends(person)) -> Response:
    note = notes.get(note_id) if "others-can-delete" in FLAWS else find(note_id, who)
    if note is None:
        raise HTTPException(404, "No such note")
    del notes[note_id]
    return Response(status_code=204)


@app.get("/admin/people", responses=ERRORS)
def people(who: str = Depends(person)) -> list[str]:
    if who != "ada" and "open-admin" not in FLAWS:
        raise HTTPException(403, "Administrators only")
    return ["ada", "bo"]


picture = {"multipart/form-data": {"encoding": {"file": {"contentType": "image/png, image/jpeg"}}}}


@app.post("/files", status_code=201, responses=ERRORS | {413: {"model": Problem}}, openapi_extra={"requestBody": {"content": picture}})
async def upload(caption: str = Form(min_length=1, max_length=40), file: UploadFile = File(), who: str = Depends(person)) -> dict[str, int | str]:
    content = await file.read()
    if len(content) > LIMIT and "any-size" not in FLAWS:
        raise HTTPException(413, "Too large")
    if "any-file" not in FLAWS and not content.startswith((b"\x89PNG", b"\xff\xd8")):
        raise HTTPException(400, "Only pictures are allowed")
    if "any-file" not in FLAWS and file.content_type not in ("image/png", "image/jpeg"):
        raise HTTPException(400, "Only pictures are allowed")
    name = file.filename if "file-path" in FLAWS else PurePosixPath(file.filename).name
    number = next(ids)
    files[number] = {"content": content, "type": file.content_type, "owner": who}
    return {"id": number, "name": name, "caption": caption}


@app.get("/files/{file_id}", response_class=Response, responses=ERRORS | {200: {"content": {"image/png": {}, "image/jpeg": {}}}})
def download(file_id: int, who: str = Depends(person)):
    found = files.get(file_id)
    if found is None or found["owner"] != who:
        raise HTTPException(404, "No such file")
    return Response(found["content"], media_type="text/html" if "wrong-type" in FLAWS else found["type"])
