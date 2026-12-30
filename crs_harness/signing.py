"""Signatures: proof that a request came from whoever holds the secret, and wasn't changed on the way."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote, unquote


@dataclass
class Request:
    method: str
    host: str
    path: str
    query: str
    body: bytes
    content_type: str
    now: float


def custom(request: Request, auth, key: str, secret: bytes) -> dict:
    """An HMAC over whatever `message` says, sent in the headers `sign_headers` says."""
    moment = datetime.fromtimestamp(request.now, timezone.utc)
    times = {"seconds": str(int(request.now)), "milliseconds": str(int(request.now * 1000)), "iso": moment.strftime("%Y-%m-%dT%H:%M:%SZ")}
    digest = getattr(hashlib, auth.algorithm)
    values = {
        "key": key.encode(), "method": request.method.encode(), "path": request.path.encode(), "query": request.query.encode(),
        "path_and_query": (request.path + ("?" + request.query if request.query else "")).encode(),
        "timestamp": times[auth.timestamp].encode(), "nonce": secrets.token_hex(16).encode(),
        "body": request.body, "body_hash": digest(request.body).hexdigest().encode(),
    }  # fmt: skip
    signature = hmac.new(secret, put(auth.message, values), digest).digest()
    values["signature"] = signature.hex().encode() if auth.encoding == "hex" else base64.b64encode(signature)
    return {name: put(str(text), values).decode() for name, text in auth.sign_headers.items()}


def put(text: str, values: dict[str, bytes]) -> bytes:
    """In bytes, because a file in the body isn't text."""
    return re.sub(rb"\{\{\s*(\w+)\s*\}\}", lambda found: values[found[1].decode()], text.encode())


def aws(request: Request, key: str, secret: str, region: str, service: str, session: str = "") -> dict:
    """AWS Signature Version 4."""
    stamp = datetime.fromtimestamp(request.now, timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    body = hashlib.sha256(request.body).hexdigest()
    host = re.sub(r":(80|443)$", "", request.host)
    signed = {"host": host, "x-amz-date": stamp}
    if request.content_type:
        signed["content-type"] = request.content_type
    if session:
        signed["x-amz-security-token"] = session
    if service == "s3":
        signed["x-amz-content-sha256"] = body
    names = ";".join(sorted(signed))
    pairs = [part.partition("=") for part in request.query.split("&") if part]
    query = "&".join("=".join(pair) for pair in sorted((again(name), again(value)) for name, _, value in pairs))
    path = request.path if service == "s3" else quote(request.path, safe="/-_.~")
    headers = "".join(f"{name}:{' '.join(signed[name].split())}\n" for name in sorted(signed))
    canonical = "\n".join([request.method, path, query, headers, names, body])
    scope = f"{stamp[:8]}/{region}/{service}/aws4_request"
    text = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    step = ("AWS4" + secret).encode()
    for part in (stamp[:8], region, service, "aws4_request", text):
        step = hmac.new(step, part.encode(), hashlib.sha256).digest()
    sent = {"X-Amz-Date": stamp, "Authorization": f"AWS4-HMAC-SHA256 Credential={key}/{scope}, SignedHeaders={names}, Signature={step.hex()}"}
    if session:
        sent["X-Amz-Security-Token"] = session
    if service == "s3":
        sent["X-Amz-Content-SHA256"] = body
    return sent


def again(text: str) -> str:
    return quote(unquote(text), safe="-_.~")
