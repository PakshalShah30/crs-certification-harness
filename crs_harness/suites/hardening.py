"""Security checks for any API, arranged around the OWASP API Security Top 10 (2023).

They look for the well-known mistakes, one harmless request at a time. Nothing
here tries to break in, guess a password or read data that isn't test data.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import socket
import ssl
import time
import warnings
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from ..run import SECURITY, Run, Skip
from ..signin import SIGNED

STRANGER = "https://not-your-site.example"
WEAK_KEYS = ["secret", "password", "changeme", "key", "jwt", "jwt-secret", "your-256-bit-secret", "supersecret", "secretkey", "test", "123456", "admin"]
# A page only counts as exposed if it holds what that file would hold. Many
# sites answer 200 with a friendly page for every address.
PRIVATE_PAGES = {
    "/.env": r"(?m)^[A-Z][A-Z0-9_]+=",
    "/.git/config": r"\[core\]",
    "/actuator/env": r"propertySources",
    "/actuator/heapdump": r"JAVA PROFILE",
    "/server-status": r"Apache Server Status",
    "/phpinfo.php": r"PHP Version",
    "/debug/pprof/": r"goroutine",
    "/console": r"Werkzeug|h2-console",
}
SECRET_NAMES = re.compile(r"^(password|passwd|pwd|passwordhash|hashedpassword|salt|cvv|cvc|ssn|privatekey|clientsecret|secret|secretkey|cardnumber|pin)$")
MASKED = re.compile(r"^[*•xX.#\-\s]*\d{0,4}$")
URL_NAMES = re.compile(r"(^|_)(url|uri|webhook|callback|link|href)($|_)", re.IGNORECASE)
INSIDE = ["http://127.0.0.1/", "http://[::1]/", "file:///etc/hostname"]
PAGE_NAMES = {"limit", "page_size", "pagesize", "per_page", "perpage", "size", "count", "max_results", "first"}
PAGE_LIMIT = 1000


def ok(r) -> bool:
    return bool(r.status) and 200 <= r.status < 300


def refused(r) -> bool:
    return bool(r.status) and 400 <= r.status < 500


def need_secret(run: Run) -> None:
    if run.target.auth.type == "certificate":
        raise Skip("this needs a second certificate that the owner hasn't registered; ask them to try one")


def not_let_in(run: Run, r) -> bool:
    """401 is right for a missing or wrong key. Gateways that check signatures and certificates often answer 403."""
    kind = run.target.auth.type
    if kind == "certificate":
        return r.status in (400, 401, 403) or r.error in ("SSLError", "ConnectionError")
    return r.status == 401 or (kind in SIGNED and r.status == 403)


def signatures(run: Run, read) -> None:
    """`read(auth)` sends one request that only reads."""
    if run.target.auth.type not in SIGNED or not read:
        return
    main = run.client.main

    def refused_here(r) -> bool:
        return not_let_in(run, r) or (run.contract.kind != "rest" and run.contract.refused(r))

    with run.check(SECURITY, "Signatures can't be reused", "Someone who sees one signed request must not be able to use its signature for another, or send it again later.", "API2") as c:
        c.expect(refused_here(r := read(main.misused(elsewhere="/another/address"))), f"a signature made for another address was accepted: {r.summary}")
        c.expect(refused_here(r := read(main.misused(late=24 * 3600))), f"a request signed a day ago was accepted: {r.summary}")


# -- for every kind of API ----------------------------------------------------


def shared(run: Run, read) -> None:
    """`read(auth=..., headers=...)` sends one request that only reads, or is None."""
    signed_in = run.target.auth.type != "none"
    if signed_in and read:
        with run.check(SECURITY, "Other websites can't read private answers", "A page someone visits must not be able to use their sign-in to read your API.", "API8") as c:
            for origin in (STRANGER, "null"):
                r = read(headers={"Origin": origin})
                headers = {k.lower(): v for k, v in r.response_headers.items()}
                trusted = headers.get("access-control-allow-origin") == origin and headers.get("access-control-allow-credentials", "").lower() == "true"
                c.expect(not trusted, f"a page from {origin} would be allowed to read this answer with the visitor's sign-in")
        forged_tokens(run, read)
    if run.target.base_url.startswith("https://"):
        connection(run)

    with run.check(SECURITY, "Private files aren't exposed", "Settings, source control and debugging pages are often left reachable by mistake.", "API9") as c:
        parts = urlparse(run.client.base_url)
        root, base = f"{parts.scheme}://{parts.netloc}", run.client.base_url
        try:
            for path, contents in PRIVATE_PAGES.items():
                run.client.base_url = root
                r = run.client.send("GET", path, auth=None)
                found = ok(r) and re.search(contents, r.response_body) is not None
                if found:
                    r.response_body = "(left out of this report, because it may hold secrets)"
                c.expect(not found, f"{path} can be read by anyone")
        finally:
            run.client.base_url = base


def secrets_in_answers(run: Run) -> None:
    """Looks back over every answer, so it goes last."""
    with run.check(SECURITY, "Answers don't contain secrets", "Passwords, their hashes and full card numbers should never come back, even to their owner.", "API3") as c:
        for number, exchange in enumerate(run.exchanges):
            found: dict[str, str] = {}
            hide_secrets(exchange.data if exchange.response_body else None, found)
            for name, value in found.items():
                before = len(c.problems)
                c.expect(False, f"{exchange.operation or strip_ids(run, exchange)} sends back {name}")
                exchange.response_body = exchange.response_body.replace(value, "[hidden]")
                if len(c.problems) > before:
                    c.evidence.append(number)
        c.assertions = max(c.assertions, len(run.exchanges))
        c.note = f"{len(run.exchanges)} answers"


def strip_ids(run: Run, exchange) -> str:
    op = run.contract.operation_of(exchange)
    return op.name if op else f"{exchange.method} {exchange.path}"


def hide_secrets(value, found: dict[str, str]) -> None:
    if isinstance(value, dict):
        for name, inner in value.items():
            if SECRET_NAMES.match(re.sub(r"[^a-z]", "", str(name).lower())) and isinstance(inner, str) and inner and inner != "[hidden]" and not MASKED.match(inner):
                found[name] = inner
            hide_secrets(inner, found)
    elif isinstance(value, list):
        for inner in value:
            hide_secrets(inner, found)


def unpack(part: str):
    try:
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except ValueError:
        return None


def pack(value) -> str:
    return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).decode().rstrip("=")


def forged_tokens(run: Run, read) -> None:
    token = run.client.main.current_token
    parts = token.split(".")
    header, claims = (unpack(parts[0]), unpack(parts[1])) if len(parts) == 3 else (None, None)
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return  # not a JWT, so there is nothing to take apart
    with run.check(SECURITY, "Tokens can't be forged", "Anyone can edit the text inside a token. Only its signature shows that it's real.", "API2") as c:
        changed = pack(claims | {"sub": "someone-else"})
        forgeries = {
            "whose signature was removed": f"{pack(header | {'alg': 'none'})}.{parts[1]}.",
            "that claims to need no signature": f"{pack(header | {'alg': 'None'})}.{changed}.",
            "with someone else's name in it": f"{parts[0]}.{changed}.{parts[2]}",
        }
        for label, forged in forgeries.items():
            run.client.secrets.add(forged)
            r = read(auth=run.client.main.with_token(forged))
            c.expect(r.status in (401, 403) or r.operation and run.contract.refused(r), f"a token {label} was accepted: {r.summary}")
        digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(header.get("alg"))
        if digest:
            signed = f"{parts[0]}.{parts[1]}".encode()
            weak = any(
                hmac.compare_digest(base64.urlsafe_b64encode(hmac.new(k.encode(), signed, digest).digest()).decode().rstrip("="), parts[2]) for k in WEAK_KEYS
            )
            c.expect(not weak, "the signing key is a common word, so anyone could guess it and make their own tokens")
        if c.expect(isinstance(claims.get("exp"), (int, float)), "tokens never expire, so a leaked one works for ever"):
            left = claims["exp"] - time.time()
            c.expect(left <= 24 * 3600 + 60, f"tokens last {left / 86400:.0f} days; a leaked one would work for that long")


def connection(run: Run) -> None:
    with run.check(SECURITY, "The connection is secure", "Old encryption can be broken, and unencrypted requests can be read on the way.", "API8") as c:
        address = urlparse(run.client.base_url)
        host, port = address.hostname, address.port or 443
        trust = ssl.create_default_context(cafile=None if run.client.verify is True else run.client.verify)
        if run.target.auth.client_cert:
            trust.load_cert_chain(run.target.auth.client_cert, run.target.auth.client_key or None)
        with socket.create_connection((host, port), timeout=run.target.timeout) as raw, trust.wrap_socket(raw, server_hostname=host) as safe:
            ends = datetime.fromtimestamp(ssl.cert_time_to_seconds(safe.getpeercert()["notAfter"]), timezone.utc)
        days = (ends - datetime.now(timezone.utc)).days
        c.expect(days >= 14, f"the security certificate runs out in {days} days")
        c.expect(not accepts_old_tls(host, port, run.target.timeout), "it still accepts TLS 1.0 or 1.1, which were retired in 2021")
        if port == 443:
            try:
                plain = requests.get(f"http://{host}{address.path or '/'}", timeout=run.target.timeout, allow_redirects=False)
                onward = plain.headers.get("Location", "").startswith("https://")
                c.expect(plain.status_code >= 400 or (300 <= plain.status_code < 400 and onward), "it also answers without encryption, over http")
            except requests.RequestException:
                pass  # nothing listens there, which is fine


def accepts_old_tls(host: str, port: int, timeout: float) -> bool:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # only the version matters here, and nothing is sent
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version, context.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
    context.set_ciphers("ALL:@SECLEVEL=0")
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, context.wrap_socket(raw, server_hostname=host):
            return True
    except OSError:
        return False


# -- for APIs with an OpenAPI file ---------------------------------------------


def rest(run: Run) -> None:
    contract, target = run.contract, run.target
    with_body = [op for op in contract.operations if op.body_kind == "json" and op.method in ("POST", "PUT", "PATCH")]
    makers = [op for op in contract.operations if op.method == "POST" and op.request_schema and op.body_kind in ("json", "form")]
    can_read = {op.path for op in contract.operations if op.method == "GET"}

    if with_body:
        with run.check(SECURITY, "Broken requests are refused cleanly", "Nonsense should get a clear refusal, not a crash.", "API8") as c:
            run.need_writes()
            for op in with_body:
                path, query, _ = run.address(op)
                for label, raw, kind in (("cut-off JSON", '{"name": ', "application/json"), ("a plain word", "hello", "text/plain"), ("a list", "[]", "application/json")):
                    r = run.client.send(op.method, path, params=query, raw=raw, headers={"Content-Type": kind})
                    c.expect(refused(r), f"{op.name} was sent {label}: expected a 4xx, got {r.status or r.error}")

    with run.check(SECURITY, "Methods outside the contract are refused", "Forgotten methods are doors nobody is watching.", "API9") as c:
        listed: dict[str, set] = {}
        for op in contract.operations:
            listed.setdefault(op.path, set()).add(op.method)
        for op in {op.path: op for op in contract.operations}.values():
            tries = ["TRACE"]
            # Only on a record that doesn't exist, in case one of them works.
            if target.allow_writes and "{" in op.path:
                tries += [m for m in ("PUT", "PATCH", "DELETE") if m not in listed[op.path]]
            nowhere = {p["name"]: 999999999 if p.get("schema", {}).get("type") == "integer" else "does-not-exist" for p in op.parameters if p["in"] == "path"}
            path, _, _ = run.address(op, nowhere)
            for method in tries:
                r = run.client.send(method, path, json_body=None if method in ("TRACE", "DELETE") else {})
                c.expect(not ok(r), f"{method} {op.path} is not in the contract, but it answered {r.status}")

    if makers:
        with run.check(SECURITY, "Fields callers shouldn't set are ignored", "Otherwise someone could choose their own ID, or make themselves an administrator.", "API3") as c:
            run.need_writes()
            tried, reason = 0, ""
            for op in makers:
                success = next((r for code, r in op.responses.items() if code.startswith("2")), {})
                answer = next(iter(success.get("content", {}).values()), {}).get("schema") or {}
                known = (op.request_schema or {}).get("properties", {})
                extra: dict = {"is_admin": True, "role": "administrator"}
                for name, schema in answer.get("properties", {}).items():
                    if name not in known or known[name].get("readOnly"):
                        if schema.get("type") == "integer":
                            extra[name] = 987654321
                        elif schema.get("type") == "string" and not schema.get("format"):
                            extra[name] = (schema.get("enum") or ["set-by-the-caller"])[-1]
                extra = {k: v for k, v in extra.items() if k not in known or known[k].get("readOnly")}
                try:
                    r = run.send_body(op, run.body_for(op) | extra)
                except Skip as why:
                    reason = str(why)
                    continue
                tried += 1
                c.expect(r.status and r.status < 500, f"{op.name} with extra fields: {r.summary}")
                if ok(r):
                    enums = {n for n, s in answer.get("properties", {}).items() if s.get("enum")}
                    taken = [n for n, v in extra.items() if n not in enums and r.get(n) == v]
                    c.expect(not taken, f"{op.name} let the caller set {', '.join(taken)}")
            if not tried:
                raise Skip(reason or "no endpoint makes anything")

    if not contract.is_crs:
        private_records(run, [op for op in makers if any(re.fullmatch(re.escape(op.path) + r"/\{[^/]+\}", p) for p in can_read) and op.path not in target.shared])

    if target.admin_only:
        with run.check(SECURITY, "Admin endpoints refuse ordinary accounts", "", "API5") as c:
            if run.client.other is None:
                raise Skip("set second_partner to an ordinary account to test this")
            for name in target.admin_only:
                op = next((op for op in contract.operations if op.name == name), None)
                if op is None:
                    raise Skip(f"{name} (under admin_only) is not in the contract")
                if op.method != "GET" and not target.allow_writes:
                    continue
                path, query, _ = run.address(op)
                r = run.client.send(op.method, path, params=query, json_body={} if op.request_schema else None, auth="other")
                c.expect(r.status in (401, 403, 404), f"{name}: expected 403 for an ordinary account, got {r.status or r.error}")

    fields = [(op, name) for op in makers for name, s in (op.request_schema.get("properties") or {}).items() if s.get("type") == "string" and (s.get("format") == "uri" or URL_NAMES.search(name))]
    if fields:
        with run.check(SECURITY, "Addresses inside your network are refused", "An API that fetches any address it's given can be made to read its own private systems.", "API7") as c:
            run.need_writes()
            for op, name in fields:
                for address in INSIDE:
                    r = run.send_body(op, run.body_for(op) | {name: address})
                    c.expect(refused(r), f"{op.name} accepted {address} as {name}")

    paged = [(op, p) for op in contract.operations if op.method == "GET" for p in op.parameters if p["in"] == "query" and p["name"].lower() in PAGE_NAMES]
    if paged:
        with run.check(SECURITY, "Page sizes have a limit", "One request for everything can slow the system down for everyone.", "API4") as c:
            for op, parameter in paged:
                path, query, unknown = run.address(op)
                if unknown:
                    continue
                r = run.client.send("GET", path, params=query | {parameter["name"]: 1_000_000})
                c.expect(r.status and r.status < 500, f"{op.name} asked for a million: {r.summary}")
                lists = [r.json] if isinstance(r.json, list) else [v for v in (r.json or {}).values() if isinstance(v, list)] if isinstance(r.json, dict) else []
                most = max(map(len, lists), default=0)
                c.expect(not ok(r) or most <= PAGE_LIMIT, f"{op.name} sent back {most} records at once")

    uploads(run)


def private_records(run: Run, makers: list) -> None:
    if run.target.auth.type == "none" or not makers:
        return
    with run.check(SECURITY, "One account can't see another's records", "The most common serious fault in APIs: changing the number in the address shows you someone else's record.", "API1") as c:
        run.need_writes()
        if run.client.other is None:
            raise Skip("set second_partner to a second account to test this")
        tried, reason = [], "the answers don't say which record was made"
        for op in makers:
            try:
                body = run.body_for(op)
                made = run.send_body(op, body)
            except Skip as why:
                reason = str(why)
                continue
            path = run.item_path(op, made) if ok(made) else None
            if path is None:
                continue
            before = run.client.send("GET", path)
            if not ok(before):
                continue
            tried.append(op.path)
            r = run.client.send("GET", path, auth="other")
            c.expect(r.status in (401, 403, 404), f"another account could read a record from {op.name}: {r.summary}")
            listing = run.contract.operation_for("GET", op.path)
            if listing:
                own = path.rsplit("/", 1)[1]
                r = run.client.send("GET", op.path, auth="other")
                c.expect(not holds_record(r.json, own), f"another account's list at {op.path} includes the record")
            for method in ("PUT", "PATCH", "DELETE"):
                change = run.contract.operation_for(method, path)
                if change is None:
                    continue
                run.client.send(method, path, json_body=body if change.body_kind == "json" else None, auth="other")
                after = run.client.send("GET", path)
                # The record itself is the proof. A status code can mislead.
                if not c.expect(after.status == before.status and after.json == before.json, f"another account could use {method} on a record from {op.name}"):
                    break
        if not tried:
            raise Skip(reason)
        c.note = ", ".join(tried)


def holds_record(body, own: str) -> bool:
    rows = body if isinstance(body, list) else next((v for v in body.values() if isinstance(v, list)), []) if isinstance(body, dict) else []
    return any(isinstance(row, dict) and any(str(v) == own for k, v in row.items() if k.lower().endswith("id")) for row in rows)


def uploads(run: Run) -> None:
    places = [(op, name) for op in run.contract.operations for name in op.files]
    if not places:
        return
    web_page = b"<html><script>alert(1)</script></html>"
    with run.check(SECURITY, "Uploads are checked", "Files are judged by what's in them, and their names can't point somewhere else.", "API8") as c:
        run.need_writes()
        for op, name in places:
            body, label = run.body_for(op), f"{op.name}{' ' + name if name else ''}"
            good, allowed = run.file_for(op, name, body), op.files[name]
            if not c.expect(ok(r := run.send_body(op, body)), f"{label} should accept {good[0]}, but {r.summary}"):
                continue
            strict = allowed and not any(t in ("*/*", "application/octet-stream") or t.startswith("text/") for t in allowed)
            if strict:
                r = run.send_body(op, body, files={name: (good[0], web_page, good[2])})
                c.expect(refused(r), f"{label} accepted a web page renamed to {good[0]}")
                if name:
                    r = run.send_body(op, body, files={name: ("page.html", web_page, "text/html")})
                    c.expect(refused(r), f"{label} accepted an .html file, which the contract doesn't allow")
            if name:
                r = run.send_body(op, body, files={name: ("../../harness-check.txt" if not strict else "../../" + good[0], good[1], good[2])})
                c.expect(r.status and r.status < 500, f"{label} crashed on a file name with ../ in it")
                c.expect("../" not in r.response_body, f"{label} kept ../ in the file name")
                if name in (op.request_schema or {}).get("required", []):
                    r = run.send_body(op, body, files={name: None})
                    c.expect(refused(r), f"{label} was sent without the file: expected a 4xx, got {r.status or r.error}")
            r = run.send_body(op, body, files={name: (good[0], b"", good[2])})
            c.expect(r.status and r.status < 500, f"{label} crashed on an empty file")

    with run.check(SECURITY, "Oversized uploads are refused", "Otherwise a few large files can fill the disk.", "API4") as c:
        run.need_load()
        if not run.target.upload_limit_mb:
            raise Skip("set upload_limit_mb to test this")
        for op, name in places:
            body = run.body_for(op)
            good = run.file_for(op, name, body)
            large = good[1] + b"\0" * int(run.target.upload_limit_mb * 1024 * 1024 + 1024)
            r = run.send_body(op, body, files={name: (good[0], large, good[2])})
            # Some servers hang up part-way through, which is a refusal too.
            c.expect(refused(r) or r.error in ("ConnectionError", "ChunkedEncodingError"), f"{op.name} accepted a file over {run.target.upload_limit_mb:g} MB: {r.summary}")
