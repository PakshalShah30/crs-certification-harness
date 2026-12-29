"""Runs the checks and keeps the evidence."""
from __future__ import annotations

import re
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from urllib.parse import quote

from . import samples
from .client import Client, Exchange
from .config import ConfigError, Target
from .contract import Contract
from .planted import Planted
from .signin import SignInError
from .suites.fill import NotSaved, fill

FUNCTIONAL, CONTRACT, DATA, CONCURRENCY, SECURITY = "Booking flow", "Contract", "Data", "Concurrency", "Security"
YOURS, ENDPOINTS = "Your checks", "Endpoints"
CATEGORIES = [YOURS, FUNCTIONAL, ENDPOINTS, CONTRACT, DATA, CONCURRENCY, SECURITY]


@dataclass
class Check:
    id: str
    name: str
    category: str
    why: str = ""
    status: str = "pass"  # pass | fail | skip | error
    problems: list[str] = field(default_factory=list)
    note: str = ""
    assertions: int = 0
    exchanges: list[int] = field(default_factory=list)
    evidence: list[int] = field(default_factory=list)  # the exchanges that showed a problem
    defects: list[str] = field(default_factory=list)
    owasp: str = ""  # the OWASP API Security risk this looks for, such as API1

    def expect(self, condition, problem: str) -> bool:
        """Record a requirement. Later ones still run if this one fails."""
        self.assertions += 1
        if not condition:
            self.status = "fail"
            if problem not in self.problems:
                self.problems.append(problem)
                if self.exchanges and self.exchanges[-1] not in self.evidence:
                    self.evidence.append(self.exchanges[-1])
        return bool(condition)


class Skip(Exception):
    """This check can't run against this target. The message says why."""


def urlparse_path(r: Exchange) -> str:
    return r.path.split("?")[0].rstrip("/")


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


class Run:
    def __init__(self, target: Target, contract: Contract, log=print):
        self.target, self.contract, self.log = target, contract, log
        self.started = datetime.now(timezone.utc)
        self.finished = self.started
        self.engine = "python"
        self.planted: list[Planted] = []  # results of planting failures, if that was the point
        self.full = True  # False when only some areas were run
        self.checks: list[Check] = []
        self.exchanges: list[Exchange] = []
        self.bookings: dict[str, str] = {}  # still-open reservation id -> whose it is
        self.records: dict[str, str] = {}  # address of a record these checks made -> whose it is
        self.left_behind: list[str] = []
        self._current: Check | None = None
        self._lock = threading.Lock()
        self.client = Client(target, on_exchange=self.record)

    # -- evidence ---------------------------------------------------------

    def record(self, exchange: Exchange) -> None:
        with self._lock:
            exchange.contract_errors = self.contract.check(exchange)
            if self._current:
                exchange.check_id = self._current.id
                self._current.exchanges.append(len(self.exchanges))
            self.exchanges.append(exchange)
            if not self.contract.is_crs:
                return
            reservation_id = exchange.get("reservation_id")
            if exchange.method == "POST" and exchange.status == 201 and reservation_id:
                self.bookings.setdefault(reservation_id, "main")
            if exchange.method == "DELETE" and exchange.status in (200, 204):
                self.bookings.pop(exchange.path.rsplit("/", 1)[-1], None)

    @contextmanager
    def check(self, category: str, name: str, why: str = "", owasp: str = ""):
        check = Check(f"{slug(category)}.{slug(name)}", name, category, why, owasp=owasp)
        self._current = check
        try:
            yield check
        except (Skip, NotSaved) as reason:
            check.status, check.note = "skip", str(reason)
        except SignInError as error:
            check.status, check.problems = "error", [str(error)]
        except Exception as error:  # noqa: BLE001 - one broken check must not hide the rest
            # An answer in an unexpected shape is the API's failure. If the
            # check had already found a problem, that problem explains it.
            if check.status != "fail":
                check.status = "error"
                check.problems.append(f"the check couldn't finish: {type(error).__name__}: {error}")
        finally:
            self._current = None
            if check.status == "fail" and name in self.target.accepted:
                check.status, check.note = "skip", f"accepted: {self.target.accepted[name]}"
                check.problems, check.evidence = [], []
            check.problems = [self.client.hide(p) for p in check.problems]
            self.checks.append(check)
            mark = {"pass": "PASS", "fail": "FAIL", "skip": "skip", "error": "ERR "}[check.status]
            self.log(f"  {mark}  {name}" + (f"  ({check.note})" if check.note else ""))
            for problem in check.problems[:3]:
                self.log(f"        {problem}")

    # -- booking helpers --------------------------------------------------

    def need_writes(self) -> None:
        if not self.target.allow_writes:
            raise Skip("allow_writes is off for this target")

    def need_load(self) -> None:
        self.need_writes()
        if not self.target.allow_load:
            raise Skip("allow_load is off for this target")

    def address(self, op, change: dict | None = None) -> tuple[str, dict, list[str]]:
        """A path and query for an endpoint, and any parameters nobody gave a value for."""
        known, unknown = self.target.params | (change or {}), []
        path, query = op.path, {}
        for parameter in op.parameters:
            name, schema = parameter["name"], parameter.get("schema", {})
            options = [known.get(name), parameter.get("example"), schema.get("example"), schema.get("default"), *schema.get("enum", [])[:1]]
            value = next((v for v in options if v is not None), None)
            if value is None and (parameter.get("required") or parameter["in"] == "path"):
                unknown.append(name)
                value = {"integer": 0, "number": 0}.get(schema.get("type"), "does-not-exist")
            if parameter["in"] == "path":
                path = path.replace("{" + name + "}", quote(str(value), safe=""))
            elif value is not None:
                query[name] = value
        return path, query, unknown

    # -- bodies and records, for any API ----------------------------------

    def body_for(self, op) -> dict:
        """A valid body, from the target file or the contract."""
        if self.contract.is_crs and op.name == "POST /reservations":
            return self.booking(offset=8)
        body = self.target.examples.get(op.name) or op.example
        if body is None and op.files and set((op.request_schema or {}).get("required", [])) <= set(op.files):
            body = {}  # only a file is needed, and we can make one
        if not isinstance(body, dict):
            raise Skip(f'add a valid body under examples, "{op.name}", in the target file to test this')
        return fill(body, {})

    def file_for(self, op, field_name: str, body: dict) -> tuple[str, bytes, str]:
        """The file named in the target file, or a small sample of an allowed type."""
        chosen = body.get(field_name or "file")
        if chosen:
            path = self.target.find(str(chosen))
            if not path.is_file():
                raise ConfigError(f"the file for {op.name} was not found: {path}")
            return samples.from_disk(path)
        made = samples.sample(op.files[field_name])
        if made is None:
            raise Skip(f'name a file under examples, "{op.name}", because no sample of {", ".join(op.files[field_name])} can be made')
        return made

    def send_body(self, op, body: dict, *, files: dict | None = None, change: dict | None = None, **options) -> Exchange:
        """Send a body the way the endpoint expects it: JSON, a form, or files.

        `files` replaces the usual files. None as a file leaves it out.
        """
        path, query, unknown = self.address(op, change)
        if unknown:
            raise Skip(f"set params.{unknown[0]} in the target file to test this")
        if op.body_kind in ("multipart", "file"):
            chosen = {name: (files or {}).get(name, "usual") for name in op.files}
            chosen = {name: self.file_for(op, name, body) if f == "usual" else f for name, f in chosen.items()}
        if op.body_kind == "multipart":
            fields = {k: v for k, v in body.items() if k not in op.files}
            r = self.client.send(op.method, path, params=query, form=fields, files=[(n, f) for n, f in chosen.items() if f], **options)
        elif op.body_kind == "file":
            name, content, kind = chosen[""] or ("", b"", op.body_type)
            options["headers"] = {"Content-Type": kind if "*" in op.body_type else op.body_type} | (options.get("headers") or {})
            r = self.client.send(op.method, path, params=query, raw=content, **options)
        elif op.body_kind == "form":
            r = self.client.send(op.method, path, params=query, form=body, **options)
        else:
            r = self.client.send(op.method, path, params=query, json_body=body, **options)
        self.remember(op, r, options.get("auth", "main"))
        return r

    def item_path(self, op, r: Exchange) -> str | None:
        """Where the record that `op` just made lives, if the contract has an address for it."""
        body = r.json if isinstance(r.json, dict) else {}
        for item in self.contract.operations:
            if not re.fullmatch(re.escape(op.path.rstrip("/")) + r"/\{([^/]+)\}", item.path):
                continue
            name = item.path.rsplit("{", 1)[1][:-1]
            key = next((k for k in (name, "id", name.rsplit("_", 1)[-1], "uuid") if isinstance(body.get(k), (str, int))), None)
            if key is not None:
                return urlparse_path(r) + "/" + quote(str(body[key]), safe="")
        return None

    def remember(self, op, r: Exchange, auth) -> None:
        """Note a record these checks made, so it can be removed afterwards.

        Only a 201 counts. A 200 might be a record that was already there.
        """
        if op.method == "POST" and r.status == 201 and not self.contract.is_crs:
            path = self.item_path(op, r)
            if path and self.contract.operation_for("DELETE", path):
                self.records[path] = auth if auth == "other" else "main"

    def stay(self, offset: int = 0, nights: int = 3) -> tuple[str, str]:
        """Dates in the future, so they stay valid whenever this runs."""
        first = date.today() + timedelta(days=self.target.data.start_in_days + offset)
        return first.isoformat(), (first + timedelta(days=nights)).isoformat()

    def booking(self, offset: int = 0, nights: int = 3, **changes) -> dict:
        checkin, checkout = self.stay(offset, nights)
        data = self.target.data
        return {
            "property_id": data.property_id,
            "rate_id": data.rate_id,
            "room_type": data.room_type,
            "checkin": checkin,
            "checkout": checkout,
            "guest_name": "Amara Okafor",
            "guest_email": "amara.okafor@example.com",
            "guests": 2,
        } | changes

    def book(self, **changes) -> Exchange:
        exchange = self.client.send("POST", "/reservations", json_body=self.booking(**changes))
        if exchange.status != 201 or not exchange.get("reservation_id"):
            raise RuntimeError(f"a normal booking was needed first, but {exchange.summary}")
        return exchange

    def clean_up(self) -> None:
        """Cancel whatever the checks left open, and report what won't cancel."""
        for reservation_id in list(self.bookings):
            self.client.send("DELETE", f"/reservations/{reservation_id}")
        for path, whose in list(self.records.items()):
            r = self.client.send("DELETE", path, auth=whose)
            if r.status and (200 <= r.status < 300 or r.status in (404, 410)):
                del self.records[path]
        self.left_behind = list(self.bookings) + list(self.records)

    # -- results ----------------------------------------------------------

    def count(self, status: str) -> int:
        return sum(c.status == status for c in self.checks)

    @property
    def failures(self) -> list[Check]:
        return [c for c in self.checks if c.status in ("fail", "error")]

    @property
    def verdict(self) -> str:
        if self.planted:
            return "TEST RUN"
        if self.failures:
            return "FAIL"
        return "PASS" if self.count("pass") else "NOT TESTED"

    @property
    def pass_rate(self) -> float:
        ran = self.count("pass") + len(self.failures)
        return 100 * self.count("pass") / ran if ran else 0.0

    def match_known_defects(self) -> tuple[list[Check], list[str]]:
        """Compare failures with the defects a target is known to have.

        Returns the failures nobody predicted, and the defects nothing caught.
        """
        caught = set()
        for check in self.failures:
            check.defects = [d for d, info in self.target.known_defects.items() if check.id in info["checks"]]
            caught.update(check.defects)
        surprises = [c for c in self.failures if not c.defects]
        return surprises, [d for d in self.target.known_defects if d not in caught]
