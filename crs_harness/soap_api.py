"""A WSDL as a contract: which operations exist, and exactly what each may send back."""
from __future__ import annotations

import copy
import hashlib
import logging
import os
import tempfile
import weakref
from pathlib import Path
from shutil import rmtree
from urllib.parse import urljoin, urlparse

import requests
import zeep
from lxml import etree
from zeep.wsse.username import UsernameToken

from . import xmltools
from .contract import ContractError

XSD = "{http://www.w3.org/2001/XMLSchema}"
SOAP_FAULT = {"1.1": ("faultcode", "faultstring"), "1.2": ("Code", "Reason")}
logging.getLogger("zeep").setLevel(logging.CRITICAL)


class Operation:
    def __init__(self, name: str, binding_operation, reads: bool, public: bool):
        self.name, self.binding, self.reads, self.public = name, binding_operation, reads, public
        self.method, self.path = "POST", name
        self.action = binding_operation.soapaction or ""
        self.answer = getattr(getattr(binding_operation.output, "body", None), "qname", None)
        self.responses = {"answer": {}, "fault": {}}


class SoapContract:
    kind, is_crs = "soap", False

    def __init__(self, source, *, port="", endpoint="", headers=None, timeout=20.0, reads=(), public=()):
        self.source, self.settings = source, dict(port=port, endpoint=endpoint, headers=headers, timeout=timeout, reads=reads, public=public)
        session = requests.Session()
        session.headers.update(headers or {})
        transport = zeep.Transport(session=session, timeout=timeout, operation_timeout=timeout)
        try:
            self.client = zeep.Client(str(source), transport=transport)
            service, chosen = self._pick(port)
            self.proxy = self.client.bind(service, chosen.name)
        except ContractError:
            raise
        except Exception as error:  # noqa: BLE001 - zeep raises many kinds
            raise ContractError(f"couldn't use the WSDL {source}: {str(error).splitlines()[0] if str(error) else type(error).__name__}") from None
        self.version_12 = type(chosen.binding).__name__ == "Soap12Binding"
        self.endpoint = endpoint or urlparse(chosen.binding_options.get("address", "")).path or "/"
        found = chosen.binding._operations
        if unknown := (set(reads) | set(public)) - set(found):
            raise ContractError(f"not in the WSDL: {', '.join(sorted(unknown))}. It has: {', '.join(found)}")
        self.operations = [Operation(n, op, n in reads, n in public) for n, op in found.items()]
        folder = Path(tempfile.mkdtemp(prefix="crs-harness-"))
        self._tidy = weakref.finalize(self, rmtree, folder, True)
        self.schema = self._read_schemas(folder, session, timeout)
        self.title, self.version = f"the {service} WSDL", hashlib.sha256(etree.tostring(self._wsdl)).hexdigest()[:8]
        self.seen: dict[str, dict[str, int]] = {op.name: {} for op in self.operations}
        self.unchecked: set[str] = set() if self.schema is not None else {"every answer, because the WSDL has no usable schema"}
        self.extra_fields: dict[str, set[str]] = {}

    def fresh(self):
        return SoapContract(self.source, **self.settings)

    def _pick(self, wanted: str):
        ports = [(name, port) for name, service in self.client.wsdl.services.items() for port in service.ports.values() if "Soap" in type(port.binding).__name__]
        for name, port in ports:
            if wanted in ("", port.name):
                return name, port
        raise ContractError(f"no SOAP port {wanted}. The WSDL has: {', '.join(p.name for _, p in ports) or 'none'}")

    # -- schemas -----------------------------------------------------------

    def _read_schemas(self, folder: Path, session, timeout: float):
        """Copy every schema the WSDL uses into a folder, so answers can be checked strictly."""
        saved: dict[str, str] = {}

        def fetch(address: str) -> bytes:
            if address.startswith(("http://", "https://")):
                response = session.get(address, timeout=timeout)
                response.raise_for_status()
                return response.content
            return Path(address).read_bytes()

        def join(base: str, place: str) -> str:
            return urljoin(base, place) if base.startswith("http") or place.startswith("http") else str((Path(base).parent / place).resolve())

        def save(schema, base: str, label: str) -> str:
            file = f"s{len(saved)}.xsd"
            saved[label] = file
            for link in [*schema.findall(XSD + "import"), *schema.findall(XSD + "include")]:
                place = link.get("schemaLocation")
                if place:
                    address = join(base, place)
                    if address not in saved:
                        inner = xmltools.parse(fetch(address))
                        if inner is None:
                            raise ValueError(address)
                        save(inner, address, address)
                    link.set("schemaLocation", saved[address])
                elif link.get("namespace") in embedded:
                    link.set("schemaLocation", embedded[link.get("namespace")])
            (folder / file).write_bytes(etree.tostring(schema))
            return file

        source = str(self.source)
        self._wsdl = xmltools.parse(fetch(source))
        inside = [s for types in self._wsdl.iter("{http://schemas.xmlsoap.org/wsdl/}types") for s in types.findall(XSD + "schema")]
        # Schemas in one WSDL refer to each other by namespace alone.
        embedded = {s.get("targetNamespace"): f"e{i}.xsd" for i, s in enumerate(inside)}
        try:
            for i, schema in enumerate(inside):
                name = save(etree.fromstring(etree.tostring(schema)), source, f"embedded {i}")
                (folder / name).rename(folder / f"e{i}.xsd")
            links = "".join(f'<xs:import namespace="{n}" schemaLocation="{f}"/>' if n else f'<xs:include schemaLocation="{f}"/>' for n, f in embedded.items())
            (folder / "all.xsd").write_text(f'<xs:schema xmlns:xs="{XSD[1:-1]}">{links}</xs:schema>')
            return etree.XMLSchema(etree.parse(str(folder / "all.xsd"))) if inside else None
        except (OSError, ValueError, requests.RequestException, etree.LxmlError):
            return None

    def faults_with(self, element) -> list[str]:
        """What the schema has to say about one message."""
        if self.schema is None:
            return []
        alone = etree.fromstring(etree.tostring(element))
        if self.schema.validate(alone):
            return []
        found = []
        for error in self.schema.error_log:
            if "No matching global declaration" in error.message:
                self.unchecked.add(xmltools.name(alone))  # rpc style: the wrapper isn't in the schema
                return []
            text = error.message.replace("Element ", "", 1)
            while "{" in text and "}" in text[text.index("{") :]:
                start = text.index("{")
                text = text[:start] + text[text.index("}", start) + 1 :]
            found.append(text[:200])
        return list(dict.fromkeys(found))

    # -- messages ----------------------------------------------------------

    def message(self, op: Operation, values: dict, credentials=None):
        """The envelope for one request."""
        envelope = self.client.create_message(self.proxy, op.name, **values)
        if credentials is not None:
            auth = credentials.auth
            headers: dict = {}
            token = UsernameToken(os.environ[auth.username_env], os.environ[auth.password_env], use_digest=auth.digest)
            envelope, _ = token.apply(envelope, headers)
        return envelope

    def headers(self, op: Operation) -> dict:
        if self.version_12:
            return {"Content-Type": f'application/soap+xml; charset=utf-8; action="{op.action}"', "Accept": "application/soap+xml, text/xml"}
        return {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f'"{op.action}"', "Accept": "text/xml"}

    def broken(self, envelope) -> list[tuple[str, bytes]]:
        """Copies of a valid message that each break one rule in the schema."""
        found = []
        if self.schema is None:
            return found
        content = xmltools.soap_content(envelope)
        places = [e for e in content.iter() if isinstance(e.tag, str) and e is not content]
        for number, original in enumerate(places):
            name = xmltools.name(original)
            for label in ("missing", "empty", "nonsense"):
                draft = copy.deepcopy(envelope)
                body = xmltools.soap_content(draft)
                here = [e for e in body.iter() if isinstance(e.tag, str) and e is not body][number]
                if label == "missing":
                    here.getparent().remove(here)
                elif len(here):
                    continue
                else:
                    here.text = "" if label == "empty" else "not-a-real-value"
                if self.faults_with(body):
                    found.append((f"{name} was {label}", etree.tostring(draft)))
        return found

    def operation_for(self, method: str, path: str):
        return None

    def operation_of(self, exchange):
        return next((op for op in self.operations if op.name == exchange.operation), None)

    @staticmethod
    def refused(exchange) -> bool:
        if exchange.status and 400 <= exchange.status < 500:
            return True
        return xmltools.is_fault(xmltools.soap_content(xmltools.parse(exchange.response_body)))

    def check(self, exchange) -> list[str]:
        operation = self.operation_of(exchange)
        if operation is None or exchange.status is None:
            return []
        counts = self.seen[operation.name]
        content = xmltools.soap_content(xmltools.parse(exchange.response_body))
        if content is None:
            counts["neither"] = counts.get("neither", 0) + 1
            if exchange.status in (400, 401, 403, 413, 415, 429):
                return []  # turned away before it reached the service
            return [f"status {exchange.status} should hold a SOAP message"]
        if xmltools.is_fault(content):
            counts["fault"] = counts.get("fault", 0) + 1
            version = xmltools.SOAP_NAMESPACES[etree.QName(content).namespace]
            present = {xmltools.name(c) for c in xmltools.children(content)}
            return [f"a fault should include {part}" for part in SOAP_FAULT[version] if part not in present]
        counts["answer"] = counts.get("answer", 0) + 1
        if operation.answer is not None and etree.QName(content).text != operation.answer.text:
            return [f"the answer should be {operation.answer.localname}, not {xmltools.name(content)}"]
        return self.faults_with(content)
