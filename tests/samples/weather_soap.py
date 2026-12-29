"""A weather service over SOAP. FLAWS switches on one mistake at a time."""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
from xml.sax.saxutils import escape

from fastapi import FastAPI, Request, Response
from lxml import etree

from crs_harness.soap_api import SoapContract

FLAWS = set(os.environ.get("FLAWS", "").split(","))
RULES = SoapContract(Path(__file__).parent / "weather.wsdl").schema
SOAP = "{http://schemas.xmlsoap.org/soap/envelope/}"
SECURITY = "{http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd}"
UTILITY = "{http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd}"
app = FastAPI()


def reply(inside: str, status: int = 200) -> Response:
    text = f'<s:Envelope xmlns:s="{SOAP[1:-1]}"><s:Body>{inside}</s:Body></s:Envelope>'
    return Response(text, status, media_type="text/xml")


def fault(reason: str, status: int = 500) -> Response:
    code = "" if "thin-fault" in FLAWS else "<faultcode>s:Client</faultcode>"
    return reply(f"<s:Fault>{code}<faultstring>{escape(reason)}</faultstring></s:Fault>", status)


def signed_in(root) -> bool:
    def text(space, name):
        return root.findtext(f".//{space}{name}") or ""

    digest = hashlib.sha1(base64.b64decode(text(SECURITY, "Nonce")) + text(UTILITY, "Created").encode() + b"weather-pass").digest()
    return text(SECURITY, "Username") == "ada" and text(SECURITY, "Password") == base64.b64encode(digest).decode()


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/ws/weather")
async def weather(request: Request):
    raw = await request.body()
    careless = "entities" in FLAWS
    try:
        root = etree.fromstring(raw, etree.XMLParser(resolve_entities=careless, no_network=True))
    except (etree.XMLSyntaxError, ValueError):
        return Response("Traceback (most recent call last):", 500) if "crash" in FLAWS else fault("That isn't XML")
    if root.getroottree().docinfo.internalDTD is not None and not careless:
        return fault("Definitions aren't allowed")
    body = root.find(f"{SOAP}Body")
    if body is None or not len(body):
        return fault("That isn't a SOAP message")
    if not signed_in(root) and "no-sign-in" not in FLAWS:
        return fault("Sign in first")
    message = etree.fromstring(etree.tostring(body[0]))
    if "no-rules" not in FLAWS and not RULES.validate(message):
        return fault("That message doesn't follow the schema")
    if etree.QName(message).localname == "SaveReport":
        return reply('<r:SaveReportResponse xmlns:r="urn:weather"><r:saved>true</r:saved></r:SaveReportResponse>')
    city = escape(message.findtext("{urn:weather}city") or "")
    sky = "purple" if "wrong-sky" in FLAWS else "clear"
    return reply(f'<r:GetForecastResponse xmlns:r="urn:weather"><r:city>{city}</r:city><r:celsius>21.50</r:celsius><r:sky>{sky}</r:sky></r:GetForecastResponse>')
