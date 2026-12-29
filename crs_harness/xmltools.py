"""Reading XML from systems we don't control: no entities, no network, no DTDs."""
from __future__ import annotations

from lxml import etree

SOAP_NAMESPACES = {"http://schemas.xmlsoap.org/soap/envelope/": "1.1", "http://www.w3.org/2003/05/soap-envelope": "1.2"}
NIL = "{http://www.w3.org/2001/XMLSchema-instance}nil"


def parse(text: str | bytes):
    """The root element, or None if this isn't XML we're willing to read."""
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    try:
        root = etree.fromstring(text.encode() if isinstance(text, str) else text, parser)
    except (etree.XMLSyntaxError, ValueError):
        return None
    return None if root.getroottree().docinfo.internalDTD is not None else root


def name(element) -> str:
    return etree.QName(element).localname


def children(element) -> list:
    return [child for child in element if isinstance(child.tag, str)]


def soap_content(root):
    """What is inside the Body of a SOAP message, or None if this isn't one."""
    if root is None or etree.QName(root).namespace not in SOAP_NAMESPACES or name(root) != "Envelope":
        return None
    body = next((c for c in children(root) if name(c) == "Body"), None)
    return next(iter(children(body)), None) if body is not None else None


def is_fault(element) -> bool:
    return element is not None and name(element) == "Fault" and etree.QName(element).namespace in SOAP_NAMESPACES


def to_data(element):
    """Nested dictionaries. An element that repeats becomes a list."""
    inside = children(element)
    if not inside:
        return None if element.get(NIL) in ("true", "1") else (element.text or "")
    found: dict = {}
    for child in inside:
        key, value = name(child), to_data(child)
        if key in found:
            found[key] = [*found[key], value] if isinstance(found[key], list) else [found[key], value]
        else:
            found[key] = value
    return found


def as_data(text: str):
    root = parse(text)
    if root is None:
        return None
    content = soap_content(root)
    return to_data(root if content is None else content)
