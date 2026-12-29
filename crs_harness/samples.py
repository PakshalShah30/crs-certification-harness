"""Small, valid files to upload when nobody supplied one, and files that aren't what they claim."""
from __future__ import annotations

import base64
import io
import mimetypes
import struct
import zipfile
import zlib


def png() -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    rows = b"".join(b"\0" + b"\x1f\x2a\x44" * 16 for _ in range(16))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def pdf() -> bytes:
    parts = [
        b"<</Type/Catalog/Pages 2 0 R>>",
        b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>",
    ]
    out, places = b"%PDF-1.4\n", []
    for number, part in enumerate(parts, 1):
        places.append(len(out))
        out += b"%d 0 obj" % number + part + b"endobj\n"
    table = b"xref\n0 4\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % p for p in places)
    return out + table + b"trailer<</Size 4/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % len(out)


def archive() -> bytes:
    held = io.BytesIO()
    with zipfile.ZipFile(held, "w") as file:
        file.writestr("sample.txt", "A sample file from the certification harness.\n")
    return held.getvalue()


JPEG = base64.b64decode("/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDACgcHiMeGSgjISMtKygwPGRBPDc3PHtYXUlkkYCZlo+AjIqgtObDoKrarYqMyP/L2u71////m8H////6/+b9//j/wAALCAAIAAgBAREA/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/9oACAEBAAA/AK9f/9k=")
MAKERS = {
    "image/png": lambda: ("sample.png", png()),
    "image/jpeg": lambda: ("sample.jpg", JPEG),
    "application/pdf": lambda: ("sample.pdf", pdf()),
    "application/zip": lambda: ("sample.zip", archive()),
    "text/csv": lambda: ("sample.csv", b"name,quantity\nTea,2\nMug,1\n"),
    "application/json": lambda: ("sample.json", b'{"sample": true}\n'),
    "application/xml": lambda: ("sample.xml", b"<sample>1</sample>\n"),
    "text/plain": lambda: ("sample.txt", b"A sample file from the certification harness.\n"),
}


def sample(allowed: list[str]) -> tuple[str, bytes, str] | None:
    """A file of a type the contract allows. Any type will do if it doesn't say."""
    if not allowed or "*/*" in allowed or "application/octet-stream" in allowed:
        return (*MAKERS["text/plain"](), "text/plain")
    for wanted in allowed:
        for kind, make in MAKERS.items():
            if wanted == kind or (wanted.endswith("/*") and kind.startswith(wanted[:-1])):
                return (*make(), kind)
    return None


def from_disk(path) -> tuple[str, bytes, str]:
    return path.name, path.read_bytes(), mimetypes.guess_type(path.name)[0] or "application/octet-stream"
