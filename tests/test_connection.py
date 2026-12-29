"""The encryption check, against small servers that are safe or not."""
import shutil
import socket
import ssl
import subprocess
import threading
import warnings
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from crs_harness.config import ROOT, Target
from crs_harness.contract import Contract
from crs_harness.run import Run
from crs_harness.suites.hardening import connection

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="needs the openssl command")


@contextmanager
def server(folder, days: int, old: bool):
    key, page = str(folder / "key.pem"), str(folder / "page.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", page, "-days", str(days), "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)  # fmt: skip
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(page, key)
    if old:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            context.minimum_version = ssl.TLSVersion.TLSv1
        context.set_ciphers("ALL:@SECLEVEL=0")
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                visitor, _ = listener.accept()
            except OSError:
                return
            try:
                context.wrap_socket(visitor, server_side=True).close()
            except OSError:
                visitor.close()

    threading.Thread(target=serve, daemon=True).start()
    yield SimpleNamespace(port=listener.getsockname()[1], page=page)
    listener.close()


@pytest.mark.parametrize("days, old, problem", [(90, False, None), (90, True, "TLS 1.0 or 1.1"), (5, False, "runs out in")])
def test_encryption(tmp_path, monkeypatch, days, old, problem):
    with server(tmp_path, days, old) as s:
        monkeypatch.setenv("SSL_CERT_FILE", s.page)
        run = Run(Target("x", base_url=f"https://localhost:{s.port}"), Contract(ROOT / "spec/crs-openapi.yaml"), log=lambda *_: None)
        connection(run)
    found = run.checks[0]
    if problem is None:
        assert (found.status, found.problems) == ("pass", [])
    else:
        assert found.status == "fail" and len(found.problems) == 1 and problem in found.problems[0]
