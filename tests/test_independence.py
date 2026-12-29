"""This project is built on public standards alone, and never contacts a real system by itself."""
import re
import subprocess

from crs_harness.config import ROOT

# Reserved for examples (RFC 2606 and 6761), or only on this computer
MADE_UP = re.compile(r"(^|\.)(example|invalid|test|localhost)$|(^|\.)example\.(com|org|net)$|^(127\.0\.0\.1|\[?::1\]?)$")
PUBLIC = {
    "github.com", "pakshalshah.com", "www.npmjs.com",  # links for readers
    "schema.getpostman.com", "schemas.xmlsoap.org", "www.w3.org", "docs.oasis-open.org",  # names the standards use
    "owasp.org", "www.openapis.org", "spec.openapis.org", "graphql.org", "www.rfc-editor.org",
}  # fmt: skip


def test_every_address_is_made_up_or_a_public_standard():
    listed = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True).stdout.split("\n")
    strangers = set()
    for name in filter(None, listed):
        path = ROOT / name
        if not path.is_file():
            continue
        for host in re.findall(r"https?://(\[::1\]|[A-Za-z0-9.-]+)", path.read_text(encoding="utf-8", errors="ignore")):
            host = host.rstrip(".").lower()
            if not MADE_UP.search(host) and host not in PUBLIC:
                strangers.add(f"{name}: {host}")
    assert not strangers, "use an address ending in .example instead"
