"""Target profiles: which API to certify, how to sign in, and what is allowed.

Secrets never go in a profile. A profile names the environment variables that
hold them, so profiles are safe to commit. Mistakes such as an unknown key or a
missing variable stop the run before the first request is sent.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, fields
from pathlib import Path
from urllib.parse import urlparse

import yaml

PACKAGE = Path(__file__).resolve().parent
# The spec, collection and starter files sit beside the code in a checkout, and
# inside the package once it has been installed.
ROOT = PACKAGE.parent if (PACKAGE.parent / "spec").is_dir() else PACKAGE / "builtin"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ConfigError(Exception):
    """The profile can't be used. The message says what to change."""


# What a signature can cover
SIGNABLE = ("key", "method", "path", "query", "path_and_query", "timestamp", "nonce", "body", "body_hash", "signature")
CHOICES = {
    "login_as": ("json", "form"), "keep": ("token", "cookie"), "secret_is": ("text", "base64"), "algorithm": ("sha256", "sha512"),
    "encoding": ("hex", "base64"), "timestamp": ("seconds", "milliseconds", "iso"),
}  # fmt: skip


@dataclass
class Auth:
    type: str = "none"  # one of NEEDS
    header: str = "X-API-Key"
    key_env: str = ""
    token_env: str = ""
    token_url: str = ""
    client_id_env: str = ""
    client_secret_env: str = ""
    scope: str = ""
    send_as: str = "body"  # body | basic
    username_env: str = ""
    password_env: str = ""
    digest: bool = True  # wsse: send a digest of the password, not the password
    # For the kinds that need a person
    authorize_url: str = ""
    device_url: str = ""
    redirect_url: str = "http://localhost:8765/callback"
    account: str = ""  # any name, to keep two people's sign-ins apart
    # With any type
    headers_env: dict = field(default_factory=dict)  # more headers to send, and the variables that hold them
    client_cert: str = ""  # a PEM file, for services that ask who is connecting
    client_key: str = ""  # its key, if that is a separate file
    # api_key
    query: str = ""  # send the key in the address, under this name, and not in a header
    # login, and anything else that ends in a token
    login_url: str = ""
    login_as: str = "json"  # json | form
    login_body: dict = field(default_factory=lambda: {"username": "{{username}}", "password": "{{password}}"})
    token_path: str = ""  # where the token is in the answer, such as data.token
    keep: str = "token"  # token | cookie
    token_header: str = "Authorization"
    token_prefix: str = "Bearer"
    # signed and aws
    secret_env: str = ""
    secret_is: str = "text"  # text | base64
    message: str = ""  # what gets signed, such as "{{method}}\n{{path}}\n{{timestamp}}\n{{body}}"
    sign_headers: dict = field(default_factory=dict)  # the headers that carry the signature
    algorithm: str = "sha256"  # sha256 | sha512
    encoding: str = "hex"  # hex | base64
    timestamp: str = "seconds"  # seconds | milliseconds | iso
    region: str = ""
    service: str = "execute-api"
    session_token_env: str = ""

    NEEDS = {
        "none": [],
        "api_key": ["key_env"],
        "bearer": ["token_env"],
        "oauth2": ["token_url", "client_id_env", "client_secret_env"],
        "basic": ["username_env", "password_env"],
        "wsse": ["username_env", "password_env"],
        "browser": ["authorize_url", "token_url", "client_id_env"],
        "device": ["device_url", "token_url", "client_id_env"],
        "login": ["login_url", "username_env", "password_env"],
        "signed": ["key_env", "secret_env", "message", "sign_headers"],
        "aws": ["key_env", "secret_env", "region"],
        "certificate": ["client_cert"],
    }

    def problems(self, label: str) -> list[str]:
        if self.type not in self.NEEDS:
            return [f"{label}.type must be one of: {', '.join(self.NEEDS)}"]
        found = [f"{label}.{key} is required for {self.type}" for key in self.NEEDS[self.type] if not getattr(self, key)]
        for key in self.NEEDS[self.type]:
            name = getattr(self, key)
            if key.endswith("_env") and name and not os.environ.get(name):
                found.append(f"environment variable {name} is not set ({label}.{key})")
        if self.type in ("browser", "device") and self.client_secret_env and not os.environ.get(self.client_secret_env):
            found.append(f"environment variable {self.client_secret_env} is not set ({label}.client_secret_env)")
        if self.send_as not in ("body", "basic"):
            found.append(f"{label}.send_as must be body or basic")
        for name in [*self.headers_env.values(), self.session_token_env]:
            if name and not os.environ.get(str(name)):
                found.append(f"environment variable {name} is not set ({label})")
        if self.type == "none" and (self.headers_env or self.client_cert):
            found.append(f"{label}.type is none, but it has {'headers_env' if self.headers_env else 'client_cert'}. Use api_key or certificate")
        for key, allowed in CHOICES.items():
            if getattr(self, key) not in allowed:
                found.append(f"{label}.{key} must be {' or '.join(allowed)}")
        if self.type == "signed":
            used = " ".join(map(str, self.sign_headers.values()))
            if "{{signature}}" not in used:
                found.append(f"{label}.sign_headers must have a header that holds {{{{signature}}}}")
            for word in re.findall(r"\{\{\s*(.*?)\s*\}\}", self.message + used):
                if word not in SIGNABLE:
                    found.append(f"{label} doesn't know {{{{{word}}}}}. It can use: {', '.join(SIGNABLE)}")
        for key in ("client_cert", "client_key"):
            path = getattr(self, key)
            if path and not Path(path).is_file():
                found.append(f"{label}.{key} file not found: {path}")
            elif path and "ENCRYPTED" in Path(path).read_text(encoding="utf-8", errors="ignore"):
                found.append(f"{label}.{key} is locked with a password, which isn't supported. Use an unlocked copy, and delete it afterwards")
            elif path and "-----BEGIN" not in Path(path).read_text(encoding="utf-8", errors="ignore"):
                found.append(f"{label}.{key} must be a PEM file. A .pfx or .p12 file has to be converted first")
        for key in ("token_url", "authorize_url", "device_url", "login_url"):
            url = urlparse(getattr(self, key))
            if url.scheme and url.scheme != "https" and url.hostname not in LOCAL_HOSTS:
                found.append(f"{label}.{key} must use https")
        back = urlparse(self.redirect_url)
        if back.scheme != "http" or back.hostname not in LOCAL_HOSTS:
            found.append(f"{label}.redirect_url must be on this computer, such as http://localhost:8765/callback")
        return found


@dataclass
class Retry:
    attempts: int = 4
    base_delay: float = 0.25
    max_delay: float = 10.0


@dataclass
class Data:
    """Records that exist in the target system and are safe to book."""

    property_id: str = ""
    rate_id: str = ""
    room_type: str = ""
    start_in_days: int = 60
    unknown_property_id: str = "HTL-DOES-NOT-EXIST"
    unknown_reservation_id: str = "RES-DOES-NOT-EXIST"


@dataclass
class LastRoom:
    """A room type with very few units, used to look for double-bookings."""

    property_id: str
    rate_id: str
    room_type: str
    units: int = 1


@dataclass
class Fuzz:
    seed: int = 20260101
    samples: int = 25
    max_rates: int = 12


@dataclass
class RateLimit:
    """How many requests at once should be enough to get told to slow down."""

    burst: int


@dataclass
class Mock:
    """Settings for the bundled API. Only used when the harness starts it."""

    defects: str = "all"
    rate_limit: int = 60
    flaky_every: int = 0


@dataclass
class Target:
    name: str
    base_url: str = ""
    environment: str = "staging"
    spec: str = ""  # a file beside the target file, or an address; the CRS contract if empty
    kind: str = ""  # rest, graphql or soap; worked out from the spec if empty
    endpoint: str = ""  # graphql and soap: where requests go, if not the usual place
    port: str = ""  # soap: which port of the WSDL to use, if it has several
    reads: list = field(default_factory=list)  # soap: operations that only read
    public: list = field(default_factory=list)  # operations that need no sign-in, where the contract doesn't say
    admin_only: list = field(default_factory=list)  # endpoints the second account must not be able to use
    shared: list = field(default_factory=list)  # records every account may see, such as /categories
    accepted: dict = field(default_factory=dict)  # checks you accept the result of, and why
    upload_limit_mb: float | None = None
    ca_file: str = ""  # a PEM file, if a private authority issued the system's certificate
    health_path: str = "/health"
    checks: str = ""  # a file with your own checks
    certificate: str = ""  # your own certificate template
    title: str = "API certification report"
    prepared_by: str = ""
    params: dict = field(default_factory=dict)  # values for path and query parameters
    examples: dict = field(default_factory=dict)  # a valid body for each "POST /path"
    undocumented_ok: list = field(default_factory=list)  # statuses the contract may leave out
    allow_writes: bool = False
    allow_load: bool = False
    timeout: float = 10.0
    max_requests_per_second: float = 10.0
    auth: Auth = field(default_factory=Auth)
    second_partner: Auth | None = None
    expired_token_env: str = ""
    retry: Retry = field(default_factory=Retry)
    data: Data = field(default_factory=Data)
    last_room: LastRoom | None = None
    rate_limit: RateLimit | None = None
    fuzz: Fuzz = field(default_factory=Fuzz)
    mock: Mock | None = None
    known_defects: dict = field(default_factory=dict)
    folder: Path = ROOT  # where the target file is; other files are found from here

    @property
    def slug(self) -> str:
        return "-".join("".join(c if c.isalnum() else " " for c in self.name.lower()).split())

    @property
    def is_local(self) -> bool:
        return urlparse(self.base_url).hostname in LOCAL_HOSTS

    def find(self, name: str) -> Path:
        return self.folder / Path(name).expanduser()

    @property
    def spec_source(self) -> str | Path:
        if not self.spec:
            return ROOT / "spec" / "crs-openapi.yaml"
        if self.spec == "introspection":
            return self.spec
        return self.spec if self.spec.startswith(("https://", "http://")) else self.find(self.spec)

    def problems(self) -> list[str]:
        found = []
        url = urlparse(self.base_url)
        if not self.mock:
            if url.scheme not in ("http", "https") or not url.hostname:
                found.append("base_url must be a full address, such as https://staging.partner.example/crs/v1")
            elif url.scheme == "http" and not self.is_local:
                found.append("base_url must use https, because credentials are sent with every request")
        if self.environment.lower() in ("production", "prod", "live"):
            found.append("this harness creates and cancels bookings, so it won't run against production")
        for label, source in (("spec", self.spec_source), ("checks", self.checks), ("certificate", self.certificate), ("ca_file", self.ca_file)):
            if source and str(source) != "introspection" and not str(source).startswith("http") and not self.find(str(source)).is_file():
                found.append(f"{label} file not found: {self.find(str(source))}")
        if self.kind not in ("", "rest", "graphql", "soap"):
            found.append("kind must be rest, graphql or soap")
        if not all(isinstance(reason, str) and reason for reason in self.accepted.values()):
            found.append("every check under accepted needs a reason")
        found += self.auth.problems("auth")
        if self.second_partner:
            found += self.second_partner.problems("second_partner")
        if self.expired_token_env and not os.environ.get(self.expired_token_env):
            found.append(f"environment variable {self.expired_token_env} is not set (expired_token_env)")
        return found


SECTIONS = {
    "auth": Auth, "second_partner": Auth, "retry": Retry, "data": Data, "last_room": LastRoom,
    "rate_limit": RateLimit, "fuzz": Fuzz, "mock": Mock,
}  # fmt: skip


def _build(cls, values, label: str):
    if not isinstance(values, dict):
        raise ConfigError(f"{label} should be a group of settings, not {values!r}")
    known = {f.name for f in fields(cls) if f.name != "folder"}
    unknown = sorted(set(values) - known - {"folder"})
    if unknown:
        raise ConfigError(f"unknown setting in {label}: {', '.join(unknown)}. Known settings: {', '.join(sorted(known))}")
    try:
        return cls(**values)
    except TypeError as error:
        raise ConfigError(f"{label}: {str(error).split('__init__() ')[-1]}") from None


def load_target(path: str | Path) -> Target:
    path = Path(path)
    if not path.is_file():
        raise ConfigError(f"no such target file: {path}")
    try:
        raw = yaml.safe_load(path.read_text())
    except yaml.YAMLError as error:
        raise ConfigError(f"{path} is not valid YAML: {error}") from None
    if not isinstance(raw, dict):
        raise ConfigError(f"{path} is empty or not a group of settings")
    for name, cls in SECTIONS.items():
        if raw.get(name) is not None:
            raw[name] = _build(cls, raw[name], name)
            for key in ("client_cert", "client_key") if cls is Auth else ():
                if getattr(raw[name], key):
                    setattr(raw[name], key, str(path.resolve().parent / Path(getattr(raw[name], key)).expanduser()))
        else:
            raw.pop(name, None)
    if "folder" in raw:
        raise ConfigError(f"unknown setting in {path}: folder")
    return _build(Target, raw | {"folder": path.resolve().parent}, str(path))
