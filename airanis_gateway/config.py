"""Configuration: gateway.toml (path in AIRANIS_GATEWAY_CONFIG), then environment variables, which win.

See gateway.example.toml for every key.
"""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .limits import Rule, checked

PROFILES = ("admin", "user", "child")


@dataclass
class OidcConfig:
    issuer: str = ""                                 # e.g. "https://auth.example.org"; empty = no OIDC tokens
    audiences: list[str] = field(default_factory=list)   # client ids whose tokens are accepted
    jwks_url: str = ""                               # default: <issuer>/jwks.json (Authelia)
    algorithms: list[str] = field(default_factory=lambda: ["RS256"])
    username_claim: str = "preferred_username"
    name_claim: str = "name"
    groups_claim: str = "groups"


@dataclass
class ForwardAuthConfig:
    """Browser sessions already checked by the reverse proxy (Authelia forward_auth). Trusted only together with a
    secret header that the proxy strips from incoming requests and sets itself, and never with an Authorization
    header."""
    enabled: bool = False
    secret: str = ""                                 # from the environment variable named by secret_env
    secret_header: str = "X-Airanis-Proxy-Secret"
    user_header: str = "Remote-User"
    name_header: str = "Remote-Name"
    groups_header: str = "Remote-Groups"


@dataclass
class WebSessionConfig:
    """Sessions of the web app, kept by the gateway (sessions.py)."""
    url: str = ""                                    # the web app's address, its redirect URI; empty = no web app
    client_id: str = "airanis-web"                   # its client at the provider, one of [oidc] audiences
    client_secret: str = ""                          # from client_secret_env, for a confidential client
    scopes: str = "openid profile email groups offline_access"
    authorization_endpoint: str = ""                 # these three: default, the provider's discovery document
    token_endpoint: str = ""
    revocation_endpoint: str = ""
    file: str = ""                                   # SQLite; default: beside [limits] state, else in memory
    idle_days: int = 30                              # a session unused for so long is over
    max_days: int = 90                               # and any session after so long


@dataclass
class ProfileRules:
    admin_groups: list[str] = field(default_factory=lambda: ["admins"])
    child_groups: list[str] = field(default_factory=list)
    admin_mfa: bool = True                           # admin tokens must show a second factor in "amr"
    mfa_methods: list[str] = field(default_factory=lambda: ["otp", "mfa", "hwk", "swk"])
    mfa_exempt_groups: list[str] = field(default_factory=list)   # test accounts: admins without a second factor
    # Groups refused everywhere (a guest account that only opens a site behind the same provider, such as the
    # published pages): their members get no profile, whatever token they show.
    denied_groups: list[str] = field(default_factory=list)


@dataclass
class AppSettings:
    """What a generic app (one APK for any installation) reads from the gateway: how to sign in first (GET
    /app/sign-in, public, only when generic is on), then the rest once signed in (GET /app/config). The issuer and
    the profiles' groups come from [oidc] and [profiles]."""
    generic: bool = False                            # off: /app/sign-in and /app/config answer 404 (no generic app)
    name: str = ""                                   # the installation's name, shown on the app's server screen
    client_id: str = ""                              # the apps' OIDC client; default: the first of [oidc] audiences
    device_client_id: str = ""                       # sign-in with a code (a TV); empty = client_id
    scopes: str = "openid profile email groups offline_access"
    memory_name: str = "chat"
    documents_memory: str = "documents"
    settings_tab: str = ""                           # a tab of Settings the server describes (title, gateway path)
    settings_path: str = ""
    coloured_icons: bool = False
    # Package of [updates] android_apk: an app offers that APK as an update only when it is its own package (a
    # generic app never installs another one beside itself).
    android_package: str = ""


@dataclass
class BackupSettings:
    """A person's backup of their own account (backup.py)."""
    enabled: bool = True
    store: str = "store"                             # names of the routes it reads
    memory: str = "memory"
    max_bytes: int = 20 * 1024 ** 3                  # the largest file taken back


@dataclass
class Route:
    name: str
    prefix: str                                      # public path prefix, e.g. "/api/harness"
    upstream: str                                    # internal base URL, e.g. "http://127.0.0.1:8760"
    token: str = ""                                  # service bearer token (from token_env)
    profiles: list[str] = field(default_factory=lambda: ["admin", "user"])
    allow: list[str] = field(default_factory=list)   # regular expressions on the path after the prefix; empty = all
    child_allow: list[str] = field(default_factory=list)  # narrower list for the child profile; empty = same as allow
    scope_memories: bool = False                     # give each user their own memory names (body and path)
    anonymous: bool = False                          # reachable without signing in (no identity is sent)

    def __post_init__(self) -> None:
        self.prefix = "/" + self.prefix.strip("/")
        self.upstream = self.upstream.rstrip("/")
        self._allow = [re.compile(p) for p in self.allow]
        self._child_allow = [re.compile(p) for p in self.child_allow]
        unknown = set(self.profiles) - set(PROFILES)
        if unknown:
            raise ValueError(f"route {self.name}: unknown profiles {sorted(unknown)}")

    def permits(self, profile: str, subpath: str) -> bool:
        if profile not in self.profiles:
            return False
        rules = self._child_allow if profile == "child" and self._child_allow else self._allow
        return not rules or any(r.search(subpath) for r in rules)


@dataclass
class Config:
    host: str = "127.0.0.1"
    port: int = 8780
    user_id_prefix: str = ""                         # e.g. "authelia:" -> user ids "authelia:alice"
    oidc: OidcConfig = field(default_factory=OidcConfig)
    forward_auth: ForwardAuthConfig = field(default_factory=ForwardAuthConfig)
    web_session: WebSessionConfig = field(default_factory=WebSessionConfig)
    profiles: ProfileRules = field(default_factory=ProfileRules)
    app: AppSettings = field(default_factory=AppSettings)
    backup: BackupSettings = field(default_factory=BackupSettings)
    user_header: str = "X-Airanis-User"
    profile_header: str = "X-Airanis-Profile"
    name_header: str = "X-Airanis-User-Name"
    groups_header: str = "X-Airanis-Groups"          # comma-separated, each one URL-encoded
    routes: list[Route] = field(default_factory=list)
    static_dir: str = ""                             # the web app (PWA), served at /
    android_apk: str = ""                            # APK offered as an update to the Android app (see updates.py)
    models: dict = field(default_factory=dict)       # [updates.models] name = file: models the apps download once (vosk-fr…)
    android_apps: dict = field(default_factory=dict) # other apps of the same gateway: name -> APK (/app/android/<name>)
    check_releases: bool = False                     # looks for new versions on GitHub once a week (releases.py)
    shared_memory_groups: list[str] = field(default_factory=list)   # groups with a memory all their members share
    limits: list[Rule] = field(default_factory=list)     # [[limits.rules]] (limits.py)
    limits_state: str = ""                           # SQLite file of the daily and monthly counts
    access_settings: str = ""                        # JSON file of the people whose access is cut; default: beside limits_state
    access_tell: str = "store"                       # route of the service told about it (access.py)
    limits_settings: str = ""                        # JSON file of the rules set from the apps; default: beside limits_state
    limits_timezone: str = ""                        # e.g. "Europe/Paris"; empty = the machine's
    max_body_bytes: int = 64 * 1024 * 1024
    timeout: float = 7200.0
    lang: str = ""
    texts_dirs: list[str] = field(default_factory=list)
    extensions: list[str] = field(default_factory=list)          # modules defining EXTENSION (extensions.py)
    extension_path: list[str] = field(default_factory=list)      # folders added to the import path for them
    extension_settings: dict = field(default_factory=dict)       # [extensions.<name>] tables


def load(path: str | None = None, env: dict | None = None) -> Config:
    env = os.environ if env is None else env
    path = path or env.get("AIRANIS_GATEWAY_CONFIG", "gateway.toml")
    data = tomllib.loads(Path(path).read_text()) if Path(path).is_file() else {}
    server, identity = data.get("server", {}), data.get("identity", {})
    fa = dict(data.get("forward_auth", {}))
    secret_env = fa.pop("secret_env", "AIRANIS_PROXY_SECRET")
    web = dict(data.get("web_session", {}))
    web_secret = web.pop("client_secret_env", "")
    headers, texts = data.get("headers", {}), data.get("texts", {})
    cfg = Config(
        host=server.get("host", Config.host),
        port=int(server.get("port", Config.port)),
        max_body_bytes=int(server.get("max_body_bytes", Config.max_body_bytes)),
        timeout=float(server.get("timeout", Config.timeout)),
        static_dir=data.get("static", {}).get("dir", ""),
        android_apk=data.get("updates", {}).get("android_apk", ""),
        check_releases=data.get("updates", {}).get("check_releases", False) is True,
        android_apps=dict(data.get("updates", {}).get("apps", {})),
        models=dict(data.get("updates", {}).get("models", {})),
        user_id_prefix=identity.get("user_id_prefix", ""),
        oidc=OidcConfig(**data.get("oidc", {})),
        forward_auth=ForwardAuthConfig(**fa, secret=env.get(secret_env, "")),
        web_session=WebSessionConfig(**web, client_secret=env.get(web_secret, "") if web_secret else ""),
        profiles=ProfileRules(**data.get("profiles", {})),
        app=AppSettings(**data.get("app", {})),
        backup=BackupSettings(**data.get("backup", {})),
        user_header=headers.get("user", Config.user_header),
        profile_header=headers.get("profile", Config.profile_header),
        name_header=headers.get("name", Config.name_header),
        groups_header=headers.get("groups", Config.groups_header),
        lang=texts.get("lang", ""),
        texts_dirs=list(texts.get("dirs", [])),
        shared_memory_groups=list(data.get("memory", {}).get("shared_groups", [])),
        extensions=list(data.get("extensions", {}).get("enabled", [])),
        extension_path=list(data.get("extensions", {}).get("path", [])),
        extension_settings={k: v for k, v in data.get("extensions", {}).items() if isinstance(v, dict)},
    )
    for name, r in data.get("routes", {}).items():
        r = dict(r)
        token_env = r.pop("token_env", "")
        cfg.routes.append(Route(name=name, **r, token=env.get(token_env, "") if token_env else ""))
    limits = data.get("limits", {})
    cfg.limits = [Rule(**{"name": f"rule-{i + 1}", **r}) for i, r in enumerate(limits.get("rules", []))]
    cfg.limits_state, cfg.limits_timezone = limits.get("state", ""), limits.get("timezone", "")
    access = data.get("access", {})
    cfg.access_settings = access.get("settings", str(Path(cfg.limits_state).with_name("access.json")) if cfg.limits_state else "")
    cfg.access_tell = access.get("tell", "store")
    cfg.limits_settings = limits.get("settings", str(Path(cfg.limits_state).with_name("limits.json")) if cfg.limits_state else "")
    checked(cfg.limits, {r.name for r in cfg.routes}, PROFILES)
    # Longest prefix first, so "/api/store/x" never falls into "/api".
    cfg.routes.sort(key=lambda r: len(r.prefix), reverse=True)
    if env.get("AIRANIS_GATEWAY_HOST"):
        cfg.host = env["AIRANIS_GATEWAY_HOST"]
    if env.get("AIRANIS_GATEWAY_PORT"):
        cfg.port = int(env["AIRANIS_GATEWAY_PORT"])
    ws = cfg.web_session
    if ws.url:
        site = urlsplit(ws.url)
        if not (site.scheme == "https" or site.scheme == "http" and site.hostname in ("localhost", "127.0.0.1")) or not site.path:
            raise ValueError("[web_session] url: the web app's whole address, e.g. https://app.example.org/")
        if not cfg.oidc.issuer or ws.client_id not in cfg.oidc.audiences:
            raise ValueError(f"[web_session] client_id {ws.client_id!r} must be one of [oidc] audiences")
        if web_secret and not ws.client_secret:
            raise ValueError(f"[web_session] client_secret_env: {web_secret} is missing")
        if not ws.file and cfg.limits_state:
            ws.file = str(Path(cfg.limits_state).with_name("sessions.sqlite3"))
    if cfg.forward_auth.enabled and len(cfg.forward_auth.secret) < 24:
        raise ValueError(f"forward_auth is enabled but {secret_env} is missing or shorter than 24 characters")
    return cfg
