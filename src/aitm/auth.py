"""Authentication and role-based access control.

Three ways to identify a caller, all optional:

1. API keys in ``AITM_API_KEYS`` (comma separated). Each entry is either a bare key (gets
   ``AITM_API_KEY_DEFAULT_ROLE``) or ``name:role:key``.
2. A keys file at ``AITM_API_KEYS_FILE`` (YAML list of ``{name, role, sha256}``), so keys are stored
   hashed. Create entries with ``aitm keygen``.
3. Single sign-on through a reverse proxy (oauth2-proxy, an ingress with OIDC, ...). The proxy sets
   ``AITM_AUTH_PROXY_HEADER`` (e.g. ``X-Forwarded-Email``) and optionally a groups header that
   ``AITM_ROLE_MAP`` turns into a role. Only honoured when ``AITM_TRUST_PROXY=1``, because anyone who can
   reach the app directly could otherwise set the header.

With nothing configured the app is open and every caller is an anonymous ``admin`` (laptop mode).
Set ``AITM_REQUIRE_AUTH=1`` to refuse to start without an auth method.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROLES = ("viewer", "analyst", "admin")
RANK = {r: i for i, r in enumerate(ROLES)}
_NAME = re.compile(r"^[A-Za-z0-9_.@+-]{1,64}$")


class AuthConfigError(ValueError):
    """Raised at startup when the auth settings are inconsistent."""


@dataclass(frozen=True)
class Principal:
    name: str
    role: str
    method: str  # anonymous | api_key | proxy

    def can(self, role: str) -> bool:
        return RANK[self.role] >= RANK[role]


@dataclass(frozen=True)
class _Key:
    name: str
    role: str
    digest: bytes  # sha256 of the key


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def new_key() -> str:
    return "aitm_" + secrets.token_urlsafe(32)


def _check_role(role: str, where: str) -> str:
    role = role.strip().lower()
    if role not in RANK:
        raise AuthConfigError(f"{where}: unknown role '{role}' (use one of {', '.join(ROLES)})")
    return role


def _check_name(name: str, where: str) -> str:
    if not _NAME.match(name):
        raise AuthConfigError(f"{where}: invalid key name '{name}'")
    return name


@dataclass
class AuthSettings:
    keys: list[_Key] = field(default_factory=list)
    proxy_header: str = ""
    proxy_groups_header: str = ""
    role_map: dict[str, str] = field(default_factory=dict)
    proxy_default_role: str = "viewer"
    trust_proxy: bool = False
    require_auth: bool = False

    @property
    def enabled(self) -> bool:
        return bool(self.keys or self.proxy_header)

    @classmethod
    def from_env(cls, env: os._Environ | dict | None = None) -> AuthSettings:
        env = os.environ if env is None else env
        default_role = _check_role(env.get("AITM_API_KEY_DEFAULT_ROLE", "analyst"), "AITM_API_KEY_DEFAULT_ROLE")
        keys: list[_Key] = []
        for i, entry in enumerate(e.strip() for e in env.get("AITM_API_KEYS", "").split(",")):
            if not entry:
                continue
            parts = entry.split(":", 2)
            if len(parts) == 3:
                name = _check_name(parts[0], "AITM_API_KEYS")
                role, key = _check_role(parts[1], "AITM_API_KEYS"), parts[2]
            else:
                name, role, key = f"key{i + 1}", default_role, entry
            if len(key) < 16:
                raise AuthConfigError("AITM_API_KEYS: keys must be at least 16 characters")
            keys.append(_Key(name, role, hashlib.sha256(key.encode()).digest()))
        path = env.get("AITM_API_KEYS_FILE", "")
        if path:
            keys += load_keys_file(Path(path))
        role_map: dict[str, str] = {}
        for pair in (p.strip() for p in env.get("AITM_ROLE_MAP", "").split(",")):
            if pair:
                group, _, role = pair.partition("=")
                if not group or not role:
                    raise AuthConfigError("AITM_ROLE_MAP: use group=role pairs, comma separated")
                role_map[group.strip()] = _check_role(role, "AITM_ROLE_MAP")
        s = cls(
            keys=keys,
            proxy_header=env.get("AITM_AUTH_PROXY_HEADER", "").strip().lower(),
            proxy_groups_header=env.get("AITM_AUTH_PROXY_GROUPS_HEADER", "").strip().lower(),
            role_map=role_map,
            proxy_default_role=_check_role(env.get("AITM_AUTH_PROXY_DEFAULT_ROLE", "viewer"), "default role"),
            trust_proxy=env.get("AITM_TRUST_PROXY", "0") == "1",
            require_auth=env.get("AITM_REQUIRE_AUTH", "0") == "1",
        )
        if s.proxy_header and not s.trust_proxy:
            raise AuthConfigError("AITM_AUTH_PROXY_HEADER needs AITM_TRUST_PROXY=1 (and a proxy in front of the app)")
        if s.require_auth and not s.enabled:
            raise AuthConfigError("AITM_REQUIRE_AUTH=1 but no API keys or proxy header are configured")
        return s


def load_keys_file(path: Path) -> list[_Key]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or []
    except (OSError, yaml.YAMLError) as exc:
        raise AuthConfigError(f"AITM_API_KEYS_FILE: cannot read {path}: {exc.__class__.__name__}") from exc
    if isinstance(data, dict):
        data = data.get("keys", [])
    if not isinstance(data, list):
        raise AuthConfigError("AITM_API_KEYS_FILE: expected a list of {name, role, sha256}")
    out = []
    for item in data:
        if not isinstance(item, dict) or not {"name", "role", "sha256"} <= item.keys():
            raise AuthConfigError("AITM_API_KEYS_FILE: each entry needs name, role and sha256")
        digest = str(item["sha256"]).lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise AuthConfigError(f"AITM_API_KEYS_FILE: entry '{item['name']}' has an invalid sha256")
        out.append(
            _Key(
                _check_name(str(item["name"]), "AITM_API_KEYS_FILE"),
                _check_role(str(item["role"]), "AITM_API_KEYS_FILE"),
                bytes.fromhex(digest),
            )
        )
    return out


class Authenticator:
    def __init__(self, settings: AuthSettings) -> None:
        self.s = settings

    def identify(self, headers) -> Principal | None:  # noqa: ANN001 - starlette Headers
        """Return the caller, or None when credentials are required but missing/invalid."""
        given = headers.get("x-api-key", "")
        if not given:
            scheme, _, token = headers.get("authorization", "").partition(" ")
            if scheme.lower() == "bearer":
                given = token.strip()
        if given and self.s.keys:
            digest = hashlib.sha256(given.encode()).digest()
            match = None
            for k in self.s.keys:  # compare against every key to keep timing flat
                if hmac.compare_digest(digest, k.digest):
                    match = k
            if match:
                return Principal(match.name, match.role, "api_key")
            return None
        if self.s.proxy_header and self.s.trust_proxy:
            user = headers.get(self.s.proxy_header, "").strip()
            if user:
                return Principal(user[:128], self._proxy_role(headers), "proxy")
        if not self.s.enabled:
            return Principal("anonymous", "admin", "anonymous")
        return None

    def _proxy_role(self, headers) -> str:  # noqa: ANN001
        role = self.s.proxy_default_role
        if self.s.proxy_groups_header and self.s.role_map:
            groups = re.split(r"[,\s]+", headers.get(self.s.proxy_groups_header, ""))
            for g in groups:
                mapped = self.s.role_map.get(g)
                if mapped and RANK[mapped] > RANK[role]:
                    role = mapped
        return role
