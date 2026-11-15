"""Tiny MCP server with one tool: whoami.

The tool answers a single question: "Who does this server see in the bearer token?"
That is exactly the difference between the MCP authentication methods in Microsoft Foundry:

* Microsoft Entra with agent identity or project managed identity: the token names an
  application (a workload), no person. User context does not persist.
* OAuth identity passthrough: the token names the signed in person. User context persists.

The server validates real Microsoft Entra access tokens: signature (JWKS of your tenant),
issuer, audience and expiry. It never logs or returns the token itself.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx
import jwt
from jwt import PyJWKClient
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route


def _parse_targets(raw: str) -> dict[str, str]:
    """Read "name=scope,name=scope". Only these names can be asked for, never a scope chosen by the caller."""
    targets = {}
    for part in raw.split(","):
        name, _, scope = part.partition("=")
        if name.strip() and scope.strip():
            targets[name.strip()] = scope.strip()
    return targets


@dataclass(frozen=True)
class Settings:
    tenant_id: str
    audiences: list[str]
    public_url: str = "http://localhost:8000/mcp"
    mask_identifiers: bool = True
    jwks_uri: str | None = None
    allowed_hosts: list[str] = field(default_factory=list)
    required_role: str | None = None
    # Header names whose VALUES appear in the audit line. Off by default, for experiments only.
    audit_header_values: list[str] = field(default_factory=list)
    # On-behalf-of exchange (experiments only). The tool exists only when all three are set.
    obo_client_id: str | None = None
    obo_client_secret: str | None = field(default=None, repr=False)
    obo_targets: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "Settings":
        tenant_id = os.environ.get("TENANT_ID", "").strip()
        audiences = [a.strip() for a in os.environ.get("AUDIENCES", "").split(",") if a.strip()]
        if not tenant_id or not audiences:
            raise RuntimeError("Set TENANT_ID and AUDIENCES (comma separated). See README.md.")
        return cls(
            tenant_id=tenant_id,
            audiences=audiences,
            public_url=os.environ.get("PUBLIC_URL", cls.public_url),
            mask_identifiers=os.environ.get("MASK_IDENTIFIERS", "true").lower() != "false",
            jwks_uri=os.environ.get("JWKS_URI") or None,
            allowed_hosts=[h.strip() for h in os.environ.get("ALLOWED_HOSTS", "").split(",") if h.strip()],
            required_role=os.environ.get("REQUIRED_ROLE", "").strip() or None,
            audit_header_values=[
                h.strip().lower() for h in os.environ.get("AUDIT_HEADER_VALUES", "").split(",") if h.strip()
            ],
            obo_client_id=os.environ.get("OBO_CLIENT_ID", "").strip() or None,
            obo_client_secret=os.environ.get("OBO_CLIENT_SECRET", "").strip() or None,
            obo_targets=_parse_targets(os.environ.get("OBO_TARGETS", "")),
        )


class EntraTokenVerifier:
    """Validates Microsoft Entra access tokens (v1 and v2 issuer formats)."""

    def __init__(self, settings: Settings, jwks_client: Any | None = None) -> None:
        tenant = settings.tenant_id
        self._audiences = settings.audiences
        self._issuers = [
            f"https://login.microsoftonline.com/{tenant}/v2.0",
            f"https://sts.windows.net/{tenant}/",
        ]
        self._jwks = jwks_client or PyJWKClient(
            settings.jwks_uri or f"https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys",
            cache_keys=True,
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            # PyJWKClient does blocking network IO, so keep it off the event loop.
            signing_key = await asyncio.to_thread(self._jwks.get_signing_key_from_jwt, token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                audience=self._audiences,
                issuer=self._issuers,
                options={"require": ["exp", "iss", "aud"]},
            )
        except jwt.PyJWTError:
            return None

        scopes = str(claims.get("scp", "")).split() + list(claims.get("roles", []))
        return AccessToken(
            token=token,
            client_id=str(claims.get("azp") or claims.get("appid") or ""),
            scopes=scopes,
            expires_at=int(claims["exp"]),
            subject=str(claims.get("oid") or claims.get("sub") or ""),
            claims=claims,
        )


audit_log = logging.getLogger("whoami.audit")
audit_log.setLevel(logging.INFO)
# Own handler only: the MCP SDK sets up a root handler, so without this each line would appear twice.
audit_log.propagate = False
if not audit_log.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s %(name)s %(message)s"))
    audit_log.addHandler(_handler)

_GUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")


def _mask_guids(value: Any) -> Any:
    """Shorten every GUID inside a string or list, for example the tenant in the issuer URL."""
    if isinstance(value, str):
        return _GUID.sub(lambda m: f"{m.group(0)[:8]}...", value)
    if isinstance(value, list):
        return [_mask_guids(v) for v in value]
    return value


def _mask_id(value: str | None) -> str | None:
    return f"{value[:8]}..." if value else None


def _mask_name(value: str | None) -> str | None:
    if not value:
        return None
    local, _, domain = value.partition("@")
    return f"{local[:1]}***@{domain}" if domain else f"{local[:1]}***"


def describe_caller(claims: dict[str, Any], mask: bool = True) -> dict[str, Any]:
    """Turn the validated token claims into a small, readable answer."""
    user_name = claims.get("upn") or claims.get("preferred_username") or claims.get("unique_name")
    is_user = bool(claims.get("scp") or user_name)

    ident = _mask_id if mask else (lambda v: v)
    name = _mask_name if mask else (lambda v: v)
    guids = _mask_guids if mask else (lambda v: v)

    result: dict[str, Any] = {
        "callerType": "user" if is_user else "application",
        "meaning": (
            "A person is in the token. The server can apply that user's own permissions. "
            "This is what OAuth identity passthrough gives you."
            if is_user
            else "No person in the token, only a workload identity. The server cannot tell which user "
            "triggered the call. This is the situation with Microsoft Entra authentication using the agent "
            "identity or the project managed identity, and with key based authentication."
        ),
        "objectId": ident(claims.get("oid")),
        "tenantId": ident(claims.get("tid")),
        "clientApp": ident(claims.get("azp") or claims.get("appid")),
        "userName": name(user_name) if is_user else None,
        "delegatedScopes": str(claims.get("scp", "")).split() or None,
        "appRoles": claims.get("roles") or None,
        "audience": guids(claims.get("aud")),
        "issuer": guids(claims.get("iss")),
        "expiresAt": datetime.fromtimestamp(int(claims["exp"]), tz=timezone.utc).isoformat(),
    }
    return {k: v for k, v in result.items() if v is not None}


_UNSAFE = re.compile(r"[^A-Za-z0-9._:-]")
_NEVER_LOG = {"authorization", "proxy-authorization", "cookie", "set-cookie"}
_MAX_VALUE = 1000


def _clean_value(value: str) -> str:
    """Single line, printable ASCII only, cut to a fixed length."""
    return re.sub(r"[^\x20-\x7e]", "_", value)[:_MAX_VALUE]


def audit_line(
    claims: dict[str, Any],
    headers: Mapping[str, str] | None = None,
    value_headers: Sequence[str] = (),
) -> str:
    """One log line per tool call: who called, with which scope or role. Always masked, never the token.

    The line also lists the NAMES of the request headers, so you can see what a gateway adds. Values stay out,
    except the correlation id, and that one is cleaned because a client can send anything in a header.
    """
    caller = describe_caller(claims, mask=True)
    scopes = ",".join(caller.get("delegatedScopes", [])) or "-"
    roles = ",".join(caller.get("appRoles", [])) or "-"
    lowered = {k.lower(): v for k, v in (headers or {}).items()}
    names = ",".join(sorted(lowered)) or "-"
    correlation = _UNSAFE.sub("_", lowered.get("x-correlation-id", ""))[:64] or "-"
    line = (
        f"whoami called callerType={caller['callerType']} objectId={caller.get('objectId', '-')} "
        f"clientApp={caller.get('clientApp', '-')} scopes={scopes} roles={roles} "
        f"headers={names} correlationId={correlation}"
    )
    wanted = [h.lower() for h in value_headers if h.lower() not in _NEVER_LOG]
    shown = {h: _clean_value(lowered[h]) for h in wanted if h in lowered}
    if shown:
        line += f" headerValues={json.dumps(shown)}"
    return line


async def exchange_on_behalf_of(
    settings: Settings, assertion: str, scope: str, client: httpx.AsyncClient
) -> dict[str, Any]:
    """Trade the access token this server received for one aimed at a downstream API.

    Entra does this with the jwt-bearer grant and requested_token_use=on_behalf_of. That is not the
    RFC 8693 token exchange grant. The answer never contains the client secret, and on errors it keeps
    only the error code, never the free text of Entra.
    """
    form = {
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "client_id": settings.obo_client_id or "",
        "client_secret": settings.obo_client_secret or "",
        "assertion": assertion,
        "scope": scope,
        "requested_token_use": "on_behalf_of",
    }
    url = f"https://login.microsoftonline.com/{settings.tenant_id}/oauth2/v2.0/token"
    try:
        response = await client.post(url, data=form)
    except httpx.HTTPError:
        return {"ok": False, "error": "token_endpoint_unreachable"}
    try:
        body = response.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    if response.status_code == 200 and isinstance(body.get("access_token"), str):
        return {"ok": True, "token": body["access_token"]}
    return {
        "ok": False,
        "error": _UNSAFE.sub("_", str(body.get("error") or f"http_{response.status_code}"))[:64],
        "errorCodes": [c for c in body.get("error_codes", []) if isinstance(c, int)],
        "claimsChallenge": bool(body.get("claims")),
    }


def describe_exchanged_token(incoming: dict[str, Any], token: str, mask: bool = True) -> dict[str, Any]:
    """Say what the new token names, without returning it. Only for the demo: tokens of APIs you do not
    own are not meant to be read, so this does not validate and a real service must not depend on it."""
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        return {"readable": False}
    ident = _mask_id if mask else (lambda v: v)
    guids = _mask_guids if mask else (lambda v: v)
    result: dict[str, Any] = {
        "audience": guids(claims.get("aud")),
        "delegatedScopes": str(claims.get("scp", "")).split() or None,
        "objectId": ident(claims.get("oid")),
        "clientApp": ident(claims.get("azp") or claims.get("appid")),
        "sameUserAsIncoming": bool(claims.get("oid")) and claims.get("oid") == incoming.get("oid"),
        "hasActorClaim": "act" in claims,
    }
    if "exp" in claims and "iat" in claims:
        result["lifetimeSeconds"] = int(claims["exp"]) - int(claims["iat"])
    return {k: v for k, v in result.items() if v is not None}


def obo_audit_line(
    target: str, outcome: str, claims: dict[str, Any], headers: Mapping[str, str] | None, codes: Sequence[int] = ()
) -> str:
    """One log line per exchange. Never the incoming token, the new token or the secret."""
    lowered = {k.lower(): v for k, v in (headers or {}).items()}
    correlation = _UNSAFE.sub("_", lowered.get("x-correlation-id", ""))[:64] or "-"
    return (
        f"whoami_downstream called target={_UNSAFE.sub('_', target)[:32]} outcome={outcome} "
        f"codes={','.join(str(c) for c in codes) or '-'} callerObjectId={_mask_id(claims.get('oid')) or '-'} "
        f"correlationId={correlation}"
    )


def create_app(
    settings: Settings | None = None,
    verifier: EntraTokenVerifier | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> Starlette:
    settings = settings or Settings.from_env()
    verifier = verifier or EntraTokenVerifier(settings)

    mcp = MCPServer(
        "whoami",
        instructions="Call whoami to see which identity this server sees in your bearer token.",
        auth=AuthSettings(
            issuer_url=f"https://login.microsoftonline.com/{settings.tenant_id}/v2.0",
            resource_server_url=settings.public_url,
            # The verifier already checks the audience, so skip the RFC 8707 resource check.
            validate_token_resource=False,
            # Optional: a valid token is not enough, it must also carry this app role (or scope).
            # Without it the SDK answers 403 insufficient_scope.
            required_scopes=[settings.required_role] if settings.required_role else None,
        ),
        token_verifier=verifier,
    )

    @mcp.tool()
    def whoami(ctx: Context) -> dict[str, Any]:
        """Tell the caller which identity this server sees in the bearer token."""
        access = get_access_token()
        if access:
            audit_log.info(audit_line(access.claims or {}, ctx.headers, settings.audit_header_values))
        return describe_caller(access.claims or {}, mask=settings.mask_identifiers) if access else {}

    if settings.obo_client_id and settings.obo_client_secret and settings.obo_targets:

        @mcp.tool()
        async def whoami_downstream(ctx: Context, target: str) -> dict[str, Any]:
            """Exchange the caller's token for one aimed at a downstream API and describe the new token.

            target must be one of the configured names. The new token itself is never returned."""
            access = get_access_token()
            if not access:
                return {}
            claims = access.claims or {}
            scope = settings.obo_targets.get(target)
            if scope is None:
                audit_log.info(obo_audit_line(target, "unknown_target", claims, ctx.headers))
                return {"outcome": "error", "error": "unknown_target", "allowedTargets": sorted(settings.obo_targets)}
            if http_client is not None:
                result = await exchange_on_behalf_of(settings, access.token, scope, http_client)
            else:
                async with httpx.AsyncClient(timeout=10) as client:
                    result = await exchange_on_behalf_of(settings, access.token, scope, client)
            shown_scope = _mask_guids(scope) if settings.mask_identifiers else scope
            answer: dict[str, Any] = {"target": target, "scope": shown_scope}
            if result["ok"]:
                audit_log.info(obo_audit_line(target, "exchanged", claims, ctx.headers))
                answer["outcome"] = "exchanged"
                answer["token"] = describe_exchanged_token(claims, result["token"], mask=settings.mask_identifiers)
            else:
                audit_log.info(obo_audit_line(target, "error", claims, ctx.headers, result.get("errorCodes", [])))
                answer.update({k: v for k, v in result.items() if k != "ok"})
                answer["outcome"] = "error"
            return answer

    security = (
        TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=settings.allowed_hosts,
            allowed_origins=[],
        )
        if settings.allowed_hosts
        else None
    )
    app = mcp.streamable_http_app(json_response=True, stateless_http=True, transport_security=security)

    async def healthz(_: Request) -> PlainTextResponse:
        return PlainTextResponse("ok")

    app.router.routes.append(Route("/healthz", healthz))
    return app
