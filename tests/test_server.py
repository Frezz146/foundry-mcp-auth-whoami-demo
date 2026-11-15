"""Tests with locally signed tokens, so they need no tenant and no network."""

import json
import logging
import time
from types import SimpleNamespace

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from server import EntraTokenVerifier, Settings, audit_line, create_app, describe_caller

TENANT = "11111111-2222-3333-4444-555555555555"
AUDIENCE = "api://whoami-demo"
OBJECT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeJwks:
    def __init__(self, key):
        self._public = key.public_key()

    def get_signing_key_from_jwt(self, _token):
        return SimpleNamespace(key=self._public)


def make_client(key, mask=True, required_role=None, audit_header_values=None):
    settings = Settings(
        tenant_id=TENANT,
        audiences=[AUDIENCE],
        mask_identifiers=mask,
        required_role=required_role,
        audit_header_values=audit_header_values or [],
    )
    verifier = EntraTokenVerifier(settings, jwks_client=FakeJwks(key))
    return TestClient(create_app(settings, verifier), base_url="http://localhost:8000")


def token(key, **overrides):
    claims = {
        "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
        "aud": AUDIENCE,
        "exp": int(time.time()) + 600,
        "tid": TENANT,
        "oid": OBJECT_ID,
        "azp": "99999999-8888-7777-6666-555555555555",
    }
    claims.update(overrides)
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, key, algorithm="RS256")


USER = {"scp": "access_as_user", "preferred_username": "jane.doe@contoso.com"}
APP = {"idtyp": "app", "roles": ["Tools.Run"]}

CALL = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}}
HEADERS = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}


def call_whoami(client, bearer):
    headers = dict(HEADERS)
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    return client.post("/mcp", headers=headers, content=json.dumps(CALL))


def payload(response):
    result = response.json()["result"]
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


def test_health_needs_no_token(key):
    with make_client(key) as client:
        assert client.get("/healthz").text == "ok"


def test_no_token_is_rejected(key):
    with make_client(key) as client:
        response = call_whoami(client, None)
        assert response.status_code == 401
        assert "Bearer" in response.headers["www-authenticate"]


def test_garbage_token_is_rejected(key):
    with make_client(key) as client:
        assert call_whoami(client, "not-a-jwt").status_code == 401


@pytest.mark.parametrize(
    "override",
    [
        {"aud": "api://somebody-else"},
        {"iss": "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0"},
        {"exp": int(time.time()) - 60},
    ],
    ids=["wrong-audience", "wrong-tenant", "expired"],
)
def test_invalid_tokens_are_rejected(key, override):
    with make_client(key) as client:
        assert call_whoami(client, token(key, **USER, **override)).status_code == 401


def test_token_signed_by_another_key_is_rejected(key):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with make_client(key) as client:
        assert call_whoami(client, token(other, **USER)).status_code == 401


def test_user_token_is_seen_as_user(key):
    with make_client(key) as client:
        body = payload(call_whoami(client, token(key, **USER)))
    assert body["callerType"] == "user"
    assert body["userName"] == "j***@contoso.com"
    assert body["objectId"] == "aaaaaaaa..."
    assert body["delegatedScopes"] == ["access_as_user"]
    assert "appRoles" not in body


def test_app_token_is_seen_as_application(key):
    with make_client(key) as client:
        body = payload(call_whoami(client, token(key, **APP)))
    assert body["callerType"] == "application"
    assert "userName" not in body
    assert body["appRoles"] == ["Tools.Run"]


def test_required_role_missing_is_forbidden(key):
    with make_client(key, required_role="Tools.Run") as client:
        response = call_whoami(client, token(key, idtyp="app"))
    assert response.status_code == 403
    assert "insufficient_scope" in response.text


def test_required_role_present_is_allowed(key):
    with make_client(key, required_role="Tools.Run") as client:
        body = payload(call_whoami(client, token(key, **APP)))
    assert body["appRoles"] == ["Tools.Run"]


def test_v1_issuer_is_accepted(key):
    with make_client(key) as client:
        bearer = token(key, iss=f"https://sts.windows.net/{TENANT}/", **USER)
        assert call_whoami(client, bearer).status_code == 200


def test_masking_can_be_switched_off(key):
    with make_client(key, mask=False) as client:
        body = payload(call_whoami(client, token(key, **USER)))
    assert body["objectId"] == OBJECT_ID
    assert body["userName"] == "jane.doe@contoso.com"


def test_describe_caller_has_no_token_field():
    assert "token" not in describe_caller({"exp": 1, "oid": "x", "scp": "a"})


def test_keys_are_fetched_over_http_with_kid(key):
    """Uses the real PyJWKClient against a local JWKS endpoint, like Entra would serve it."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from jwt.algorithms import RSAAlgorithm

    jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update({"kid": "test-kid", "use": "sig", "alg": "RS256"})
    jwks = json.dumps({"keys": [jwk]}).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(jwks)

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        settings = Settings(
            tenant_id=TENANT,
            audiences=[AUDIENCE],
            jwks_uri=f"http://127.0.0.1:{server.server_port}/keys",
        )
        bearer = jwt.encode(
            {
                "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
                "aud": AUDIENCE,
                "exp": int(time.time()) + 600,
                "oid": OBJECT_ID,
                "scp": "access_as_user",
            },
            key,
            algorithm="RS256",
            headers={"kid": "test-kid"},
        )
        with TestClient(create_app(settings), base_url="http://localhost:8000") as client:
            assert payload(call_whoami(client, bearer))["callerType"] == "user"
    finally:
        server.shutdown()


def test_masking_hides_guids_in_issuer_and_audience():
    claims = {
        "exp": 1,
        "scp": "a",
        "oid": OBJECT_ID,
        "tid": TENANT,
        "iss": f"https://sts.windows.net/{TENANT}/",
        "aud": f"api://{OBJECT_ID}",
    }
    text = json.dumps(describe_caller(claims, mask=True))
    assert TENANT not in text
    assert OBJECT_ID not in text
    assert "https://sts.windows.net/11111111.../" in text


def test_tool_call_is_audited_without_token_or_name(key, caplog):
    audit = logging.getLogger("whoami.audit")
    audit.addHandler(caplog.handler)
    caplog.set_level(logging.INFO, logger="whoami.audit")
    bearer = token(key, **USER)
    try:
        with make_client(key) as client:
            call_whoami(client, bearer)
    finally:
        audit.removeHandler(caplog.handler)
    text = caplog.text
    assert text.count("whoami called") == 1
    assert "callerType=user" in text
    assert "objectId=aaaaaaaa..." in text
    assert "scopes=access_as_user" in text
    assert bearer not in text
    assert "jane" not in text


def test_audit_line_shows_roles_for_workloads():
    line = audit_line({"exp": 1, "oid": OBJECT_ID, "roles": ["Tools.Run"]})
    assert "callerType=application" in line
    assert "roles=Tools.Run" in line
    assert "scopes=-" in line


def test_audit_line_lists_header_names_and_only_allowed_values():
    headers = {
        "Authorization": "Bearer secret-token",
        "X-Correlation-Id": "corr-123",
        "X-Other-Secret": "hunter2",
    }
    line = audit_line({"exp": 1, "oid": OBJECT_ID, "scp": "Mcp.Tools.Access"}, headers)
    assert "headers=authorization,x-correlation-id,x-other-secret" in line
    assert "correlationId=corr-123" in line
    assert "secret-token" not in line
    assert "hunter2" not in line


def test_audit_line_without_headers_stays_as_before():
    line = audit_line({"exp": 1, "oid": OBJECT_ID, "scp": "Mcp.Tools.Access"})
    assert "headers=-" in line
    assert "correlationId=-" in line


def test_tool_call_audit_line_shows_request_headers_without_values(key, caplog):
    audit = logging.getLogger("whoami.audit")
    audit.addHandler(caplog.handler)
    caplog.set_level(logging.INFO, logger="whoami.audit")
    bearer = token(key, **USER)
    try:
        with make_client(key) as client:
            headers = dict(HEADERS)
            headers["Authorization"] = f"Bearer {bearer}"
            headers["X-Correlation-Id"] = "corr-123"
            headers["X-Other-Secret"] = "hunter2"
            client.post("/mcp", headers=headers, content=json.dumps(CALL))
    finally:
        audit.removeHandler(caplog.handler)
    text = caplog.text
    assert "x-correlation-id" in text
    assert "x-other-secret" in text
    assert "correlationId=corr-123" in text
    assert "hunter2" not in text
    assert bearer not in text


def test_audit_line_keeps_a_forged_correlation_id_on_one_line():
    line = audit_line({"exp": 1, "oid": OBJECT_ID}, {"X-Correlation-Id": "a\nwhoami called callerType=user"})
    assert "\n" not in line
    assert line.count("whoami called") == 1


def test_audit_line_shows_values_only_for_listed_headers():
    headers = {"X-Ms-Foundry-Baggage": "agent=a1,project=p1", "X-Other": "hidden"}
    line = audit_line({"exp": 1, "oid": OBJECT_ID}, headers, value_headers=["x-ms-foundry-baggage"])
    assert 'headerValues={"x-ms-foundry-baggage": "agent=a1,project=p1"}' in line
    assert "hidden" not in line


def test_audit_line_never_shows_credentials_even_when_listed():
    headers = {"Authorization": "Bearer secret-token", "Cookie": "session=abc"}
    line = audit_line({"exp": 1, "oid": OBJECT_ID}, headers, value_headers=["authorization", "cookie"])
    assert "secret-token" not in line
    assert "session=abc" not in line


def test_audit_line_header_values_stay_on_one_line_and_are_cut():
    headers = {"Baggage": "a\nwhoami called callerType=user" + "x" * 2000}
    line = audit_line({"exp": 1, "oid": OBJECT_ID}, headers, value_headers=["baggage"])
    assert len(line.splitlines()) == 1
    assert "x" * 1001 not in line
    assert "x" * 900 in line


def test_audit_line_without_value_headers_has_no_values_field():
    line = audit_line({"exp": 1, "oid": OBJECT_ID}, {"Baggage": "x"})
    assert "headerValues" not in line


def test_listed_header_that_is_missing_is_not_shown():
    line = audit_line({"exp": 1, "oid": OBJECT_ID}, {}, value_headers=["baggage"])
    assert "headerValues" not in line


def test_settings_read_audit_header_values_from_env(monkeypatch):
    monkeypatch.setenv("TENANT_ID", TENANT)
    monkeypatch.setenv("AUDIENCES", AUDIENCE)
    monkeypatch.setenv("AUDIT_HEADER_VALUES", "Baggage, X-Ms-Foundry-Baggage")
    assert Settings.from_env().audit_header_values == ["baggage", "x-ms-foundry-baggage"]


def test_tool_call_logs_values_of_configured_headers(key, caplog):
    audit = logging.getLogger("whoami.audit")
    audit.addHandler(caplog.handler)
    caplog.set_level(logging.INFO, logger="whoami.audit")
    bearer = token(key, **USER)
    try:
        with make_client(key, audit_header_values=["x-test-agent"]) as client:
            headers = dict(HEADERS)
            headers["Authorization"] = f"Bearer {bearer}"
            headers["X-Test-Agent"] = "agent-one"
            headers["X-Other-Secret"] = "hunter2"
            client.post("/mcp", headers=headers, content=json.dumps(CALL))
    finally:
        audit.removeHandler(caplog.handler)
    assert "agent-one" in caplog.text
    assert "hunter2" not in caplog.text
    assert bearer not in caplog.text


# --- On-behalf-of token exchange (post 5) ---

OBO_SECRET = "s3cret-value-for-tests"
OBO_CLIENT = "77777777-6666-5555-4444-333333333333"
GRAPH_SCOPE = "https://graph.microsoft.com/User.Read"
OTHER_API = "api://22222222-3333-4444-5555-666666666666"


def obo_client(key, handler, targets=None):
    """Client for a server with the exchange switched on. handler stands in for the Entra token endpoint."""
    settings = Settings(
        tenant_id=TENANT,
        audiences=[AUDIENCE],
        obo_client_id=OBO_CLIENT,
        obo_client_secret=OBO_SECRET,
        obo_targets=targets or {"graph": GRAPH_SCOPE},
    )
    verifier = EntraTokenVerifier(settings, jwks_client=FakeJwks(key))
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return TestClient(create_app(settings, verifier, http_client=http), base_url="http://localhost:8000")


def call_downstream(client, bearer, target):
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "whoami_downstream", "arguments": {"target": target}},
    }
    return client.post(
        "/mcp", headers={**HEADERS, "Authorization": f"Bearer {bearer}"}, content=json.dumps(call)
    )


def downstream_token(key, **overrides):
    claims = {
        "iss": f"https://sts.windows.net/{TENANT}/",
        "aud": "00000003-0000-0000-c000-000000000000",
        "exp": int(time.time()) + 3600,
        "iat": int(time.time()),
        "oid": OBJECT_ID,
        "appid": OBO_CLIENT,
        "scp": "User.Read",
    }
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="RS256")


def test_exchange_tool_is_off_unless_configured(key):
    with make_client(key) as client:
        body = client.post(
            "/mcp",
            headers={**HEADERS, "Authorization": f"Bearer {token(key, **USER)}"},
            content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        ).json()
    assert [t["name"] for t in body["result"]["tools"]] == ["whoami"]


def test_settings_read_exchange_values_from_env(monkeypatch):
    monkeypatch.setenv("TENANT_ID", TENANT)
    monkeypatch.setenv("AUDIENCES", AUDIENCE)
    monkeypatch.setenv("OBO_CLIENT_ID", OBO_CLIENT)
    monkeypatch.setenv("OBO_CLIENT_SECRET", OBO_SECRET)
    monkeypatch.setenv("OBO_TARGETS", f"graph={GRAPH_SCOPE}, other={OTHER_API}/Orders.Read")
    settings = Settings.from_env()
    assert settings.obo_targets == {"graph": GRAPH_SCOPE, "other": f"{OTHER_API}/Orders.Read"}
    assert OBO_SECRET not in repr(settings)


def test_exchange_sends_the_jwt_bearer_grant_and_describes_the_result(key):
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["form"] = dict(httpx.QueryParams(request.content.decode()))
        return httpx.Response(200, json={"access_token": downstream_token(key), "token_type": "Bearer"})

    incoming = token(key, **USER)
    with obo_client(key, handler) as client:
        response = call_downstream(client, incoming, "graph")
    body = payload(response)

    assert seen["url"] == f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
    assert seen["form"]["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer"
    assert seen["form"]["requested_token_use"] == "on_behalf_of"
    assert seen["form"]["assertion"] == incoming
    assert seen["form"]["scope"] == GRAPH_SCOPE
    assert seen["form"]["client_id"] == OBO_CLIENT
    assert seen["form"]["client_secret"] == OBO_SECRET

    assert body["outcome"] == "exchanged"
    assert body["token"]["audience"] == "00000003..."
    assert body["token"]["delegatedScopes"] == ["User.Read"]
    assert body["token"]["sameUserAsIncoming"] is True
    assert body["token"]["clientApp"] == "77777777..."
    assert body["token"]["hasActorClaim"] is False
    assert OBO_SECRET not in response.text
    assert "access_token" not in response.text


def test_unknown_target_is_refused_without_calling_entra(key):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(500)

    with obo_client(key, handler) as client:
        body = payload(call_downstream(client, token(key, **USER), "refunds"))
    assert body["outcome"] == "error"
    assert body["error"] == "unknown_target"
    assert body["allowedTargets"] == ["graph"]
    assert calls == []


def test_missing_consent_is_reported_without_entra_text(key):
    def handler(request):
        return httpx.Response(
            400,
            json={
                "error": "invalid_grant",
                "error_description": "AADSTS65001: The user or administrator has not consented. Trace ID: abc",
                "error_codes": [65001],
                "claims": "",
            },
        )

    with obo_client(key, handler) as client:
        response = call_downstream(client, token(key, **USER), "graph")
    body = payload(response)
    assert body["outcome"] == "error"
    assert body["error"] == "invalid_grant"
    assert body["errorCodes"] == [65001]
    assert body["claimsChallenge"] is False
    assert "Trace ID" not in response.text


def test_claims_challenge_is_flagged(key):
    def handler(request):
        return httpx.Response(
            400,
            json={"error": "interaction_required", "error_codes": [50076], "claims": '{"access_token":{}}'},
        )

    with obo_client(key, handler) as client:
        body = payload(call_downstream(client, token(key, **USER), "graph"))
    assert body["claimsChallenge"] is True


def test_unreachable_token_endpoint_is_an_error_not_a_crash(key):
    def handler(request):
        raise httpx.ConnectError("no route", request=request)

    with obo_client(key, handler) as client:
        body = payload(call_downstream(client, token(key, **USER), "graph"))
    assert body == {
        "target": "graph",
        "scope": GRAPH_SCOPE,
        "outcome": "error",
        "error": "token_endpoint_unreachable",
    }


def test_token_that_cannot_be_read_is_still_reported(key):
    def handler(request):
        return httpx.Response(200, json={"access_token": "opaque-or-encrypted"})

    with obo_client(key, handler) as client:
        body = payload(call_downstream(client, token(key, **USER), "graph"))
    assert body["outcome"] == "exchanged"
    assert body["token"] == {"readable": False}


def test_exchange_is_audited_without_token_or_secret(key, caplog):
    downstream = downstream_token(key)

    def handler(request):
        return httpx.Response(200, json={"access_token": downstream})

    incoming = token(key, **USER)
    with caplog.at_level(logging.INFO, logger="whoami.audit"):
        with obo_client(key, handler) as client:
            call_downstream(client, incoming, "graph")
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "whoami_downstream called target=graph outcome=exchanged" in text
    assert "callerObjectId=aaaaaaaa..." in text
    for secret in (incoming, downstream, OBO_SECRET):
        assert secret not in text
