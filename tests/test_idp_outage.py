"""Sign-in and renewal while the IdP fails after we have started.

Both routes must answer 502 and leave every cookie alone, so that the client
can retry with the session it has. Only the HTTP call itself is replaced, since
turning its failures into something the routes handle is what is tested.
"""

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from joserfc.jwk import KeySet

from app import constants, oidc, roles, routes

TOKEN_ENDPOINT = "https://idp.example.test/token"

FAILURES = [
    pytest.param(httpx.ConnectError("All connection attempts failed"), "ConnectError", id="unreachable"),
    # httpx raises timeouts without a message, so the type has to be logged.
    pytest.param(httpx.ReadTimeout(""), "ReadTimeout", id="timeout"),
    pytest.param(httpx.Response(200, text="<html>Starting</html>"), "without a JSON object", id="200-html"),
    pytest.param(httpx.Response(200, json=["unexpected"]), "without a JSON object", id="200-json-list"),
    pytest.param(httpx.Response(503, text="Service Unavailable"), "503", id="503-text"),
    pytest.param(httpx.Response(503, json=["unexpected"]), "503", id="503-json-list"),
]


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(routes.settings, "ALLOWED_REDIRECT_DOMAINS", ["app.example.test"])
    monkeypatch.setattr(routes.settings, "FAKE_USER_ID", {})
    # Not an impersonation token; checking that would need a signing key.
    monkeypatch.setattr(routes.tokens, "verify_impersonation_token", lambda token: None)
    monkeypatch.setattr(roles, "_last_refresh", 1.0)
    monkeypatch.setattr(oidc, "_metadata", {"token_endpoint": TOKEN_ENDPOINT})
    monkeypatch.setattr(oidc, "_jwks", KeySet([]))
    app = FastAPI()
    app.include_router(routes.router)
    # The client raises whatever a route lets escape, so a 500 fails the test.
    return TestClient(app, base_url="https://testserver", follow_redirects=False)


@pytest.fixture
def idp_answers(monkeypatch):
    """Makes the token endpoint fail with the given exception or answer with the given response."""

    def set_outcome(outcome):
        async def fake_post(self, url, **kwargs):
            assert url == TOKEN_ENDPOINT
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        monkeypatch.setattr(oidc.httpx.AsyncClient, "post", fake_post)

    return set_outcome


def _assert_bad_gateway(response, caplog, reason):
    assert response.status_code == 502
    assert "set-cookie" not in response.headers
    [record] = [r for r in caplog.records if r.name == routes.logger.name]
    assert reason in record.getMessage()
    assert record.exc_info is None


@pytest.mark.parametrize(("outcome", "reason"), FAILURES)
def test_refresh_answers_502_and_keeps_the_session(client, idp_answers, caplog, outcome, reason):
    idp_answers(outcome)
    client.cookies.set(constants.REFRESH_TOKEN, "upstream-refresh-token")
    _assert_bad_gateway(client.get("/refresh"), caplog, reason)


@pytest.mark.parametrize(("outcome", "reason"), FAILURES)
def test_callback_answers_502(client, idp_answers, caplog, outcome, reason):
    idp_answers(outcome)
    client.cookies.update(
        {
            constants.REDIRECT_URI: "https://app.example.test/home",
            constants.OIDC_CODE_VERIFIER: "verifier",
            constants.OIDC_STATE: "state",
            constants.OIDC_NONCE: "nonce",
        }
    )
    response = client.get("/callback", params={"code": "code", "state": "state"})
    _assert_bad_gateway(response, caplog, reason)


def test_refresh_still_ends_the_session_on_invalid_grant(client, idp_answers):
    idp_answers(httpx.Response(400, json={"error": "invalid_grant", "error_description": "Session not active"}))
    client.cookies.set(constants.REFRESH_TOKEN, "upstream-refresh-token")
    response = client.get("/refresh")
    assert response.status_code == 401
    [cleared] = [h for h in response.headers.get_list("set-cookie") if h.startswith(f"{constants.REFRESH_TOKEN}=")]
    assert "Max-Age=0" in cleared
    assert "Path=/;" in cleared + ";"
