"""Sign-in and renewal while roles or the identity provider's settings have not loaded yet.

A token minted before the first role fetch carries no roles for its whole
lifetime, and without the identity provider's settings there is nobody to sign
in with. These routes must turn the client away instead, and do so before
spending the authorization code or refresh token the retry will need. The
upstream calls are replaced with stand-ins that record being reached.
"""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from joserfc.jwk import KeySet

from app import constants, oidc, roles, routes

APP_URL = "https://app.example.test/home"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(routes.settings, "ALLOWED_REDIRECT_DOMAINS", ["app.example.test"])
    monkeypatch.setattr(routes.settings, "FAKE_USER_ID", {})
    app = FastAPI()
    app.include_router(routes.router)
    return TestClient(app, base_url="https://testserver", follow_redirects=False)


@pytest.fixture
def upstream(monkeypatch):
    """Records which upstream calls were made."""
    calls = []

    def authorization_url(**kwargs):
        calls.append("authorize")
        return "https://idp.example.test/authorize"

    async def exchange_code(**kwargs):
        calls.append("exchange")
        raise oidc.OIDCError("stand-in", error="invalid_grant")

    async def refresh_tokens(refresh_token):
        calls.append("refresh")
        raise oidc.OIDCError("stand-in", error="invalid_grant")

    monkeypatch.setattr(oidc, "build_authorization_url", authorization_url)
    monkeypatch.setattr(oidc, "exchange_code", exchange_code)
    monkeypatch.setattr(oidc, "refresh_tokens", refresh_tokens)
    return calls


@pytest.fixture
def not_loaded(monkeypatch):
    monkeypatch.setattr(roles, "_last_refresh", None)


@pytest.fixture
def loaded(monkeypatch):
    monkeypatch.setattr(roles, "_last_refresh", 1.0)
    monkeypatch.setattr(oidc, "_jwks", KeySet([]))


@pytest.fixture
def idp_not_loaded(monkeypatch):
    """Roles are in, but the identity provider has not answered since we started."""
    monkeypatch.setattr(roles, "_last_refresh", 1.0)
    monkeypatch.setattr(oidc, "_jwks", None)
    monkeypatch.setattr(oidc, "_metadata", {})


def _assert_retry_later(response, *, page):
    assert response.status_code == 503
    assert response.headers["retry-after"] == str(routes.PENDING_RETRY_SECONDS)
    assert ("refresh" in response.headers) is page
    # Nothing about the session may change while the client is asked to wait.
    assert "set-cookie" not in response.headers


def _start_callback(client):
    client.cookies.update(
        {
            constants.REDIRECT_URI: APP_URL,
            constants.OIDC_CODE_VERIFIER: "verifier",
            constants.OIDC_STATE: "state",
            constants.OIDC_NONCE: "nonce",
        }
    )
    return client.get("/callback", params={"code": "code", "state": "state"})


# --- /login -------------------------------------------------------------------


def test_login_waits_for_roles_before_the_idp_round_trip(client, upstream, not_loaded):
    _assert_retry_later(client.get("/login", params={"redirect_uri": APP_URL}), page=True)
    assert upstream == []


def test_silent_login_waits_too(client, upstream, not_loaded):
    response = client.get("/login", params={"redirect_uri": APP_URL, "silent": "true"})
    _assert_retry_later(response, page=True)


def test_fake_user_login_waits_too(client, upstream, not_loaded, monkeypatch):
    monkeypatch.setattr(routes.settings, "FAKE_USER_ID", {"sub": "fake"})
    _assert_retry_later(client.get("/login", params={"redirect_uri": APP_URL}), page=True)


def test_invalid_redirect_is_still_rejected_first(client, upstream, not_loaded):
    response = client.get("/login", params={"redirect_uri": "https://evil.example.test/"})
    assert response.status_code == 400


def test_login_goes_to_the_idp_once_roles_are_loaded(client, upstream, loaded):
    response = client.get("/login", params={"redirect_uri": APP_URL})
    assert response.status_code == 302
    assert upstream == ["authorize"]


def test_login_waits_for_the_idp(client, upstream, idp_not_loaded):
    _assert_retry_later(client.get("/login", params={"redirect_uri": APP_URL}), page=True)
    assert upstream == []


def test_fake_user_login_does_not_wait_for_the_idp(client, upstream, idp_not_loaded, monkeypatch):
    monkeypatch.setattr(routes.settings, "FAKE_USER_ID", {"sub": "fake"})
    monkeypatch.setattr(routes, "_apply_fake_session", lambda response: response)
    assert client.get("/login", params={"redirect_uri": APP_URL}).headers["location"] == APP_URL


# --- /callback ----------------------------------------------------------------


def test_callback_waits_for_the_idp_without_spending_the_code(client, upstream, idp_not_loaded):
    _assert_retry_later(_start_callback(client), page=True)
    assert upstream == []


def test_callback_waits_without_spending_the_code(client, upstream, not_loaded):
    _assert_retry_later(_start_callback(client), page=True)
    assert upstream == []


def test_callback_exchanges_the_code_once_roles_are_loaded(client, upstream, loaded):
    _start_callback(client)
    assert upstream == ["exchange"]


# --- /refresh -----------------------------------------------------------------


def test_refresh_waits_without_spending_the_refresh_token(client, upstream, not_loaded):
    client.cookies.set(constants.REFRESH_TOKEN, "upstream-refresh-token")
    _assert_retry_later(client.get("/refresh"), page=False)
    assert upstream == []


def test_refresh_without_a_session_is_still_unauthorized(client, upstream, not_loaded):
    assert client.get("/refresh").status_code == 401


def test_refresh_reaches_the_idp_once_roles_are_loaded(client, upstream, loaded, monkeypatch):
    # Not an impersonation token; checking that would need a signing key.
    monkeypatch.setattr(routes.tokens, "verify_impersonation_token", lambda token: None)
    client.cookies.set(constants.REFRESH_TOKEN, "upstream-refresh-token")
    # The stand-in answers invalid_grant, which ends the session.
    assert client.get("/refresh").status_code == 401
    assert upstream == ["refresh"]


def test_refresh_waits_for_the_idp_without_spending_the_refresh_token(client, upstream, idp_not_loaded, monkeypatch):
    monkeypatch.setattr(routes.tokens, "verify_impersonation_token", lambda token: None)
    client.cookies.set(constants.REFRESH_TOKEN, "upstream-refresh-token")
    _assert_retry_later(client.get("/refresh"), page=False)
    assert upstream == []


# --- /logout ------------------------------------------------------------------


SESSION = (constants.ACCESS_TOKEN, constants.REFRESH_TOKEN, constants.ID_TOKEN)


def _logout(client, session):
    client.cookies.update(dict.fromkeys(session, "value"))
    return client.get("/logout", params={"redirect_uri": APP_URL})


def _assert_cleared(response):
    deleted = [header for header in response.headers.get_list("set-cookie") if "Max-Age=0" in header]
    for name in SESSION:
        assert any(header.startswith(f"{name}=") for header in deleted), name


def test_logout_waits_for_the_idp_without_clearing_the_session(client, idp_not_loaded):
    response = _logout(client, SESSION)

    _assert_retry_later(response, page=True)
    assert "not logged out yet" in response.text


def test_logout_without_an_idp_session_does_not_wait(client, idp_not_loaded):
    """A fake or impersonated session has no ID token, so there is nothing to end at the IdP."""
    response = _logout(client, (constants.ACCESS_TOKEN, constants.REFRESH_TOKEN))

    assert response.headers["location"] == APP_URL
    _assert_cleared(response)


def test_fake_user_logout_does_not_wait_for_an_idp_that_never_loads(client, idp_not_loaded, monkeypatch):
    """A browser can still hold an ID token from before the fake user was turned on."""
    monkeypatch.setattr(routes.settings, "FAKE_USER_ID", {"sub": "fake"})
    response = _logout(client, SESSION)

    assert response.headers["location"] == APP_URL
    _assert_cleared(response)


def test_logout_ends_both_sessions_once_the_idp_is_loaded(client, loaded, monkeypatch):
    monkeypatch.setattr(oidc, "_metadata", {"end_session_endpoint": "https://idp.example.test/end"})
    response = _logout(client, SESSION)

    assert response.headers["location"].startswith("https://idp.example.test/end?")
    _assert_cleared(response)
