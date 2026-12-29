"""Starting while the identity provider is down, and recovering by ourselves once it is back.

Only the network is faked: the discovery and JWKS requests get the answers a test
lists, one per attempt.
"""

import asyncio
import logging

import httpx
import pytest
from fastapi.testclient import TestClient
from joserfc.jwk import KeySet, RSAKey

from app import keys, main, oidc

ISSUER = "https://idp.example.test/realms/test"
JWKS_URI = f"{ISSUER}/certs"
AUTHORIZE = f"{ISSUER}/auth"
LOGIN = "/login?redirect_uri=https://app.example.test/"
SIGNING_KEY = RSAKey.generate_key(2048).as_pem(private=True).decode()
KEYS = KeySet([RSAKey.generate_key(2048, parameters={"kid": "k1"})]).as_dict(private=False)

REFUSED = httpx.ConnectError("connection refused")
UNAVAILABLE = httpx.Response(503, text="Service Unavailable")
HTML = httpx.Response(200, text="<html>starting</html>")
DISCOVERY = httpx.Response(200, json={"issuer": ISSUER, "jwks_uri": JWKS_URI, "authorization_endpoint": AUTHORIZE})
CERTS = httpx.Response(200, json=KEYS)


@pytest.fixture
def idp(monkeypatch):
    """The answers the identity provider gives, in order. The last one repeats."""
    answers = []

    async def fake_get(self, url, headers=None):
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, Exception):
            raise answer
        # raise_for_status() needs to know the request.
        answer.request = httpx.Request("GET", url)
        return answer

    monkeypatch.setattr(oidc.httpx.AsyncClient, "get", fake_get)
    monkeypatch.setattr(oidc, "_metadata", {})
    monkeypatch.setattr(oidc, "_jwks", None)
    monkeypatch.setattr(oidc, "_load_task", None)
    monkeypatch.setattr(oidc, "STARTUP_RETRY_SECONDS", 0)
    return answers


async def _load():
    await asyncio.wait_for(oidc._load_until_ready(), timeout=5)


@pytest.mark.asyncio
async def test_keeps_trying_until_the_idp_answers(idp):
    idp += [REFUSED, UNAVAILABLE, HTML, DISCOVERY, CERTS]

    await _load()

    assert oidc.loaded()
    assert oidc.metadata()["issuer"] == ISSUER


@pytest.mark.asyncio
async def test_not_loaded_until_the_keys_are_in_too(idp):
    """Discovery alone is not enough: the callback could not verify a token."""
    idp += [DISCOVERY, UNAVAILABLE]

    with pytest.raises(httpx.HTTPStatusError):
        await oidc.init_oidc()
    assert not oidc.loaded()

    idp[:] = [DISCOVERY, CERTS]
    await _load()
    assert oidc.loaded()


@pytest.mark.asyncio
async def test_logs_a_reason_once_and_again_when_it_changes(idp, caplog):
    idp += [REFUSED, REFUSED, REFUSED, UNAVAILABLE, UNAVAILABLE, DISCOVERY, CERTS]

    with caplog.at_level(logging.WARNING, logger="app.oidc"):
        await _load()

    assert len(caplog.records) == 2
    assert "connection refused" in caplog.records[0].getMessage()
    assert "503" in caplog.records[1].getMessage()
    assert not any(record.exc_info for record in caplog.records)


@pytest.mark.asyncio
async def test_an_unexpected_error_is_logged_with_a_traceback_and_retried(idp, caplog):
    idp += [RuntimeError("bug"), DISCOVERY, CERTS]

    await _load()

    assert oidc.loaded()
    assert caplog.records[0].exc_info


def test_serves_while_the_idp_is_down_and_recovers(idp, monkeypatch):
    """The whole app: JWKS and health work at once, sign-in as soon as the IdP is back."""
    monkeypatch.setattr(keys.settings, "SIGNING_KEY", SIGNING_KEY)
    monkeypatch.setattr(main.roles, "start", lambda: None)
    monkeypatch.setattr(main.roles, "_last_refresh", 1.0)
    monkeypatch.setattr(main.settings, "ALLOWED_REDIRECT_DOMAINS", ["app.example.test"])
    monkeypatch.setattr(main.settings, "FAKE_USER_ID", {})
    monkeypatch.setattr(oidc, "STARTUP_RETRY_SECONDS", 0.01)
    idp += [REFUSED]

    with TestClient(main.app, follow_redirects=False) as client:
        response = client.get("/")
        assert response.status_code == 200
        assert response.json()["idp_loaded"] is False
        assert client.get("/certs").json()["keys"]
        assert client.get("/.well-known/openid-configuration").status_code == 200

        assert client.get(LOGIN).status_code == 503

        idp[:] = [DISCOVERY, CERTS]
        for _ in range(100):
            if client.get("/").json()["idp_loaded"]:
                break
            client.portal.call(asyncio.sleep, 0.01)
        assert client.get("/").json()["idp_loaded"] is True

        response = client.get(LOGIN)
        assert response.status_code == 302
        assert response.headers["location"].startswith(AUTHORIZE)

    assert oidc._load_task is None
