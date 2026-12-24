"""Local MyDS login, offline. No real account or browser is needed."""
import asyncio
import json
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest
from cryptography.fernet import Fernet
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.util import dt as dt_util

from custom_components.stellantis_vehicles.client.psa import local_login
from custom_components.stellantis_vehicles.const import DOMAIN
from custom_components.stellantis_vehicles.exceptions import CommunicationError
from myds_login import login

from .test_oauth_refresh import _make, _Resp


def _account(hass):
    sv, entry, server = _make(hass, dt_util.utcnow() + timedelta(hours=1))
    sv.save_config({"mobile_app": "MyDS", "country_code": "DE", local_login.FIELD: True})
    sv._vehicles = [{"vin": "known"}]
    server["valid"] = "revoked"
    return sv, entry, server


async def test_concurrent_rejections_attempt_once(hass):
    sv, entry, server = _account(hass)
    new = {"access_token": "a1", "refresh_token": "r1",
           "expires_in": (dt_util.utcnow() + timedelta(hours=1)).isoformat()}
    with patch.object(local_login, "validated_tokens", return_value=new) as recover:
        await asyncio.gather(*(sv.refresh_oauth_token_request("a0") for _ in range(3)))
        recover.assert_awaited_once_with(sv)
    assert entry.data["oauth"] == new
    assert server["sent"] == ["r0"]
    assert sv._oauth_rejected_refresh_token is None
    assert not hass.config_entries.flow.async_progress_by_handler(DOMAIN)


async def test_disabled_and_network_failures_never_login(hass):
    sv, entry, server = _account(hass)
    with patch.object(local_login, "validated_tokens") as recover:
        with patch.object(sv, "make_http_request", side_effect=CommunicationError("503")):
            with pytest.raises(CommunicationError):
                await sv.refresh_oauth_token_request()
        sv.save_config({local_login.FIELD: False})
        with pytest.raises(ConfigEntryAuthFailed):
            await sv.refresh_oauth_token_request()
        recover.assert_not_awaited()
    assert entry.data["oauth"]["refresh_token"] == "r0"


async def test_failure_retains_grant_and_limits_attempts(hass, caplog):
    sv, entry, _ = _account(hass)
    with patch.object(local_login, "validated_tokens", side_effect=RuntimeError("private-test-value")) as recover:
        with pytest.raises(ConfigEntryAuthFailed):
            await sv.refresh_oauth_token_request()
        assert not await sv.test_local_login()
        recover.assert_awaited_once()
    assert "private-test-value" not in caplog.text
    assert entry.data["oauth"]["refresh_token"] == "r0"


@pytest.mark.parametrize("vin", ["known", "different"])
async def test_vehicle_must_match_before_persisting(hass, vin):
    sv, entry, _ = _account(hass)
    session = Mock()
    session.post.return_value = _Resp(200, {"access_token": "a1", "refresh_token": "r1", "expires_in": 3600})
    session.get.return_value = _Resp(200, {"_embedded": {"vehicles": [{"vin": vin}]}})
    with patch.object(local_login, "request_local", return_value={"status": "ok", "code": "fresh"}), \
         patch.object(local_login, "async_get_clientsession", return_value=session):
        assert await sv.test_local_login() is (vin == "known")
        sv.reset_scheduled_oauth_token()
    assert session.post.call_args.kwargs["allow_redirects"] is False
    assert session.post.call_args.kwargs["data"]["code"] == "fresh"
    assert session.get.call_args.kwargs["headers"]["Authorization"] == "Bearer a1"
    assert entry.data["oauth"]["refresh_token"] == ("r1" if vin == "known" else "r0")
    assert "oauth_code" not in entry.data


async def test_worker_ipc_and_cooldown(hass, monkeypatch):
    worker = login.LocalLogin("test@example.invalid", "synthetic-password")
    fake = AsyncMock(return_value="one-use-code")
    monkeypatch.setattr(login, "sign_in", fake)
    async def stdin(slug, line):
        assert slug == "local_myds_login"
        assert set(json.loads(line)) == {"key", "action"}
        await worker.handle(line)
    app = SimpleNamespace(addons=SimpleNamespace(write_addon_stdin=stdin))
    session = Mock()
    response = AsyncMock(status=200)
    response.read.side_effect = lambda: worker.envelope
    session.get.return_value.__aenter__ = AsyncMock(return_value=response)
    session.get.return_value.__aexit__ = AsyncMock(return_value=False)
    with patch("homeassistant.components.hassio.handler.get_supervisor_client", return_value=app), \
         patch.object(local_login, "async_get_clientsession", return_value=session):
        assert await local_login.request_local(hass, "check") == {"status": "ready"}
        assert await local_login.request_local(hass, "login") == {"status": "ok", "code": "one-use-code"}
        assert b"one-use-code" not in worker.envelope
        assert await local_login.request_local(hass, "login") == {"status": "cooldown"}
    fake.assert_awaited_once()


async def test_unconfigured_and_invalid_commands_never_login(monkeypatch):
    worker = login.LocalLogin("", "")
    fake = AsyncMock()
    monkeypatch.setattr(login, "sign_in", fake)
    await worker.handle(b"bad request")
    assert not worker.envelope
    key = Fernet.generate_key()
    await worker.handle(json.dumps({"action": "login", "key": key.decode()}))
    assert json.loads(Fernet(key).decrypt(worker.envelope)) == {"status": "unconfigured"}
    fake.assert_not_awaited()


def test_only_final_myds_callback_is_accepted():
    assert not login.final_code("https://idpcvs.driveds.com/am/oauth2c/OAuthProxy.jsp?code=early")
    assert not login.final_code("mymdssdk://oauth2redirect/fr?code=wrong")
    assert not login.final_code("mymdssdk://oauth2redirect/de?code=a&code=b")
    assert login.final_code("mymdssdk://oauth2redirect/de?code=fresh%2Btest&scope=openid") == "fresh+test"
