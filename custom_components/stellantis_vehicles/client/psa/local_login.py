"""Opt-in MyDS DE recovery on HA OS. Passwords stay in the local app."""
import asyncio
import json
from datetime import timedelta

from aiohttp import ClientTimeout
from cryptography.fernet import Fernet, InvalidToken
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from ...const import DOMAIN
from ...utils import get_datetime
from .const import (
    CAR_API_HEADERS, CAR_API_VEHICLES_URL, CLIENT_ID_QUERY_PARAMS,
    OAUTH_GET_TOKEN_QUERY_PARAMS, OAUTH_TOKEN_HEADERS, OAUTH_TOKEN_URL,
)

APP = "local_myds_login"
FIELD = "myds_local_login"


class LoginUnavailable(Exception):
    """No usable result. Never include a URL, response body or credentials."""


async def request_local(hass, action):
    """Send an ephemeral key via Supervisor and read only authenticated ciphertext."""
    from homeassistant.components.hassio.handler import get_supervisor_client

    supervisor = get_supervisor_client(hass)
    key = Fernet.generate_key()
    cipher = Fernet(key)
    line = json.dumps({"action": action, "key": key.decode("ascii")}) + "\n"
    await supervisor.addons.write_addon_stdin(APP, line.encode())
    session = async_get_clientsession(hass)
    async with asyncio.timeout(100 if action == "login" else 8):
        while True:
            await asyncio.sleep(0.5)
            async with session.get(
                "http://local-myds-login:8765/result", allow_redirects=False,
                timeout=ClientTimeout(total=4),
            ) as response:
                if response.status != 200:
                    raise LoginUnavailable
                envelope = await response.read()
            if envelope:
                try:
                    return json.loads(cipher.decrypt(envelope, ttl=35))
                except InvalidToken:
                    # An earlier request can still be visible until stdin is read.
                    continue


async def validated_tokens(client):
    """Exchange one code and check the vehicle before replacing either token."""
    hass = client._hass
    if (client.get_config("mobile_app"), client.get_config("country_code")) != ("MyDS", "DE"):
        raise LoginUnavailable
    known = {
        identifier[1] for device in dr.async_entries_for_config_entry(
            dr.async_get(hass), client._entry.entry_id
        ) for identifier in device.identifiers if identifier[0] == DOMAIN
    }
    known.update(v["vin"] for v in client._vehicles)
    if not known:
        raise LoginUnavailable
    result = await request_local(hass, "login")
    code = result.get("code")
    if result.get("status") != "ok" or not isinstance(code, str) or not code:
        raise LoginUnavailable

    # These requests must not enter the normal 401 handler: the refresh lock
    # is already held, and the previous account is still live until validation.
    session = async_get_clientsession(hass)
    form = client.apply_dict_params(OAUTH_GET_TOKEN_QUERY_PARAMS)
    form["code"] = code
    async with session.post(
        client.replace_placeholders(OAUTH_TOKEN_URL),
        headers=client.apply_dict_params(OAUTH_TOKEN_HEADERS),
        data=form, allow_redirects=False, timeout=ClientTimeout(total=20),
    ) as response:
        if response.status != 200:
            raise LoginUnavailable
        token = await response.json()
    if not all(isinstance(token.get(k), str) and token[k] for k in ("access_token", "refresh_token")):
        raise LoginUnavailable
    lifetime = int(token["expires_in"])
    if lifetime <= 300:
        raise LoginUnavailable
    expiry = get_datetime() + timedelta(seconds=lifetime)
    headers = client.apply_dict_params(CAR_API_HEADERS)
    headers["Authorization"] = "Bearer " + token["access_token"]
    async with session.get(
        client.apply_query_params(CAR_API_VEHICLES_URL, CLIENT_ID_QUERY_PARAMS),
        headers=headers, allow_redirects=False, timeout=ClientTimeout(total=20),
    ) as response:
        if response.status != 200:
            raise LoginUnavailable
        vehicles = (await response.json())["_embedded"]["vehicles"]
    if not known.intersection(v["vin"] for v in vehicles):
        raise LoginUnavailable
    return {
        "access_token": token["access_token"], "refresh_token": token["refresh_token"],
        "expires_in": expiry.isoformat(),
    }
