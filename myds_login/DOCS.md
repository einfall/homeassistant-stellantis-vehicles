# MyDS Local Login (experimental)

An optional local Home Assistant OS app for **one MyDS Germany account** on amd64. Use it with this fork's Stellantis Vehicles integration. No other vehicle brands or countries are supported by this helper.

## Setup

1. Copy the contents of this folder to the local HA apps folder `/addons/myds_login`. Refresh the app store, install **MyDS Local Login**, and open its configuration.
2. Enter the MyDS email address and password **only in the local app options**. Start or restart the app. Enable start on boot if you want recovery after reboot. The browser self-test on startup does not log in.
3. In the integration, open the existing MyDS entry, choose Reconfigure, then MyDS automatic local sign-in. Check the box and submit. This performs one real sign-in and checks that at least one known vehicle matches before accepting the tokens. A new login can affect existing Stellantis sessions.
4. To disable, submit the same form unchecked. Stop the app and clear both options separately to remove the stored credentials.

## Boundaries

- The password is stored in the app's local configuration. Administrators with access to app options and backups may be able to read it. Protect those backups. Never paste passwords or real OAuth callbacks into issues.
- The app signs in with Chromium on the official MyDS website. It does not use a hosted login worker. It has no published host port, no Home Assistant API access and no config folder mount. The internal HTTP handler accepts only health and encrypted result reads. Only Supervisor stdin triggers login. The integration sends a fresh Fernet key on that channel and checks the encrypted result with that key.
- Treat Supervisor administrators, apps allowed to write to other apps' stdin and the HA host as trusted. Protect debug logs. No password is added to the integration's config entry.
- An automatic sign-in requires a rejected refresh grant. Network failures alone do not trigger it. Each running app enforces a 30-minute cooldown after an attempt. A CAPTCHA, multifactor prompt, changed website, outage or missing vehicle can require manual sign-in. Stop the app if the password is wrong. The manual OAuth option remains available.
- The existing separate remote-login method uses its own configured service. This local option never falls back to that service. It does not enable remote commands or request an SMS.

## Updating and reverting

This branch is experimental. HACS may replace the modified integration on update. For a rollback, disable local login, stop the app, restore the original integration files from the exact version you installed, remove the added `client/psa/local_login.py` and restart HA Core. Preserve the existing config entry. The app can then be removed.

The development branch is `feature/myds-local-login`. The branch `test/myds-2026.12.1` is based on the official `2026.12.1` release. Tests use synthetic data and mocked Stellantis and Supervisor calls.
