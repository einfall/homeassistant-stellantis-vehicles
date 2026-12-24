"""Single-account, Supervisor-triggered MyDS DE sign-in. No HTTP login endpoint."""
import asyncio
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from cryptography.fernet import Fernet

CALLBACK = "mymdssdk://oauth2redirect/de"
LOGIN = (
    "https://idpcvs.driveds.com/am/oauth2/authorize?"
    "client_id=cbf74ee7-a303-4c3d-aba3-29f5994e2dfa&response_type=code"
    "&redirect_uri=mymdssdk://oauth2redirect/de&scope=openid%20profile%20email&locale=de-DE"
)
FORMS = {"https://id-dcr.dsautomobiles.com", "https://login.stellantis.com"}
CONSENT = {"https://id-dcr.driveds.com", "https://idpcvs.driveds.com"}
COOLDOWN = 1800


def origin(url):
    parsed = urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def final_code(url):
    target, _, query = url.partition("?")
    if target != CALLBACK:
        return None
    fields = parse_qs(query.partition("#")[0], keep_blank_values=True)
    codes = fields.get("code", [])
    if "error" in fields or len(codes) != 1 or not codes[0] or len(codes[0]) > 4096:
        return None
    return codes[0]


async def sign_in(email, password):
    from playwright.async_api import async_playwright

    async with async_playwright() as driver:
        browser = await driver.chromium.launch(
            executable_path="/usr/bin/chromium", headless=True,
            args=["--disable-dev-shm-usage", "--disable-background-networking"],
        )
        try:
            page = await browser.new_page(locale="de-DE", service_workers="block")
            page.set_default_timeout(25000)
            result = asyncio.get_running_loop().create_future()

            def redirect(response):
                if (response.status in (302, 303, 307, 308)
                        and response.request.is_navigation_request()
                        and response.frame == page.main_frame
                        and origin(response.url) in CONSENT):
                    code = final_code(response.headers.get("location", ""))
                    if code and not result.done():
                        result.set_result(code)

            page.on("response", redirect)
            await page.goto(LOGIN, wait_until="domcontentloaded")
            # Element handles stay bound to the document whose origin we checked.
            email_input = await page.wait_for_selector('#gigya-login-form input[name="username"]')
            password_input = await page.wait_for_selector('#gigya-login-form input[name="password"]')
            submit = await page.wait_for_selector('#gigya-login-form [type="submit"]')
            if origin(page.url) not in FORMS:
                raise ValueError("Unexpected sign-in origin")
            await email_input.fill(email)
            await password_input.fill(password)
            await submit.click(no_wait_after=True)
            confirm = await page.wait_for_selector('#consentbutton, #cvs_from [type="submit"]')
            if origin(page.url) not in CONSENT:
                raise ValueError("Unexpected confirmation origin")
            await confirm.click(no_wait_after=True)
            return await asyncio.wait_for(result, 15)
        finally:
            await browser.close()


class LocalLogin:
    def __init__(self, email, password):
        self.email, self.password = email, password
        self.next_attempt = 0
        self.expires = 0
        self.envelope = b""

    async def handle(self, payload):
        """One short-lived encrypted response. The key only travels on stdin."""
        try:
            message = json.loads(payload)
            cipher = Fernet(message["key"].encode("ascii"))
            mode = message["action"]
        except (ValueError, KeyError, TypeError, AttributeError):
            return
        if mode not in ("check", "login"):
            return
        self.envelope = b""
        if mode == "check":
            # The Chromium self-test runs once at startup. No network login here.
            data = {"status": "ready" if self.email and self.password else "unconfigured"}
        elif not self.email or not self.password:
            data = {"status": "unconfigured"}
        elif time.monotonic() < self.next_attempt:
            data = {"status": "cooldown"}
        else:
            self.next_attempt = time.monotonic() + COOLDOWN
            try:
                code = await asyncio.wait_for(sign_in(self.email, self.password), 90)
                data = {"status": "ok", "code": code}
                print("MyDS confirmed the sign-in.")
            except Exception:
                # A browser exception may contain a callback, URL or form field.
                print("MyDS sign-in incomplete. Check your account in the official app.")
                data = {"status": "manual"}
        self.envelope = cipher.encrypt(json.dumps(data).encode())
        self.expires = time.monotonic() + 30

    async def serve(self, reader, writer):
        try:
            async with asyncio.timeout(3):
                request = await reader.readline()
                if request == b"GET /health HTTP/1.1\r\n":
                    body = b"ok"
                elif request == b"GET /result HTTP/1.1\r\n" and time.monotonic() < self.expires:
                    body = self.envelope
                else:
                    body = b""
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: "
                             + str(len(body)).encode() + b"\r\n\r\n" + body)
                await writer.drain()
        except (OSError, EOFError, TimeoutError, ValueError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()


async def run():
    from playwright.async_api import async_playwright

    options = json.loads(Path("/data/options.json").read_text())
    os.environ.clear()
    os.environ.update(HOME="/home/browser", PATH="/usr/local/bin:/usr/bin:/bin", LANG="C.UTF-8")
    os.setgroups([])
    os.setgid(10001)
    os.setuid(10001)
    service = LocalLogin(options.get("email", "").strip(), options.get("password", ""))
    async with async_playwright() as driver:
        browser = await driver.chromium.launch(executable_path="/usr/bin/chromium", headless=True)
        page = await browser.new_page()
        await page.goto("about:blank")
        await browser.close()
    print("MyDS Local Login ready. Chromium self-test passed.")
    server = await asyncio.start_server(service.serve, "0.0.0.0", 8765, limit=4096)
    async with server:
        while payload := await asyncio.to_thread(sys.stdin.buffer.readline, 1024):
            await service.handle(payload)


if __name__ == "__main__":
    asyncio.run(run())
