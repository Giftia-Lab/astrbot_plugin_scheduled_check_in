"""Tests for the headless-browser fallback past a Cloudflare managed challenge."""

from __future__ import annotations

import json
import sys
import time
import types
import unittest
from typing import Any
from unittest import mock
from urllib.parse import urlencode

import tests  # noqa: F401
from core import browser as browser_module
from core.adapters import create_adapter
from core.browser import (
    BrowserOptions,
    BrowserOutcome,
    BrowserRequest,
    BrowserResponse,
    BrowserSolver,
    BrowserUnavailable,
    _cookie_specs,
    _is_challenge_host,
    _proxy_settings,
    _same_page,
    _site_cookies,
    _zone,
    normalize_channel,
    normalize_timeout,
)
from core.cloudflare import (
    CloudflareContext,
    CloudflareOptions,
    normalize_cloudflare_settings,
)
from core.oauth import LINUXDO_OAUTH, OAuthLoginClient
from tests.fakes import POW_NONCE, FakeResponse, FakeSession, pow_challenge, pow_proof

BASE = "https://relay.example.com"
AUTHORIZE = "https://connect.linux.do/oauth2/authorize"
CHALLENGE_BODY = (
    "<html><head><title>Just a moment...</title></head><body>"
    "<script>window._cf_chl_opt = {cType: 'managed'};</script></body></html>"
)
CLEARANCE = [{"name": "cf_clearance", "value": "cl", "domain": ".linux.do", "path": "/"}]
# A Turnstile token unlike anything else in a trace, with characters a URL has to encode.
TOKEN = "0.SeCrEt/widget+token"
TOKEN_QUERY = urlencode({"turnstile": TOKEN})


def challenge() -> FakeResponse:
    return FakeResponse(403, CHALLENGE_BODY, headers={"cf-mitigated": "challenge"})


class FakeBrowser:
    """Stands in for BrowserSolver, answering from a queue."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.calls: list[tuple[BrowserRequest, BrowserOptions, list]] = []
        # What the Turnstile widget hands out, and the widgets asked for one.
        self.token: Any = TOKEN
        self.widgets: list[tuple[str, str, str | None]] = []
        # Whether each of those was to check TLS certificates.
        self.verified: list[bool] = []
        self.token_options: list[BrowserOptions] = []
        self.last_turnstile_error = ""

    async def request(self, request: BrowserRequest, options: BrowserOptions, clearance: Any = ()) -> BrowserOutcome:
        self.calls.append((request, options, list(clearance)))
        answer = self.answers.pop(0) if self.answers else BrowserResponse(200, "ok")
        if isinstance(answer, Exception):
            raise answer
        return BrowserOutcome(answer, CLEARANCE, "Chrome 153", 4.2, solved=True)

    async def turnstile_token(
        self, url: str, sitekey: str, options: BrowserOptions, proxy: str | None = None, verify: bool = True
    ) -> tuple[str, str]:
        self.widgets.append((url, sitekey, proxy))
        self.verified.append(verify)
        self.token_options.append(options)
        if isinstance(self.token, Exception):
            raise self.token
        return self.token, "Chrome 153"

    async def turnstile_token_result(
        self, url: str, sitekey: str, options: BrowserOptions, proxy: str | None = None, verify: bool = True
    ) -> tuple[str, str, str]:
        token, label = await self.turnstile_token(url, sitekey, options, proxy, verify)
        return token, label, self.last_turnstile_error


def context(browser: Any, **options: Any) -> CloudflareContext:
    return CloudflareContext(CloudflareOptions(**options), browser=browser)


class Trace:
    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def __call__(self, step: str, method: str, url: str, **fields: Any) -> None:
        self.entries.append({"step": step, "method": method, "url": url, **fields})

    def browser_entries(self) -> list[dict[str, Any]]:
        return [e for e in self.entries if e["step"] == "Cloudflare 无头浏览器"]


async def resolve(ctx: CloudflareContext, trace: Trace | None = None, *, url: str = AUTHORIZE,
                  request: BrowserRequest | None = None, response: Any = None) -> Any:
    return await ctx.resolve(
        response=response if response is not None else challenge(),
        record=trace,
        browser_request=request or BrowserRequest("GET", url),
    )


# ----------------------------------------------------------------------
# Helpers and settings
# ----------------------------------------------------------------------
class HelperTests(unittest.TestCase):
    def test_zone_is_the_registrable_domain(self) -> None:
        self.assertEqual(_zone("connect.linux.do"), "linux.do")
        self.assertEqual(_zone("github.com"), "github.com")
        self.assertEqual(_zone("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(_zone("api.example.com.cn"), "example.com.cn")
        self.assertEqual(_zone("127.0.0.1"), "127.0.0.1")

    def test_the_china_turnstile_host_counts_as_a_challenge_host(self) -> None:
        self.assertTrue(_is_challenge_host("challenges.cloudflare.com"))
        self.assertTrue(_is_challenge_host("hagen.challenges.cloudflare.com"))
        self.assertTrue(_is_challenge_host("challenges.cloudflare-cn.com"))
        self.assertFalse(_is_challenge_host("challenges.cloudflare.com.evil.test"))

    def test_provider_cookies_go_on_the_host_and_its_domain_host_only(self) -> None:
        specs = _cookie_specs(AUTHORIZE, [("_t", "a"), ("__Host-x", "b"), ("cf_clearance", "c")], zone_wide=True)
        self.assertEqual(specs, [
            # Host-only, so a value the site sets on either host replaces it.
            {"name": "_t", "value": "a", "url": "https://connect.linux.do/"},
            {"name": "_t", "value": "a", "url": "https://linux.do/"},
            {"name": "__Host-x", "value": "b", "url": "https://connect.linux.do/"},
            # Where Cloudflare itself puts its cookies.
            {"name": "cf_clearance", "value": "c", "domain": ".linux.do", "path": "/", "secure": True},
        ])
        station = _cookie_specs(f"{BASE}/api/x", [("session", "s"), ("cf_clearance", "c")], zone_wide=False)
        self.assertEqual(station, [
            {"name": "session", "value": "s", "url": f"{BASE}/"},
            {"name": "cf_clearance", "value": "c", "url": f"{BASE}/"},
        ])

    def test_a_cookie_the_site_set_wins_over_the_pasted_one(self) -> None:
        pasted = {"_t": "old", "sid": "old"}
        jar = [
            {"name": "_t", "value": "old"}, {"name": "_t", "value": "rotated"},
            {"name": "sid", "value": "fresh"}, {"name": "sid", "value": "old"},
            {"name": "_cfuvid", "value": "u"},
        ]
        self.assertEqual(_site_cookies(jar, pasted), {"_t": "rotated", "sid": "fresh", "_cfuvid": "u"})

    def test_saved_scopes_override_the_pasted_value_on_both_hosts(self) -> None:
        specs = _cookie_specs(
            AUTHORIZE,
            [("_t", "wrong"), ("other", "legacy")],
            zone_wide=True,
            provider_cookies=[
                {
                    "name": "_t",
                    "value": "connect",
                    "domain": "connect.linux.do",
                    "path": "/",
                },
                {
                    "name": "_t",
                    "value": "root",
                    "domain": "linux.do",
                    "path": "/session",
                },
            ],
        )
        saved = [cookie for cookie in specs if cookie["name"] == "_t"]
        self.assertEqual(
            [(c["value"], c["domain"], c["path"]) for c in saved],
            [("connect", "connect.linux.do", "/"), ("root", "linux.do", "/session")],
        )
        self.assertEqual(len([c for c in specs if c["name"] == "other"]), 2)

    def test_expired_scopes_do_not_resurrect_a_pasted_cookie(self) -> None:
        specs = _cookie_specs(
            AUTHORIZE,
            [("_t", "retired")],
            zone_wide=True,
            provider_cookies=[
                {"name": "_t", "value": "expired", "domain": "linux.do", "expires": 1}
            ],
        )
        self.assertEqual(specs, [])

    def test_proxy_credentials_are_split_out(self) -> None:
        self.assertEqual(
            _proxy_settings("http://u%40x:p@127.0.0.1:7890"),
            {"server": "http://127.0.0.1:7890", "username": "u@x", "password": "p"},
        )
        self.assertEqual(_proxy_settings("socks5h://h:1080"), {"server": "socks5://h:1080"})
        self.assertEqual(_proxy_settings("h:8080"), {"server": "http://h:8080"})

    def test_without_a_site_proxy_the_environment_is_honoured(self) -> None:
        with mock.patch.dict("os.environ", {"HTTPS_PROXY": "http://env:3128"}, clear=True):
            self.assertEqual(_proxy_settings(None), {"server": "http://env:3128"})
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(_proxy_settings(""))

    def test_a_default_port_spelled_out_names_the_same_page(self) -> None:
        # The browser reports https://host:443/x as https://host/x.
        self.assertTrue(_same_page("https://relay.example.com/console?x=1", "https://Relay.example.com:443/console"))
        self.assertTrue(_same_page("http://relay.example.com:80", "http://relay.example.com/"))
        self.assertFalse(_same_page("https://relay.example.com/console", "https://relay.example.com:8443/console"))
        self.assertFalse(_same_page("https://relay.example.com/console", "http://relay.example.com:443/console"))
        self.assertFalse(_same_page("https://relay.example.com/console", "https://relay.example.com/other"))

    def test_channel_and_timeout_are_validated(self) -> None:
        self.assertEqual(normalize_channel("Chrome"), "chrome")
        self.assertEqual(normalize_channel("firefox"), "auto")
        self.assertEqual(normalize_timeout("5"), 15.0)
        self.assertEqual(normalize_timeout(9999), 300.0)
        self.assertEqual(normalize_timeout("x"), 60.0)


class OptionTests(unittest.TestCase):
    def test_the_browser_is_on_and_headless_by_default(self) -> None:
        options = CloudflareOptions.from_settings({})
        self.assertTrue(options.browser_fallback)
        self.assertEqual(options.browser, BrowserOptions(headless=True, channel="auto", timeout=60.0))

    def test_normalization_rewrites_the_browser_keys(self) -> None:
        settings = {"cf_browser_fallback": "off", "cf_browser_headless": "0",
                    "cf_browser_channel": "EDGE", "cf_browser_timeout_seconds": "90"}
        normalize_cloudflare_settings(settings)
        self.assertEqual(settings, {
            "cf_browser_fallback": False, "cf_browser_headless": False,
            "cf_browser_channel": "auto", "cf_browser_timeout_seconds": 90,
        })

    def test_storage_defaults_carry_the_options(self) -> None:
        from core.storage import DEFAULT_SETTINGS

        self.assertIs(DEFAULT_SETTINGS["cf_browser_fallback"], True)
        self.assertEqual(DEFAULT_SETTINGS["cf_browser_channel"], "auto")


class UnavailableTests(unittest.IsolatedAsyncioTestCase):
    async def test_without_playwright_the_solver_says_how_to_install_it(self) -> None:
        with mock.patch.object(browser_module, "load_playwright", lambda: None):
            with self.assertRaises(BrowserUnavailable) as caught:
                await BrowserSolver().request(BrowserRequest("GET", AUTHORIZE), BrowserOptions())
        self.assertIn("pip install playwright", str(caught.exception))
        self.assertIn("一键安装", str(caught.exception))

    async def test_a_failed_navigation_is_logged_without_the_query_of_its_url(self) -> None:
        url = f"{BASE}/api/user/checkin"

        class Page:
            async def goto(self, target: str, **_: Any) -> None:
                raise RuntimeError(f"Page.goto: net::ERR_FAILED at {target}\nCall log:")

        with self.assertLogs("astrbot", level="DEBUG") as logs:
            error = await BrowserSolver._goto(Page(), f"{url}?{TOKEN_QUERY}", time.monotonic() + 5)
        # The caller still gets the error as raised; its own trace blanks the token.
        self.assertEqual(error, f"Page.goto: net::ERR_FAILED at {url}?{TOKEN_QUERY}")
        logged = "\n".join(logs.output)
        self.assertIn(f"Browser navigation to {url} ended early: Page.goto: net::ERR_FAILED at {url}\n", logged)
        self.assertNotIn(TOKEN_QUERY.partition("=")[2], logged)

    def test_a_package_installed_later_is_picked_up(self) -> None:
        # The module was imported without Playwright; an install since then
        # must be found without restarting the process.
        entry = object()
        fake = types.ModuleType("playwright.async_api")
        fake.async_playwright = entry
        with mock.patch.object(browser_module, "async_playwright", None), \
                mock.patch.dict(sys.modules, {"playwright.async_api": fake}):
            self.assertIs(browser_module.load_playwright(), entry)
            self.assertTrue(browser_module.playwright_installed())

    def test_a_broken_install_reports_why(self) -> None:
        with mock.patch.object(browser_module, "async_playwright", None), \
                mock.patch.dict(sys.modules, {"playwright.async_api": None}):
            self.assertIsNone(browser_module.load_playwright())
        self.assertIn("playwright.async_api", browser_module.playwright_import_error())


# ----------------------------------------------------------------------
# The context
# ----------------------------------------------------------------------
class ResolveTests(unittest.IsolatedAsyncioTestCase):
    async def test_the_browser_takes_over_as_soon_as_curl_is_challenged(self) -> None:
        browser, trace = FakeBrowser(BrowserResponse(200, "through")), Trace()
        resolution = await resolve(context(browser), trace)
        self.assertEqual(resolution.response.text, "through")
        self.assertEqual(len(browser.calls), 1)
        self.assertEqual([e["step"] for e in trace.entries], ["Cloudflare 无头浏览器"])
        entry = trace.browser_entries()[0]
        self.assertTrue(entry["success"])
        self.assertIn("Chrome 153 通过人机验证 (HTTP 200)", entry["message"])

    async def test_a_normal_curl_response_never_starts_the_browser(self) -> None:
        browser = FakeBrowser()
        original = FakeResponse(200, "ok")
        resolution = await resolve(context(browser), response=original)
        self.assertIs(resolution.response, original)
        self.assertEqual(browser.calls, [])

    async def test_a_retired_fingerprint_setting_cannot_restore_curl_retries(self) -> None:
        for value in (True, False):
            with self.subTest(value=value):
                browser, trace = FakeBrowser(BrowserResponse(200, "through")), Trace()
                ctx = CloudflareContext(
                    CloudflareOptions.from_settings({"cf_fingerprint_fallback": value}),
                    browser=browser,
                )
                resolution = await resolve(ctx, trace)
                self.assertEqual(resolution.response.text, "through")
                self.assertEqual(len(browser.calls), 1)
                self.assertEqual([e["step"] for e in trace.entries], ["Cloudflare 无头浏览器"])

    async def test_a_disabled_browser_says_so(self) -> None:
        browser = FakeBrowser()
        resolution = await resolve(context(browser, browser_fallback=False))
        self.assertEqual(browser.calls, [])
        self.assertIn("无头浏览器验证已在全局设置中关闭", resolution.detail)

    async def test_without_a_browser_request_the_challenge_is_reported(self) -> None:
        browser = FakeBrowser()
        ctx = context(browser)
        resolution = await ctx.resolve(response=challenge())
        self.assertEqual(resolution.response.status_code, 403)
        self.assertIn("缺少原始请求信息", resolution.detail)
        self.assertEqual(browser.calls, [])

    async def test_the_clearance_is_carried_to_the_next_request_through_the_same_proxy(self) -> None:
        browser = FakeBrowser(BrowserResponse(200, "a"), BrowserResponse(200, "b"), BrowserResponse(200, "c"))
        ctx = context(browser)
        await resolve(ctx, request=BrowserRequest("GET", AUTHORIZE, proxy="http://p:1"))
        await resolve(ctx, request=BrowserRequest("GET", AUTHORIZE, proxy="http://p:1"))
        await resolve(ctx, url=f"{BASE}/x", request=BrowserRequest("GET", f"{BASE}/x"))
        self.assertEqual([call[2] for call in browser.calls], [[], CLEARANCE, []])

    async def test_a_later_challenge_goes_straight_back_to_the_browser(self) -> None:
        browser, trace = FakeBrowser(BrowserResponse(200, "a"), BrowserResponse(200, "b")), Trace()
        ctx = context(browser)
        await resolve(ctx, trace)
        resolution = await resolve(ctx, trace)
        self.assertEqual(resolution.response.text, "b")
        self.assertEqual(len(browser.calls), 2)
        self.assertEqual([e["step"] for e in trace.entries], ["Cloudflare 无头浏览器"] * 2)

    async def test_a_failed_challenge_does_not_block_a_later_request(self) -> None:
        browser, trace = FakeBrowser(BrowserResponse(403, CHALLENGE_BODY, {"cf-mitigated": "challenge"})), Trace()
        ctx = context(browser, browser_timeout=30)
        first = await resolve(ctx, trace)
        self.assertEqual(first.response.status_code, 403)
        self.assertIn("30 秒内未能通过人机验证", first.detail)
        self.assertTrue(first.detail.startswith("已自动尝试："))
        second = await resolve(ctx)
        self.assertEqual(len(browser.calls), 2)
        self.assertEqual(second.response.status_code, 200)

    async def test_a_failed_proxy_does_not_block_another_proxy(self) -> None:
        browser = FakeBrowser(
            BrowserResponse(403, CHALLENGE_BODY), BrowserResponse(200, "through")
        )
        ctx = context(browser)
        await resolve(ctx, request=BrowserRequest("GET", AUTHORIZE, proxy="http://a:1"))
        second = await resolve(
            ctx, request=BrowserRequest("GET", AUTHORIZE, proxy="http://b:2")
        )
        self.assertEqual(second.response.text, "through")
        self.assertEqual(
            [call[0].proxy for call in browser.calls], ["http://a:1", "http://b:2"]
        )
        self.assertEqual(browser.calls[1][2], [])

    async def test_a_failed_endpoint_does_not_block_another_endpoint(self) -> None:
        for failure in (
            BrowserResponse(403, CHALLENGE_BODY),
            RuntimeError("connection reset"),
        ):
            with self.subTest(failure=type(failure).__name__):
                browser = FakeBrowser(failure, BrowserResponse(200, "through"))
                ctx = context(browser)
                await resolve(ctx, url=f"{BASE}/api/user/self")
                second = await resolve(
                    ctx,
                    url=f"{BASE}/api/user/checkin",
                    request=BrowserRequest("POST", f"{BASE}/api/user/checkin"),
                )
                self.assertEqual(second.response.text, "through")
                self.assertEqual(len(browser.calls), 2)

    async def test_an_unavailable_browser_is_reported_once_per_run(self) -> None:
        browser, trace = FakeBrowser(BrowserUnavailable("未安装 Playwright（pip install playwright）")), Trace()
        ctx = context(browser)
        first = await resolve(ctx, trace)
        second = await resolve(ctx, url=f"{BASE}/y", request=BrowserRequest("GET", f"{BASE}/y"))
        self.assertEqual(len(browser.calls), 1)
        for resolution in (first, second):
            self.assertIn("无头浏览器不可用", resolution.detail)
            self.assertIn("pip install playwright", resolution.detail)
        self.assertEqual(len(trace.browser_entries()), 1)

    async def test_a_browser_error_is_reported_not_raised(self) -> None:
        trace = Trace()
        resolution = await resolve(context(FakeBrowser(RuntimeError("net::ERR_TIMED_OUT"))), trace)
        self.assertEqual(resolution.response.status_code, 403)
        self.assertIn("无头浏览器请求异常：net::ERR_TIMED_OUT", resolution.detail)
        self.assertEqual(trace.browser_entries()[0]["error"], "net::ERR_TIMED_OUT")

    async def test_a_browser_error_is_logged_without_the_query_of_its_url(self) -> None:
        url = f"{BASE}/api/user/checkin"
        browser = FakeBrowser(RuntimeError(f"Page.goto: net::ERR_FAILED at {url}?{TOKEN_QUERY}"))
        with self.assertLogs("astrbot", level="WARNING") as logs:
            await resolve(context(browser), request=BrowserRequest("POST", f"{url}?{TOKEN_QUERY}"))
        logged = "\n".join(logs.output)
        self.assertIn(f"net::ERR_FAILED at {url}", logged)
        self.assertNotIn(TOKEN_QUERY.partition("=")[2], logged)


# ----------------------------------------------------------------------
# OAuth and adapters
# ----------------------------------------------------------------------
class OAuthTests(unittest.IsolatedAsyncioTestCase):
    def _session(self) -> FakeSession:
        return FakeSession({
            ("GET", f"{BASE}/api/status"): FakeResponse(
                200, '{"data":{"linuxdo_oauth":true,"linuxdo_client_id":"cid"}}'
            ),
            ("GET", f"{BASE}/api/oauth/state"): FakeResponse(200, '{"data":"st"}'),
            ("GET", AUTHORIZE): challenge(),
            ("GET", f"{BASE}/api/oauth/linuxdo"): FakeResponse(
                200, '{"success":true,"data":{"id":7}}', cookies={"session": "fresh"}
            ),
        })

    async def test_the_authorize_leg_completes_in_the_browser(self) -> None:
        browser = FakeBrowser(BrowserResponse(
            302, "", {"location": f"{BASE}/oauth/linuxdo?code=C&state=st"}, {"_t": "rotated", "cf_clearance": "x"}
        ))
        session = self._session()
        client = OAuthLoginClient(session, BASE, "chrome131", "http://proxy:1",
                                  cloudflare=context(browser))
        result = await client.login(LINUXDO_OAUTH, "_t=a; _forum_session=b")
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.session_cookie, "session=fresh")
        self.assertEqual(result.rotated_provider_cookie, "_t=rotated; _forum_session=b")
        self.assertEqual(len(session.calls_to("/oauth2/authorize")), 1)
        self.assertEqual(len(browser.calls), 1)
        self.assertTrue(browser.calls[0][1].headless)
        # The code went to the station over curl_cffi, not through the browser.
        exchange = session.calls_to("/api/oauth/linuxdo")[-1]
        self.assertEqual(exchange["params"], {"code": "C", "state": "st"})

        request = browser.calls[0][0]
        self.assertTrue(request.navigate)
        self.assertEqual(request.proxy, "http://proxy:1")
        self.assertEqual(request.headers["Cookie"], "_t=a; _forum_session=b")
        self.assertTrue(request.url.startswith(f"{AUTHORIZE}?client_id=cid&state=st"))
        self.assertIn("response_type=code", request.url)

    async def test_a_bounce_to_the_login_page_blames_the_session(self) -> None:
        browser = FakeBrowser(BrowserResponse(302, "", {"location": "https://linux.do/login"}))
        client = OAuthLoginClient(self._session(), BASE, "chrome131", None,
                                  cloudflare=context(browser))
        result = await client.login(LINUXDO_OAUTH, "_t=a; _forum_session=b")
        self.assertFalse(result.success)
        self.assertIn("会话 Cookie", result.message)

    async def test_a_posted_leg_carries_its_json_body(self) -> None:
        session = FakeSession({
            ("GET", f"{BASE}/api/oauth/state"): FakeResponse(404, "not found"),
            ("POST", f"{BASE}/api/oauth/state"): challenge(),
        })
        browser = FakeBrowser(BrowserResponse(200, '{"data":{"flow_token":"ft"}}', cookies={"sid": "1"}))
        client = OAuthLoginClient(session, BASE, "chrome131", None,
                                  cloudflare=context(browser))
        from core.oauth import PROVIDERS

        state, cookie = await client._fetch_flow_token(PROVIDERS[LINUXDO_OAUTH])
        self.assertEqual((state, cookie), ("ft", "sid=1"))
        request = browser.calls[0][0]
        self.assertFalse(request.navigate)
        self.assertEqual(json.loads(request.body), {"provider": "linuxdo", "intent": "login"})


class AdapterTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_check_in_goes_through_the_browser(self) -> None:
        site = {
            "id": "s1", "name": "Relay", "type": "new-api", "base_url": BASE, "proxy": "",
            "credentials": [{"id": "c1", "type": "cookie", "value": "session=abc"}],
            "checkin": {}, "balance": {}, "enabled": True,
        }
        browser = FakeBrowser()
        browser.answers = [
            BrowserResponse(200, json.dumps({"success": True, "data": {"id": 7, "quota": 500000}})),
            BrowserResponse(200, '{"success":true,"message":"签到成功"}'),
            BrowserResponse(200, json.dumps({"success": True, "data": {"id": 7, "quota": 1000000}})),
        ]
        session = FakeSession({}, default=challenge())
        adapter = create_adapter(site, session, None, context(browser))
        result = await adapter.check_in()
        self.assertTrue(result.success, result.message)
        self.assertEqual(len(session.calls), len(browser.calls))
        self.assertEqual(len(session.calls_to("/api/user/checkin")), 1)
        self.assertTrue(all(call["impersonate"] == "chrome131" for call in session.calls))
        methods = [(call[0].method, call[0].url.removeprefix(BASE)) for call in browser.calls]
        self.assertIn(("POST", "/api/user/checkin"), methods)
        self.assertTrue(all("session=abc" in call[0].headers.get("Cookie", "") for call in browser.calls))
        self.assertIn("Cloudflare 无头浏览器", [a["step"] for a in adapter.attempts])
        self.assertNotIn("Cloudflare 指纹轮换", [a["step"] for a in adapter.attempts])


class TurnstileCheckInTests(unittest.IsolatedAsyncioTestCase):
    """New-API's Turnstile check on the check-in, as api.futureppo.top has it on."""

    CHECKIN = f"{BASE}/api/user/checkin"
    REFUSED = '{"message":"Turnstile token 为空","success":false}'

    def _session(self, status: Any = None, with_token: Any = None) -> FakeSession:
        return FakeSession({
            ("GET", f"{BASE}/api/user/self"): FakeResponse(
                200, json.dumps({"success": True, "data": {"id": 7, "quota": 500000}})
            ),
            ("POST", self.CHECKIN): FakeResponse(200, self.REFUSED),
            ("GET", f"{BASE}/api/status"): status or FakeResponse(
                200, '{"success":true,"data":{"turnstile_check":true,"turnstile_site_key":"0xKEY"}}'
            ),
            ("POST", f"{self.CHECKIN}?{TOKEN_QUERY}"): with_token or FakeResponse(
                200, '{"success":true,"message":"签到成功"}'
            ),
        })

    @staticmethod
    def _site(**overrides: Any) -> dict[str, Any]:
        return {
            "id": "s1", "name": "Relay", "type": "new-api", "base_url": BASE, "proxy": "http://p:1",
            "credentials": [{"id": "c1", "type": "token", "value": "sk-a"}],
            "checkin": {}, "balance": {}, "enabled": True, **overrides,
        }

    async def test_a_refused_check_in_is_sent_again_with_a_token(self) -> None:
        browser, session = FakeBrowser(), self._session()
        result = await create_adapter(self._site(), session, None, context(browser)).check_in()
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.message, "签到成功")
        self.assertEqual(browser.widgets, [(f"{BASE}/console/personal", "0xKEY", "http://p:1")])
        self.assertEqual([options.headless for options in browser.token_options], [False])
        self.assertEqual(
            [call["url"] for call in session.calls if "/checkin" in call["url"]],
            [self.CHECKIN, f"{self.CHECKIN}?{TOKEN_QUERY}"],
        )
        steps = [attempt["step"] for attempt in result.attempts]
        self.assertEqual(steps[1:5], [
            "签到", "获取 Turnstile 站点密钥", "Turnstile 浏览器", "签到（携带 Turnstile token）",
        ])
        self.assertFalse(next(a for a in result.attempts if a["step"] == "签到")["success"])
        self._assert_token_is_nowhere(result)

    def _assert_token_is_nowhere(self, result: Any) -> None:
        """The token is in no form in anything a run stores or shows."""
        stored = json.dumps(result.to_dict(), ensure_ascii=False)
        for secret in (TOKEN, TOKEN_QUERY.partition("=")[2]):
            self.assertNotIn(secret, stored)

    async def test_an_error_that_quotes_the_url_does_not_leak_the_token(self) -> None:
        """Transport and browser errors name the URL they failed on."""
        quoted = f"Failed to connect to {self.CHECKIN}?{TOKEN_QUERY} (sent {TOKEN})"
        failures = {
            "transport": (RuntimeError(quoted), FakeBrowser()),
            # Challenged, then the browser fails on the same URL.
            "browser": (challenge(), FakeBrowser(RuntimeError(quoted))),
        }
        for name, (with_token, browser) in failures.items():
            with self.subTest(failure=name):
                session = self._session(with_token=with_token)
                result = await create_adapter(self._site(), session, None, context(browser)).check_in()
                self.assertFalse(result.success)
                self.assertFalse(result.expired)
                self.assertIn("Failed to connect to", result.message)
                self.assertIn("turnstile=***", result.message)
                self.assertIn("turnstile=***", result.error_detail)
                self._assert_token_is_nowhere(result)

    async def test_a_challenged_token_request_is_logged_without_its_token(self) -> None:
        """The acw_sc__v2 handling logs the URL it was challenged on."""
        acw = FakeResponse(200, f"<html><script>var arg1='{'0a' * 20}'; document.cookie='acw_sc__v2=';</script></html>")
        session = self._session(with_token=acw)
        with self.assertLogs("astrbot", level="INFO") as logs:
            result = await create_adapter(self._site(), session, None, context(FakeBrowser())).check_in()
        self.assertFalse(result.success)
        logged = "\n".join(logs.output)
        self.assertIn(f"acw_sc__v2 challenge from {self.CHECKIN}:", logged)
        for secret in (TOKEN, TOKEN_QUERY.partition("=")[2]):
            self.assertNotIn(secret, logged)
        self._assert_token_is_nowhere(result)

    async def test_the_browser_checks_certificates_as_the_session_does(self) -> None:
        for verify in (True, False):
            with self.subTest(verify=verify):
                browser, session = FakeBrowser(), self._session()
                session.verify = verify
                await create_adapter(self._site(), session, None, context(browser)).check_in()
                self.assertEqual(browser.verified, [verify])

    async def test_a_check_in_that_is_not_refused_never_starts_the_browser(self) -> None:
        browser, session = FakeBrowser(), self._session()
        session.routes[("POST", self.CHECKIN)] = FakeResponse(200, '{"success":true}')
        result = await create_adapter(self._site(), session, None, context(browser)).check_in()
        self.assertTrue(result.success)
        self.assertEqual(browser.widgets, [])
        self.assertEqual(session.count_to("/api/status"), 0)

    async def test_a_token_the_station_refuses_is_not_asked_for_twice(self) -> None:
        refused = FakeResponse(200, '{"message":"Turnstile 校验失败，请刷新重试！","success":false}')
        browser, session = FakeBrowser(), self._session(with_token=refused)
        result = await create_adapter(self._site(), session, None, context(browser)).check_in()
        self.assertFalse(result.success)
        self.assertFalse(result.expired)
        self.assertIn("Turnstile 校验失败", result.message)
        self.assertEqual(len(browser.widgets), 1)

    async def test_why_there_is_no_token_is_reported_without_blaming_the_credential(self) -> None:
        no_key = FakeResponse(200, '{"success":true,"data":{"turnstile_check":true,"turnstile_site_key":""}}')
        timed_out, crashed, missing = FakeBrowser(), FakeBrowser(), FakeBrowser()
        timed_out.token = ""
        crashed.token = RuntimeError("net::ERR_TIMED_OUT")
        missing.token = BrowserUnavailable("未安装 Playwright")
        cases = [
            (context(FakeBrowser()), no_key, "未提供 turnstile_site_key", False),
            (context(FakeBrowser(), browser_fallback=False), None, "浏览器验证已在全局设置中关闭", True),
            (context(None), None, "浏览器不可用：未配置浏览器", True),
            (None, None, "浏览器不可用：未配置浏览器", True),
            (context(timed_out, browser_timeout=30), None, "Chrome 153 在 30 秒内未取得 Turnstile token", True),
            (context(crashed), None, "浏览器请求异常：net::ERR_TIMED_OUT", True),
            (context(missing), None, "浏览器不可用：未安装 Playwright", True),
        ]
        for cloudflare, status, expected, traced in cases:
            with self.subTest(expected=expected):
                session = self._session(status=status)
                result = await create_adapter(self._site(), session, None, cloudflare).check_in()
                self.assertFalse(result.success)
                self.assertFalse(result.expired)
                self.assertIn("站点签到要求 Turnstile 验证，并非凭据失效", result.message)
                self.assertIn(expected, result.message)
                # Sent once, and not again under any query string.
                self.assertEqual(
                    [call["url"] for call in session.calls if "/checkin" in call["url"]], [self.CHECKIN]
                )
                # The browser's own step says why, wherever it got that far.
                browser_steps = [a for a in result.attempts if a["step"] == "Turnstile 浏览器"]
                self.assertEqual([a["message"] for a in browser_steps], [expected] if traced else [])

    async def test_a_widget_client_error_is_named_in_the_reason(self) -> None:
        """Cloudflare rejecting the browser itself (e.g. 600010) is the cause."""
        browser = FakeBrowser()
        browser.token = ""
        browser.last_turnstile_error = "600010"
        result = await create_adapter(self._site(), self._session(), None, context(browser)).check_in()
        self.assertFalse(result.success)
        self.assertFalse(result.expired)
        self.assertIn("Turnstile 控件报错 600010", result.message)
        self.assertIn("Cloudflare 判定当前浏览器环境异常", result.message)

    async def test_a_browser_found_missing_is_traced_on_every_later_site(self) -> None:
        missing = FakeBrowser()
        missing.token = BrowserUnavailable("未安装 Playwright")
        cloudflare = context(missing)
        for _ in range(2):
            result = await create_adapter(self._site(), self._session(), None, cloudflare).check_in()
            self.assertEqual(
                [a["message"] for a in result.attempts if a["step"] == "Turnstile 浏览器"],
                ["浏览器不可用：未安装 Playwright"],
            )
        self.assertEqual(len(missing.widgets), 1)

    async def test_a_missing_display_is_not_cached_for_the_whole_context(self) -> None:
        """Xvfb can be installed while the context is alive, so retry next time."""
        browser = FakeBrowser()
        browser.token = BrowserUnavailable("有头浏览器需要显示环境（DISPLAY / WAYLAND_DISPLAY），当前没有；请安装 Xvfb")
        cloudflare = context(browser)
        failed = await create_adapter(self._site(), self._session(), None, cloudflare).check_in()
        self.assertFalse(failed.success)
        browser.token = TOKEN
        result = await create_adapter(self._site(), self._session(), None, cloudflare).check_in()
        self.assertTrue(result.success, result.message)

    async def test_the_token_joins_the_query_of_a_configured_url(self) -> None:
        """Ahead of a fragment, which is never sent, and after a query already there."""
        configured = f"{self.CHECKIN}?source=web#today"
        with_token = f"{self.CHECKIN}?source=web&{TOKEN_QUERY}#today"
        session = self._session()
        session.routes[("POST", configured)] = FakeResponse(200, self.REFUSED)
        session.routes[("POST", with_token)] = FakeResponse(200, '{"success":true,"message":"签到成功"}')
        site = self._site(checkin={"path": configured, "protocol": "post"})
        result = await create_adapter(site, session, None, context(FakeBrowser())).check_in()
        self.assertTrue(result.success, result.message)
        self.assertEqual(
            [call["url"] for call in session.calls if "/checkin" in call["url"]], [configured, with_token]
        )

    async def test_the_token_replaces_a_stale_turnstile_value(self) -> None:
        """New-API reads one turnstile parameter, and an earlier one would win."""
        configured = f"{self.CHECKIN}?turnstile=stale#today"
        with_token = f"{self.CHECKIN}?{TOKEN_QUERY}#today"
        session = self._session()
        session.routes[("POST", configured)] = FakeResponse(200, self.REFUSED)
        session.routes[("POST", with_token)] = FakeResponse(200, '{"success":true,"message":"签到成功"}')
        site = self._site(checkin={"path": configured, "protocol": "post"})
        result = await create_adapter(site, session, None, context(FakeBrowser())).check_in()
        self.assertTrue(result.success, result.message)
        self.assertEqual(
            [call["url"] for call in session.calls if "/checkin" in call["url"]], [configured, with_token]
        )

    async def test_other_query_encoding_is_preserved_when_adding_the_token(self) -> None:
        configured = f"{self.CHECKIN}?sig=a%2Fb%2Bc&x=1#today"
        with_token = f"{self.CHECKIN}?sig=a%2Fb%2Bc&x=1&{TOKEN_QUERY}#today"
        session = self._session()
        session.routes[("POST", configured)] = FakeResponse(200, self.REFUSED)
        session.routes[("POST", with_token)] = FakeResponse(200, '{"success":true,"message":"签到成功"}')
        site = self._site(checkin={"path": configured, "protocol": "post"})
        result = await create_adapter(site, session, None, context(FakeBrowser())).check_in()
        self.assertTrue(result.success, result.message)
        self.assertEqual(
            [call["url"] for call in session.calls if "/checkin" in call["url"]], [configured, with_token]
        )

    async def test_a_turnstile_refusal_with_an_error_status_is_retried(self) -> None:
        """A fork may refuse with a 403 JSON body instead of a 200 one."""
        session = self._session()
        session.routes[("POST", self.CHECKIN)] = FakeResponse(403, self.REFUSED)
        result = await create_adapter(self._site(), session, None, context(FakeBrowser())).check_in()
        self.assertTrue(result.success, result.message)
        first_signin = next(a for a in result.attempts if a["step"] == "签到")
        self.assertIn("Turnstile", first_signin["message"])
        self.assertNotIn("凭据无效", first_signin["message"])
        self.assertEqual(
            [call["url"] for call in session.calls if "/checkin" in call["url"]],
            [self.CHECKIN, f"{self.CHECKIN}?{TOKEN_QUERY}"],
        )

    async def test_a_token_refusal_with_an_error_status_is_not_blamed_on_the_credential(self) -> None:
        refused = FakeResponse(403, '{"success":false,"message":"Turnstile 校验失败，请刷新重试！"}')
        session = self._session(with_token=refused)
        result = await create_adapter(self._site(), session, None, context(FakeBrowser())).check_in()
        self.assertFalse(result.success)
        self.assertFalse(result.expired)
        self.assertIn("Turnstile 校验失败", result.message)
        self.assertNotIn('{"success":false', result.message)
        self.assertNotIn("凭据已失效", result.message)

    async def test_a_path_prefix_station_uses_its_own_site_key(self) -> None:
        """The host root may serve another station, so keep base_url's prefix."""
        prefix = f"{BASE}/relay"
        checkin = f"{prefix}/api/user/checkin"
        session = FakeSession({
            ("GET", f"{prefix}/api/user/self"): FakeResponse(
                200, json.dumps({"success": True, "data": {"id": 7, "quota": 500000}})
            ),
            ("POST", checkin): FakeResponse(200, self.REFUSED),
            ("GET", f"{prefix}/api/status"): FakeResponse(
                200, '{"success":true,"data":{"turnstile_check":true,"turnstile_site_key":"0xPREFIX"}}'
            ),
            ("GET", f"{BASE}/api/status"): FakeResponse(
                200, '{"success":true,"data":{"turnstile_check":true,"turnstile_site_key":"0xROOT"}}'
            ),
            ("POST", f"{checkin}?{TOKEN_QUERY}"): FakeResponse(
                200, '{"success":true,"message":"签到成功"}'
            ),
        })
        browser = FakeBrowser()
        result = await create_adapter(self._site(base_url=prefix), session, None, context(browser)).check_in()
        self.assertTrue(result.success, result.message)
        self.assertEqual(browser.widgets[0], (f"{prefix}/console/personal", "0xPREFIX", "http://p:1"))

    async def test_the_widget_uses_the_configured_endpoint_host(self) -> None:
        """A site key allows the hostname of the page it is rendered on."""
        endpoint = "https://other.example.com/api/user/checkin"
        session = self._session()
        session.routes[("GET", "https://other.example.com/api/status")] = FakeResponse(
            200, '{"success":true,"data":{"turnstile_check":true,"turnstile_site_key":"0xOTHER"}}'
        )
        session.routes[("POST", endpoint)] = FakeResponse(200, self.REFUSED)
        session.routes[("POST", f"{endpoint}?{TOKEN_QUERY}")] = FakeResponse(
            200, '{"success":true,"message":"签到成功"}'
        )
        site = self._site(checkin={"path": endpoint, "protocol": "post"})
        browser = FakeBrowser()
        result = await create_adapter(site, session, None, context(browser)).check_in()
        self.assertTrue(result.success, result.message)
        self.assertEqual(
            browser.widgets[0], ("https://other.example.com/console/personal", "0xOTHER", "http://p:1")
        )

    async def test_the_token_request_still_carries_a_proof_of_work(self) -> None:
        browser, session = FakeBrowser(), self._session()
        session.routes[("GET", f"{BASE}/api/pow/challenge?purpose=checkin")] = [
            FakeResponse(200, pow_challenge("tok-1")), FakeResponse(200, pow_challenge("tok-2")),
        ]
        site = self._site(vs_pow=True, credentials=[{"id": "c1", "type": "cookie", "value": "session=abc"}])
        result = await create_adapter(site, session, None, context(browser)).check_in()
        self.assertTrue(result.success, result.message)
        self.assertEqual(
            [pow_proof(call) for call in session.calls if "/checkin" in call["url"]],
            [("tok-1", POW_NONCE), ("tok-2", POW_NONCE)],
        )


if __name__ == "__main__":
    unittest.main()
