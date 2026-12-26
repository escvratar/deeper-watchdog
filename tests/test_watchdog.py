"""Tests of the risky parts: page downloads, settings, sign-in, mail, a check without Deeper's rules.
No network, no Deeper, no mail server: `python3 -m unittest discover tests`."""
import base64
import http.client
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

DATA = tempfile.mkdtemp(prefix="dw-test-")
os.environ.update(DATA_DIR=DATA, DEEPER_HOST="127.0.0.1", DEEPER_PASS="", SMTP_ENABLED="false", WEB_PASSWORD="")
_spec = importlib.util.spec_from_file_location(
    "dw", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "deeper_watchdog.py"))
dw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dw)


def body_of(server_bytes):
    a, b = socket.socketpair()
    a.sendall(server_bytes)
    a.close()
    try:
        return dw.read_body(b, b"", 64 * 1024, 3)
    finally:
        b.close()


class ReadBody(unittest.TestCase):
    HEAD = b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n"

    def test_cut_short_is_a_stall(self):
        stall = body_of(self.HEAD + b"x" * 1000)
        self.assertIsInstance(stall, dw.Stall)
        self.assertTrue(stall.sized)

    def test_whole_page(self):
        self.assertIsNone(body_of(self.HEAD + b"x" * 50000))

    def test_unsized_page_ends_with_the_connection(self):
        self.assertIsNone(body_of(b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 1000))

    def test_chunked_end(self):
        self.assertIsNone(body_of(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"))


class Settings(unittest.TestCase):
    def test_bounds(self):
        self.assertEqual(dw.parse_setting("MAX_LATENCY_MS", "100"), 100)
        with self.assertRaises(ValueError):
            dw.parse_setting("MAX_LATENCY_MS", "99")
        with self.assertRaises(ValueError):
            dw.parse_setting("CHECK_METHOD", "ping")
        self.assertIs(dw.parse_setting("SMTP_ENABLED", "yes"), True)


class LoginLimit(unittest.TestCase):
    def setUp(self):
        dw.LOGIN_FAILS.clear()
        dw.set_password("right-password")

    def test_blocked_after_wrong_passwords(self):
        for _ in range(dw.LOGIN_MAX_FAILS):
            self.assertFalse(dw.checked_password("10.0.0.9", "wrong"))
        # Even the right password waits now, and other addresses don't
        self.assertFalse(dw.checked_password("10.0.0.9", "right-password"))
        self.assertTrue(dw.checked_password("10.0.0.8", "right-password"))

    def test_block_ends(self):
        for _ in range(dw.LOGIN_MAX_FAILS):
            dw.checked_password("10.0.0.7", "wrong")
        with mock.patch.object(dw.time, "time", return_value=dw.time.time() + dw.LOGIN_LOCK_SECONDS + 1):
            self.assertTrue(dw.checked_password("10.0.0.7", "right-password"))


class WebServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        dw.LOGIN_FAILS.clear()
        dw.set_password("right-password")
        cls.server = dw.ThreadingHTTPServer(("127.0.0.1", 0), dw.SettingsHandler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def post(self, path, body, ctype="application/json", password="right-password"):
        con = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        auth = base64.b64encode(f"x:{password}".encode()).decode()
        con.request("POST", path, json.dumps(body), {"Content-Type": ctype, "Authorization": "Basic " + auth})
        r = con.getresponse()
        data = r.read()
        con.close()
        return r.status, data

    def test_json_type_not_just_mentioned(self):
        status, _ = self.post("/api/logout", {}, ctype="text/plain; x=application/json")
        self.assertEqual(status, 415)

    def test_password_change_needs_current_password(self):
        status, _ = self.post("/api/password", {"password": "new-password"})
        self.assertEqual(status, 403)
        status, _ = self.post("/api/password", {"old_password": "right-password", "password": "new-password"})
        self.assertEqual(status, 200)
        self.assertTrue(dw.password_ok("new-password"))
        dw.set_password("right-password")

    def test_non_ascii_env_password(self):
        with mock.patch.object(dw, "WEB_PASSWORD", "секретный-пароль"):
            self.assertTrue(dw.password_ok("секретный-пароль"))
            self.assertFalse(dw.password_ok("другой-пароль"))

    def test_legacy_pbkdf2_iterations_supported(self):
        salt = "00" * 16
        legacy_hash = dw.hash_password("legacy-pass", salt, dw.LEGACY_PBKDF2_ITERS)
        with mock.patch.object(dw, "WEB_PASSWORD", ""), \
                mock.patch.object(dw, "load_auth", return_value={"salt": salt, "hash": legacy_hash, "sessions": {}}):
            self.assertTrue(dw.password_ok("legacy-pass"))
            self.assertFalse(dw.password_ok("wrong-pass"))

    def test_body_size_limits(self):
        con = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        con.putrequest("POST", "/api/login")
        con.putheader("Content-Type", "application/json")
        con.putheader("Content-Length", str(dw.MAX_BODY_BYTES + 1))
        con.endheaders()
        r = con.getresponse()
        r.read()
        con.close()
        self.assertEqual(r.status, 413)

        con = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        con.putrequest("POST", "/api/login")
        con.putheader("Content-Type", "application/json")
        con.putheader("Content-Length", "-5")
        con.endheaders()
        r = con.getresponse()
        r.read()
        con.close()
        self.assertEqual(r.status, 400)

    def test_security_headers(self):
        con = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        con.request("GET", "/")
        r = con.getresponse()
        r.read()
        hdrs = dict(r.getheaders())
        con.close()
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("Referrer-Policy"), "same-origin")
        self.assertIn("frame-ancestors 'none'", hdrs.get("Content-Security-Policy", ""))

    def test_session_expiration_and_pruning(self):
        now = 1_800_000_000
        old_ts = now - dw.SESSION_DAYS * 86400 - 10
        fresh_ts = now - 60
        data = {"sessions": {"old": old_ts, "fresh": fresh_ts, "bad": "oops"}}
        dw.prune_sessions(data, now=now)
        self.assertEqual(data["sessions"], {"fresh": fresh_ts})

    def test_secure_cookie_behind_https_proxy(self):
        con = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        con.request("POST", "/api/login", json.dumps({"password": "right-password"}),
                    {"Content-Type": "application/json", "X-Forwarded-Proto": "https"})
        r = con.getresponse()
        r.read()
        set_cookie = r.getheader("Set-Cookie", "")
        con.close()
        self.assertEqual(r.status, 200)
        self.assertIn("Secure", set_cookie)


class Mail(unittest.TestCase):
    def test_certificate_is_checked(self):
        settings = dict(SMTP_ENABLED=True, SMTP_HOST="smtp.example.com", SMTP_PORT=465, SMTP_USE_SSL=True,
                        SMTP_USER="u", SMTP_PASS="p", SMTP_FROM="u@example.com", SMTP_TO="me@example.com")
        with mock.patch.multiple(dw, **settings), mock.patch.object(dw.smtplib, "SMTP_SSL") as smtp:
            self.assertTrue(dw.send_email_notification("s", "b"))
        ctx = smtp.call_args.kwargs["context"]
        self.assertEqual(ctx.verify_mode, dw.ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        settings.update(SMTP_PORT=587, SMTP_USE_SSL=False)
        with mock.patch.multiple(dw, **settings), mock.patch.object(dw.smtplib, "SMTP") as smtp:
            self.assertTrue(dw.send_email_notification("s", "b"))
        ctx = smtp.return_value.starttls.call_args.kwargs["context"]
        self.assertEqual(ctx.verify_mode, dw.ssl.CERT_REQUIRED)


class FakeClient:
    """Deeper that lists a tunnel with nodes but fails to give its Smart Route rules."""

    def list_tunnels(self):
        return [{"tunnelCode": "NL", "activeNum": 3, "activeIp": "1.2.3.4"}]

    def get_routed_domains(self, strict=False):
        if strict:
            raise RuntimeError("timeout")
        return {}

    def get_whitelist_domains(self):
        raise RuntimeError("timeout")


class CheckWithoutRules(unittest.TestCase):
    def test_failures_are_kept(self):
        state = os.path.join(DATA, "fails-test.json")
        with open(state, "w") as f:
            json.dump({"NL": 1}, f)
        dw.GREEN_SINCE.pop("NL", None)
        dw.run_watchdog_iteration(FakeClient(), state_file=state)
        with open(state) as f:
            self.assertEqual(json.load(f), {"NL": 1})
        self.assertNotIn("NL", dw.GREEN_SINCE)
        self.assertIn("Smart Route", dw.STATUS["error"])


class BestMode(unittest.TestCase):
    KEY = "group:Example"
    TUNNELS = [{"tunnelCode": c, "activeNum": 2, "activeIp": ip} for c, ip in (("NL", "1.1.1.1"), ("US", "2.2.2.2"))]

    def setUp(self):
        self.patch = mock.patch.multiple(dw, PREFERRED_TUNNELS=self.KEY + "=NL,US", BEST_PREFERRED=False,
                                         BEST_SERVICES="", BEST_CHECK_MINUTES=60)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        dw.STATUS["tunnels"].clear()
        dw.ROUTES["all_tunnels"] = [{"code": t["tunnelCode"], "nodes": 2, "ip": t["activeIp"]} for t in self.TUNNELS]
        now = dw.time.time()
        dw.AUTO_STATE["best"][self.KEY] = {"at": now, "scores": {
            "NL": {"ms": 900, "loss": 0, "ip": "1.1.1.1", "at": now}, "US": {"ms": 200, "loss": 0, "ip": "2.2.2.2", "at": now}}}
        self.addCleanup(dw.AUTO_STATE["best"].pop, self.KEY, None)

    def test_ladder_takes_the_list_order(self):
        self.assertEqual(dw.next_target(self.KEY, "SG", self.TUNNELS), "NL")

    def test_best_takes_the_fastest_measured(self):
        dw.BEST_SERVICES = self.KEY
        self.assertEqual(dw.next_target(self.KEY, "SG", self.TUNNELS), "US")
        dw.BEST_SERVICES, dw.BEST_PREFERRED = "", True
        self.assertEqual(dw.next_target(self.KEY, "SG", self.TUNNELS), "US")

    def test_list_exhausted_ladder_goes_anywhere_best_stays_in_list(self):
        tunnels = self.TUNNELS + [{"tunnelCode": "SG", "activeNum": 2, "activeIp": "3.3.3.3"}]
        self.assertEqual(dw.next_target(self.KEY, {"NL", "US"}, tunnels), "SG")
        dw.BEST_PREFERRED = True
        self.assertIsNone(dw.next_target(self.KEY, {"NL", "US"}, tunnels))

    def test_scores_of_another_node_or_stale_dont_count(self):
        dw.BEST_PREFERRED = True
        dw.ROUTES["all_tunnels"][1]["ip"] = "9.9.9.9"
        self.assertEqual(dw.next_target(self.KEY, "SG", self.TUNNELS), "NL")
        dw.ROUTES["all_tunnels"][1]["ip"] = "2.2.2.2"
        dw.AUTO_STATE["best"][self.KEY]["scores"]["US"]["at"] -= 3 * 3600
        self.assertEqual(dw.next_target(self.KEY, "SG", self.TUNNELS), "NL")

    def test_measure_moves_only_when_clearly_better(self):
        class Apps:
            tunnel, moves = "NL", []

            def list_tunnels(_):
                return BestMode.TUNNELS

            def get_apps(c):
                return {"example": {"tunnel": c.tunnel, "website": "https://example.com"}}

            def set_app_tunnel(c, app, t):
                c.moves.append(t)
                c.tunnel = t
                return True

            def get_routed_domains(_):
                return {}

            def refresh_apps_cache(_):
                return {}

            def get_whitelist_domains(_):
                return []

        key = "app:example"
        client = Apps()
        ms = {"NL": 900, "US": 200}
        with mock.patch.multiple(dw, PREFERRED_TUNNELS=key + "=NL,US", BEST_PREFERRED=True, ROUTE_SETTLE=0, APPS="example"), \
                mock.patch.object(dw, "measure_urls", lambda urls, n, tcp: {"ms": ms[client.tunnel], "loss": 0, "errors": 0, "status": 200}), \
                mock.patch.object(dw, "save_auto_state"), mock.patch.object(dw, "log_event"):
            dw.measure_preferred(client, key)
            self.assertEqual(client.moves, ["US", "NL", "US"])  # Measured, put back, moved
            ms["NL"] = 250
            client.moves.clear()
            dw.measure_preferred(client, key)
            self.assertEqual((client.moves, client.tunnel), (["NL", "US"], "US"))  # Not clearly better: stays
            # Its own tunnel is measured even on a node it once had to leave: else there is nothing to compare with
            ms["NL"] = 900
            client.moves.clear()
            dw.AUTO_STATE["bad_ips"][key] = {"US": {"2.2.2.2": dw.time.time()}}
            dw.AUTO_STATE["moved_at"].pop(key, None)
            client.tunnel = "NL"
            ms["US"] = 200
            dw.measure_preferred(client, key)
            self.assertEqual(client.tunnel, "NL")  # US is on a bad node for it: not measured, not taken
            ms["NL"], ms["US"] = 900, 900
            client.tunnel = "US"
            client.moves.clear()
            ms["NL"] = 200
            dw.measure_preferred(client, key)
            self.assertEqual((client.moves, client.tunnel), (["NL", "US", "NL"], "NL"))  # Measured in US, moved
        dw.AUTO_STATE["bad_ips"].pop(key, None)
        dw.AUTO_STATE["best"].pop(key, None)
        dw.AUTO_STATE["moved_at"].pop(key, None)

    def test_asked_now_goes_first_even_when_held(self):
        dw.BEST_PREFERRED = True
        dw.BEST_NOW.add(self.KEY)
        with mock.patch.dict(dw.AUTO_STATE["moved_at"], {self.KEY: dw.time.time()}):
            self.assertEqual(dw.best_due(), self.KEY)
        self.assertIsNone(dw.best_due())

    def test_best_gain_is_smaller_than_autos(self):
        p = {"BS": {"ms": 150, "loss": 0, "status": 200}, "NL": {"ms": 62, "loss": 0, "status": 200},
             "HK": {"ms": 140, "loss": 0, "status": 200}}
        self.assertIsNone(dw.pick_better_tunnel(p, "BS"))  # 88 ms: not enough for Auto
        self.assertEqual(dw.pick_better_tunnel(p, "BS", dw.BEST_MIN_GAIN_MS), "NL")
        del p["NL"]
        self.assertIsNone(dw.pick_better_tunnel(p, "BS", dw.BEST_MIN_GAIN_MS))  # 10 ms: stays

    def test_due_after_the_interval(self):
        dw.BEST_PREFERRED = True
        self.assertIsNone(dw.best_due())
        dw.AUTO_STATE["best"][self.KEY]["at"] -= 3601
        with mock.patch.dict(dw.AUTO_STATE["moved_at"], clear=True):
            self.assertEqual(dw.best_due(), self.KEY)


class AppsPicker(unittest.TestCase):
    def test_case_insensitive_app_resolution(self):
        apps = {
            "instagram": {"tunnel": "CA", "website": "https://www.instagram.com/"},
            "chatGpt": {"tunnel": "NL", "website": "https://chat.openai.com/"},
            "whatsApp": {"tunnel": "LL", "website": "https://www.whatsapp.com/"},
        }
        self.assertEqual(dw.resolve_app_key("chatgpt", apps), "chatGpt")
        self.assertEqual(dw.resolve_app_key("CHATGPT", apps), "chatGpt")
        self.assertEqual(dw.resolve_app_key("whatsapp", apps), "whatsApp")
        self.assertIsNone(dw.resolve_app_key("unknownApp", apps))
        self.assertEqual(
            dw.normalize_apps_setting("instagram, chatgpt, ChatGPT, whatsapp", apps),
            "instagram,chatGpt,whatsApp",
        )

    def test_refresh_apps_cache_resolves_camel_case(self):
        class FakeClient(dw.DeeperClient):
            def __init__(self):
                pass
            def get_apps(self):
                return {
                    "instagram": {"tunnel": "CA", "website": "https://www.instagram.com/", "recommendedTunnels": ["US"]},
                    "chatGpt": {"tunnel": "NL", "website": "https://chat.openai.com/", "recommendedTunnels": ["US"]},
                }
            def list_tunnels(self):
                return [{"tunnelCode": "NL", "activeNum": 2, "activeIp": "1.2.3.4"}]

        old_apps = dw.APPS
        old_routes_apps = list(dw.ROUTES["apps"])
        old_all_apps = list(dw.ROUTES.get("all_apps", []))
        try:
            dw.APPS = "instagram,chatgpt"
            FakeClient().refresh_apps_cache()
            self.assertEqual([a["app"] for a in dw.ROUTES["apps"]], ["instagram", "chatGpt"])
            self.assertEqual(len(dw.ROUTES["all_apps"]), 2)
        finally:
            dw.APPS = old_apps
            dw.ROUTES["apps"] = old_routes_apps
            dw.ROUTES["all_apps"] = old_all_apps


if __name__ == "__main__":
    unittest.main()
