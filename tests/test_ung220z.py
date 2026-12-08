import types
import unittest
from unittest.mock import patch

import ung220z


class EnableTelnetTimeoutTests(unittest.TestCase):
    def test_enable_telnet_accepts_and_forwards_timeout(self):
        seen_timeouts = []

        def fake_http_get(url, timeout=8):
            seen_timeouts.append(timeout)
            return "TelnetSet Success!"

        with patch.object(ung220z, "http_get", side_effect=fake_http_get):
            ok = ung220z.enable_telnet(
                "192.0.2.1", "user", "pass", open_browser=False, timeout=12.5
            )

        self.assertTrue(ok)
        self.assertEqual(seen_timeouts, [12.5])

    def test_enable_telnet_default_timeout(self):
        seen_timeouts = []

        def fake_http_get(url, timeout=8):
            seen_timeouts.append(timeout)
            return "TelnetSet Success!"

        with patch.object(ung220z, "http_get", side_effect=fake_http_get):
            ok = ung220z.enable_telnet(
                "192.0.2.1", "user", "pass", open_browser=False
            )

        self.assertTrue(ok)
        self.assertEqual(seen_timeouts, [8])


class RunHuaweiTests(unittest.TestCase):
    def test_try_defaults_without_creds_skips_login(self):
        from ontkit import huawei

        calls = {"login": 0, "defaults": 0}

        class Fake:
            def __init__(self, *a, **k):
                pass

            def fingerprint(self):
                pass

            def detect_entry(self, user=None):
                return "/", "user"

            def login(self, *a):
                calls["login"] += 1
                return "bad"

            def try_default_accounts(self):
                calls["defaults"] += 1
                return None

        args = types.SimpleNamespace(user=None, password=None, try_defaults=True)
        with patch.object(huawei, "HuaweiWeb", Fake):
            rc = ung220z.run_huawei("192.0.2.1", args)

        self.assertEqual(rc, 4)
        self.assertEqual(calls["login"], 0, "空账号不应发登录请求")
        self.assertEqual(calls["defaults"], 1)


if __name__ == "__main__":
    unittest.main()
