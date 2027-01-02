# -*- coding: utf-8 -*-
"""烽火联通 CU 平台（/cgi-bin/ajax）：离线自测，不联网。"""
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ontkit import fiberhome_cu


class FakeHttp:
    def __init__(self, pages, post_reply):
        self.pages = pages
        self.post_reply = post_reply
        self.posted = []
        self.paths = []

    def get(self, path, raw=False):
        self.paths.append(path)
        for needle, value in self.pages.items():
            if needle in path:
                return (json.dumps(value), 200)
        return "{}", 404

    def post_form(self, path, data):
        self.posted.append(data)
        return json.dumps(self.post_reply), 200


def make(pages, post_reply):
    c = fiberhome_cu.CuAjax("192.0.2.1")
    c.http = FakeHttp(pages, post_reply)
    return c


class PasswordDigestTests(unittest.TestCase):
    def test_sha256_lowercase_hex(self):
        self.assertEqual(fiberhome_cu.password_digest("Abc123!"),
                         hashlib.sha256(b"Abc123!").hexdigest())


class ParseJsonTests(unittest.TestCase):
    def test_bom_and_wrapping(self):
        self.assertEqual(fiberhome_cu._parse_json("\ufeff  {\"result\": \"1\"}  "),
                         {"result": "1"})

    def test_garbage_returns_empty(self):
        self.assertEqual(fiberhome_cu._parse_json("<html>login</html>"), {})


class RunTests(unittest.TestCase):
    pages = {
        "get_login_user": {"sessionid": "SID123", "ModelName": "HG6142A-C"},
        "get_username": {"common_user": "user", "admin_user": "CUAdmin",
                         "area_code": "Hubei", "status": "0", "result": "1"},
        "get_allwan_info": {"wan": [
            {"Name": "2_INTERNET_R_VID_49", "ConnectionType": "IP_Routed",
             "username": "04771234567@163.gd", "IPMode": "3"}]},
    }

    def test_login_sends_sha256_password(self):
        c = make(self.pages, {"result": "1", "sessionid": "NEW"})
        self.assertEqual(c.login("user", "secret"), "ok")
        sent = c.http.posted[0]
        self.assertEqual(sent["loginpd"],
                         hashlib.sha256(b"secret").hexdigest())
        self.assertEqual(sent["ajaxmethod"], "do_login")
        self.assertEqual(sent["username"], "user")
        self.assertEqual(sent["port"], "0")

    def test_run_reads_admin_user_and_wan_account(self):
        c = make(self.pages, {"result": "1"})
        res = c.run("user", "secret")
        self.assertTrue(res["ok"])
        self.assertEqual(res["model"], "HG6142A-C")
        self.assertEqual(res["admin_user"], "CUAdmin")
        self.assertEqual(res["common_user"], "user")
        joined = " ".join(v for _k, v in res["wan_creds"])
        self.assertIn("04771234567@163.gd", joined)

    def test_login_failure_reports_bad(self):
        c = make(self.pages, {"result": "0"})
        self.assertEqual(c.run("user", "wrong").get("reason"), "login_failed")

    def test_missing_endpoint_is_not_cu_ajax(self):
        c = make({}, {})
        self.assertFalse(c.run("user", "x")["ok"])


if __name__ == "__main__":
    unittest.main()


class TknTests(unittest.TestCase):
    """issue #46 评论：江苏版强制 tkn 存在且等于 User-Agent。"""

    def test_all_ajax_gets_carry_tkn(self):
        c = make(RunTests.pages, {"result": "1"})
        c.fingerprint()
        c.get_username()
        self.assertTrue(c.http.paths)
        for path in c.http.paths:
            self.assertIn("tkn=", path)


class LoginFallbackTests(unittest.TestCase):
    """do_login 响应不能直接判定时，走 get_login_user/is_logined/get_username 确认。"""

    def test_fallback_via_get_username(self):
        pages = {"get_login_user": {"sessionid": "S1"},
                 "get_username": {"common_user": "user", "admin_user": "CUAdmin"}}
        c = make(pages, {})
        self.assertEqual(c.login("user", "pw"), "ok")

    def test_fallback_via_is_logined(self):
        pages = {"get_login_user": {"sessionid": "S1"},
                 "is_logined": {"result": "1"}}
        c = make(pages, {})
        self.assertEqual(c.login("user", "pw"), "ok")

    def test_no_login_state_stays_bad(self):
        c = make({"get_login_user": {"sessionid": "S1"}}, {})
        self.assertEqual(c.login("user", "pw"), "bad")
