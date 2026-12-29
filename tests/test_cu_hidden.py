# -*- coding: utf-8 -*-
"""联通 hidden_cmd.gch 免登录命令页离线自测（issue #87）。"""
import base64
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ontkit import cu_hidden

PAGE = ('<html><form method="post">'
        '<input name="submit_cmds"><input name="IF_ACTION" value="ExecuteCommand">'
        '<textarea id="cmd_result">%s</textarea></form></html>')

XML = ('<Tbl name="DevAuthInfo"><Row No="1">'
       '<DM name="User" val="CUAdmin"/><DM name="Pass" val="CUAdmin123"/><DM name="Level" val="1"/>'
       '</Row></Tbl>'
       '<Tbl name="WANCPPP"><Row No="1">'
       '<DM name="UserName" val="04771234567"/><DM name="Password" val="pppoe123"/>'
       '</Row></Tbl>'
       '<Tbl name="TelnetUser"><Row No="1">'
       '<DM name="Username" val="CMCCAdmin"/><DM name="Password" val="tel123"/>'
       '</Row></Tbl>'
       '<Tbl name="WLANPSK"><Row No="1">'
       '<DM name="ViewName" val="CMCC-5G"/><DM name="KeyPassphrase" val="wifi123"/>'
       '</Row></Tbl>')


class FakeHttp:
    def __init__(self, page):
        self.page = page
        self.posts = []

    def get(self, path, raw=False):
        return self.page, 200

    def post_form(self, path, data):
        self.posts.append((path, data))
        return self.page, 200


class TextareaTests(unittest.TestCase):
    def test_extracts_and_unescapes(self):
        page = PAGE % "a &lt; b\nline2"
        self.assertEqual(cu_hidden._textarea(page), "a < b\nline2")

    def test_missing_returns_empty(self):
        self.assertEqual(cu_hidden._textarea("<html></html>"), "")


class HiddenCmdTests(unittest.TestCase):
    def test_pwd_is_url_encoded(self):
        c = cu_hidden.HiddenCmd("192.0.2.1")
        self.assertTrue(c.path.startswith("/hidden_cmd.gch?pwd="))
        self.assertIn("aDm8H%25MdA", c.path)

    def test_fingerprint(self):
        c = cu_hidden.HiddenCmd("192.0.2.1")
        c.http = FakeHttp(PAGE % "ok")
        self.assertTrue(c.fingerprint())

    def test_fingerprint_rejects_plain_page(self):
        c = cu_hidden.HiddenCmd("192.0.2.1")
        c.http = FakeHttp("<html>login</html>")
        self.assertFalse(c.fingerprint())

    def test_run_posts_command(self):
        c = cu_hidden.HiddenCmd("192.0.2.1")
        c.http = FakeHttp(PAGE % "result-text")
        self.assertEqual(c.run("id"), "result-text")
        path, data = c.http.posts[0]
        self.assertEqual(path, c.path)
        self.assertEqual(data["submit_cmds"], "id")
        self.assertEqual(data["IF_ACTION"], "ExecuteCommand")


class ReadFileTests(unittest.TestCase):
    def test_chunked_base64_reassembly(self):
        c = cu_hidden.HiddenCmd("192.0.2.1")
        payload = bytes(range(256)) * 20
        b64 = base64.b64encode(payload).decode()

        def fake_run(cmd):
            if "wc -c" in cmd:
                return str(len(b64))
            m = re.search(r"skip=(\d+) count=(\d+)", cmd)
            skip, count = int(m.group(1)), int(m.group(2))
            return b64[skip:skip + count]

        c.run = fake_run
        self.assertEqual(c.read_file_b64("/tmp/x"), payload)

    def test_empty_chunk_fails(self):
        c = cu_hidden.HiddenCmd("192.0.2.1")
        c.run = lambda cmd: "100" if "wc -c" in cmd else ""
        self.assertIsNone(c.read_file_b64("/tmp/x"))


class ParseCredentialsTests(unittest.TestCase):
    def test_extracts_all_tables(self):
        creds = cu_hidden.parse_credentials(XML)
        self.assertEqual(creds["web"], [("CUAdmin", "CUAdmin123", "1")])
        self.assertEqual(creds["telnet"], [("CMCCAdmin", "tel123")])
        self.assertEqual(creds["pppoe"], [("04771234567", "pppoe123")])
        self.assertEqual(creds["wifi"], [("CMCC-5G", "wifi123")])


if __name__ == "__main__":
    unittest.main()
