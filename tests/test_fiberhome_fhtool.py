# -*- coding: utf-8 -*-
"""烽火 /fh_tool/api + Telnet 工厂模式：离线自测，不联网。"""
import base64
import hashlib
import json
import os
import sys
import unittest
from unittest import mock

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ontkit import fiberhome_fhtool as ft

MAC = "AA:BB:CC:DD:EE:FF"
MACC = "AABBCCDDEEFF"


def aes_decrypt(key, iv, b64_text):
    raw = base64.b64decode(b64_text)
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(raw) + dec.finalize()
    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    plain = unpadder.update(padded) + unpadder.finalize()
    return plain.decode("utf-8")


class CryptoTests(unittest.TestCase):
    def test_key_iv_derivation_matches_protocol(self):
        digest = hashlib.sha256(MACC.encode("ascii")).hexdigest()
        key = "".join(digest[2 * i + 2] for i in range(16)).encode("ascii")
        iv = "".join(digest[3 * i + 3] for i in range(16)).encode("ascii")
        self.assertEqual(ft.derive_key_iv(MAC), (key, iv))
        self.assertEqual(len(key), 16)
        self.assertEqual(len(iv), 16)

    def test_encrypt_payload_pkcs7_base64(self):
        encrypted = ft.encrypt_payload(MAC, {"index": "1", "func": "TelnetEnable"})
        key, iv = ft.derive_key_iv(MAC)
        plain = aes_decrypt(key, iv, encrypted)
        self.assertEqual(json.loads(plain), {"index": "1", "func": "TelnetEnable"})

    def test_encrypt_payload_padding_on_block_boundary(self):
        payload = {"index": "1", "func": "GetDevInfo" + " " * 8}
        plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        encrypted = ft.encrypt_payload(MAC, payload)
        key, iv = ft.derive_key_iv(MAC)
        self.assertEqual(aes_decrypt(key, iv, encrypted), plaintext)

    def test_decrypt_plain_json_response(self):
        self.assertEqual(
            ft.decrypt_payload(MAC, '{"index":"1","result":0}'),
            {"index": "1", "result": 0},
        )
        self.assertEqual(
            ft.decrypt_payload(MAC, b'\xef\xbb\xbf{"result":0}'),
            {"result": 0},
        )

    def test_decrypt_encrypted_response(self):
        encrypted = ft.encrypt_payload(MAC, {"index": "1", "result": 0})
        self.assertEqual(ft.decrypt_payload(MAC, encrypted), {"index": "1", "result": 0})

    def test_invalid_mac_is_rejected(self):
        for bad in ("AA:BB:CC", "", "not-a-mac"):
            with self.assertRaises(ValueError):
                ft.normalize_mac(bad)
        for raw in ("aa-bb-cc-dd-ee-ff", "AABBCCDDEEFF", "AA:BB:CC:DD:EE:FF"):
            self.assertEqual(ft.normalize_mac(raw), MACC)

    def test_unknown_api_method_is_rejected(self):
        with self.assertRaises(ValueError):
            ft.api_payload("RestoreDefaultSettings")


class FakeHttp:
    def __init__(self):
        self.posts = []

    def post(self, path, body, raw=False, ctype=None):
        request = ft.decrypt_payload(MAC, body)
        self.posts.append((path, request, ctype))
        func = request.get("func")
        if func == "TelnetEnable":
            return b'{"index":"1","result":0}', 200
        if func == "GetDevInfo":
            reply = ft.encrypt_payload(MAC, {"index": "1", "result": 0, "Model": "HG6540A"})
            return reply.encode(), 200
        if func == "GetTelnetInfo":
            return ft.encrypt_payload(MAC, {"index": "1", "result": 0, "telnet": "1"}), 200
        return b"", 404


class ApiTests(unittest.TestCase):
    def make(self):
        dev = ft.FHTool("192.0.2.1", 8080)
        dev.http = FakeHttp()
        return dev

    def test_call_encrypts_payload_and_decodes_response(self):
        dev = self.make()
        data, status = dev.call(MAC, "GetDevInfo")
        self.assertEqual(status, 200)
        self.assertEqual(data["Model"], "HG6540A")
        path, request, ctype = dev.http.posts[0]
        self.assertEqual(path, "/fh_tool/api")
        self.assertEqual(ctype, "text/plain")
        self.assertEqual(request, {"index": "1", "func": "GetDevInfo"})

    def test_telnet_enable_request_and_result(self):
        dev = self.make()
        self.assertTrue(dev.enable_telnet(MAC))
        _, request, _ = dev.http.posts[0]
        self.assertEqual(
            request, {"index": "1", "func": "TelnetEnable", "telnet": "1"}
        )

    def test_telnet_enable_failure(self):
        dev = self.make()
        dev.http = FakeHttp()
        with mock.patch.object(dev, "call", return_value=({"result": 1}, 200)):
            self.assertFalse(dev.enable_telnet(MAC))

    def test_fingerprint_uses_read_only_method(self):
        dev = self.make()
        hit, data = dev.fingerprint(MAC)
        self.assertTrue(hit)
        self.assertEqual(data["telnet"], "1")
        self.assertEqual(dev.http.posts[-1][1]["func"], "GetTelnetInfo")


class FakeTelnet:
    instances = []
    fail_first = 0

    def __init__(self, host, port, timeout=8):
        if FakeTelnet.fail_first > 0:
            FakeTelnet.fail_first -= 1
            raise ConnectionError("simulated abort")
        self.buf = "login: "
        self.sent = []
        self.state = "login"
        self.user = ""
        self.closed = False
        FakeTelnet.instances.append(self)

    def login(self, user, passwords, timeout=8):
        if user == "telnetadmin" and passwords == ["FH-nE7jA%5mDDEEFF"]:
            self.user = user
            self.buf = "$ "
            return True
        return False

    def send(self, line, crlf=True):
        self.sent.append(line)
        if line == "telnetadmin":
            self.buf = "Password: "
        elif line == "FH-nE7jA%5mDDEEFF":
            self.buf = "$ "
        elif line == "su":
            self.buf = "Password: "
        elif line == "Fh@DDEEFF":
            self.buf = "# "
        elif line == "load_cli factory":
            self.buf = "Config\\factorydir#"
        elif line == "show admin_name":
            self.buf = "Success! admin_name=telecomadmin\n"
        elif line == "show admin_pwd":
            self.buf = "Success! admin_pwd=telecomadmin123\n"

    def read_until_any(self, tokens, timeout=10):
        for token in tokens:
            if token in self.buf:
                return token
        return None

    def read_for(self, seconds=2.0):
        return self.buf

    def close(self):
        self.closed = True


class RunTests(unittest.TestCase):
    def setUp(self):
        FakeTelnet.instances = []
        FakeTelnet.fail_first = 0

    def test_run_enables_telnet_su_factory_and_reads_credentials(self):
        dev = ft.FHTool("192.0.2.1", 8080)
        dev.http = FakeHttp()
        with mock.patch.object(ft, "Telnet", FakeTelnet), \
             mock.patch.object(ft.time, "sleep", lambda *_: None):
            res = dev.run(MAC)

        self.assertTrue(res["ok"])
        self.assertEqual(res["admin_user"], "telecomadmin")
        self.assertEqual(res["admin_pwd"], "telecomadmin123")
        self.assertEqual(res["telnet_user"], "telnetadmin")
        self.assertEqual(dev.http.posts[0][1]["func"], "TelnetEnable")
        tn = FakeTelnet.instances[0]
        self.assertEqual(
            [c for c in tn.sent if not c.startswith("show")],
            ["telnetadmin", "FH-nE7jA%5mDDEEFF", "su", "Fh@DDEEFF", "load_cli factory"],
        )
        self.assertIn("show admin_name", tn.sent)
        self.assertIn("show admin_pwd", tn.sent)
        self.assertTrue(tn.closed)

    def test_run_reports_enable_failure(self):
        dev = ft.FHTool("192.0.2.1", 8080)
        with mock.patch.object(dev, "enable_telnet", return_value=False):
            res = dev.run(MAC)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "enable_telnet_failed")

    def test_run_does_not_preflight_probe_telnet_port(self):
        dev = ft.FHTool("192.0.2.1", 8080)
        dev.http = FakeHttp()
        with mock.patch.object(dev, "_port_open", side_effect=AssertionError("不应探测 23 端口")), \
             mock.patch.object(ft, "Telnet", FakeTelnet), \
             mock.patch.object(ft.time, "sleep", lambda *_: None):
            res = dev.run(MAC)
        self.assertTrue(res["ok"])
        self.assertEqual(dev.http.posts[0][1]["func"], "TelnetEnable")

    def test_run_retries_when_telnet_connection_aborts(self):
        dev = ft.FHTool("192.0.2.1", 8080)
        dev.http = FakeHttp()
        FakeTelnet.fail_first = 1
        with mock.patch.object(ft, "Telnet", FakeTelnet), \
             mock.patch.object(ft.time, "sleep", lambda *_: None):
            res = dev.run(MAC)
        self.assertTrue(res["ok"])
        self.assertEqual(len(FakeTelnet.instances), 1)

    def test_query_skips_echo_and_prompt(self):
        class FakeTn:
            buf = ""

            def send(self, line):
                pass

            def read_for(self, seconds=1.5):
                return (
                    "Config\\factorydir# show admin_pwd\n"
                    "Success! admin_pwd=p@ss=with=equals\n"
                    "Config\\factorydir#"
                )

        self.assertEqual(ft.FHTool._query(FakeTn(), "show admin_pwd"), "p@ss=with=equals")

    def test_query_rejects_unknown_command(self):
        class FakeTn:
            buf = ""

            def send(self, line):
                pass

            def read_for(self, seconds=1.5):
                return "% Unknown command.\nConfig\\factorydir#"

        self.assertEqual(ft.FHTool._query(FakeTn(), "show admin_pwd"), "")


if __name__ == "__main__":
    unittest.main()
