# -*- coding: utf-8 -*-
"""烽火流程的离线回归：MAC 偏移与 telnetenable 结果判定。

关注两个真机上踩过的坑：
  * telnetenable.cgi 失败也回 HTTP 200，只有页面里的 if( '1' == '1' ) 才算成功
  * key 可能是标签 MAC 的 +1（br0 / LAN 口），端口可能是 80 而不是 8080
"""
import unittest
from unittest.mock import patch

from ontkit import fiberhome as fh


class MacOffsetTests(unittest.TestCase):
    def test_plus_one(self):
        self.assertEqual(fh._offset_mac("28563A100C00", 1), "28563A100C01")

    def test_wraps_at_ff(self):
        self.assertEqual(fh._offset_mac("AABBCCDDEEFF", 1), "AABBCCDDEE00")

    def test_minus_one_wraps(self):
        self.assertEqual(fh._offset_mac("AABBCCDDEE00", -1), "AABBCCDDEEFF")


class NormalizeTests(unittest.TestCase):
    def test_formats(self):
        for raw in ("AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff", "aabbccddeeff"):
            self.assertEqual(fh.FiberHome.normalize_mac(raw), "AABBCCDDEEFF")

    def test_rejects_short(self):
        with self.assertRaises(ValueError):
            fh.FiberHome.normalize_mac("AA:BB:CC")


OK_BODY = (
    "<script>if( '1' == '1' ){ if ( '1' == '1' )"
    "{ document.writeln('telnet开启'); } }</script>"
)
FAIL_BODY = (
    "<script>if( '0' == '1' ){ if ( '1' == '0' )"
    "{ document.writeln('telnet关闭'); } }</script>"
)


class _FakeHttp:
    """按 base URL 与 key 决定应答，模拟「只有 80 端口 + br0 MAC 才成功」。"""

    calls = []
    good_port = 80
    good_key = "AABBCCDDEE01"

    def __init__(self, base, timeout=8):
        self.base = base
        self.port = int(base.rsplit(":", 1)[1])

    def get(self, path, raw=False):
        key = path.rsplit("key=", 1)[-1]
        _FakeHttp.calls.append((self.port, key))
        ok = self.port == _FakeHttp.good_port and key == _FakeHttp.good_key
        return (OK_BODY if ok else FAIL_BODY), 200


class EnableTelnetTests(unittest.TestCase):
    def setUp(self):
        _FakeHttp.calls = []
        self.patch = patch.object(fh, "Http", _FakeHttp)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def test_200_is_not_success(self):
        dev = fh.FiberHome("192.0.2.1", 8080)
        self.assertFalse(dev._enable_on(8080, "AABBCCDDEE00"))

    def test_falls_back_to_br0_mac_and_port_80(self):
        dev = fh.FiberHome("192.0.2.1", 8080)
        self.assertEqual(dev.enable_telnet("AA:BB:CC:DD:EE:00"), (80, "AABBCCDDEE01"))
        # 标签 MAC 先试，命中即停：-1 候选不应被发出去
        self.assertEqual(_FakeHttp.calls[0], (8080, "AABBCCDDEE00"))
        self.assertNotIn("AABBCCDDEEFF", [key for _, key in _FakeHttp.calls])

    def test_all_candidates_fail_returns_none(self):
        _FakeHttp.good_key = "FFFFFFFFFFFF"
        try:
            dev = fh.FiberHome("192.0.2.1", 8080)
            self.assertIsNone(dev.enable_telnet("AA:BB:CC:DD:EE:00"))
        finally:
            _FakeHttp.good_key = "AABBCCDDEE01"


if __name__ == "__main__":
    unittest.main()
