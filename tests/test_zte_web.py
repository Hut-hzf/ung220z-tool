# -*- coding: utf-8 -*-
"""zte_web 的离线自测：不联网，用假的 Telnet 会话校验 shell 输出解析。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ontkit import zte_web


class FakeTelnet:
    """只回放 shell 输出：run() 按命令里的特征串返回预置文本。"""

    def __init__(self, outputs):
        self.outputs = outputs
        self.commands = []

    def run(self, cmd, timeout=12):
        self.commands.append(cmd)
        for needle, out in self.outputs:
            if needle in cmd:
                return out
        return ""


class DecryptConfigTests(unittest.TestCase):
    def test_ls_error_output_is_not_success(self):
        """ls 的报错也落在 pty 上，非空输出不代表解密文件真的存在。"""
        tn = FakeTelnet([("ls /tmp/debug-decry-cfg",
                          "ls: /tmp/debug-decry-cfg: No such file or directory")])
        self.assertFalse(zte_web.decrypt_config(tn))

    def test_existing_file_is_success(self):
        tn = FakeTelnet([("test -s /tmp/debug-decry-cfg", "__OK__")])
        self.assertTrue(zte_web.decrypt_config(tn))


if __name__ == "__main__":
    unittest.main()
