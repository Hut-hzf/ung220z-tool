# -*- coding: utf-8 -*-
"""ontkit.core Telnet 的离线自测：用本机 socketpair 模拟设备侧 pty 回显与分片输出。"""
import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ontkit import core


def _make_telnet_pair():
    client_sock, server_sock = socket.socketpair()
    tn = core.Telnet.__new__(core.Telnet)
    tn.s = client_sock
    try:
        tn.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    except OSError:
        pass
    tn.s.setblocking(False)
    tn.buf = ""
    return tn, server_sock


def _recv_line(sock, buf=b""):
    while b"\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            return buf, b""
        buf += chunk
    line, rest = buf.split(b"\n", 1)
    return line + b"\n", rest


class ParseTests(unittest.TestCase):
    def test_iac_escaped_ff_is_preserved(self):
        """Telnet 规范中 0xFF 0xFF 表示字面量 0xFF，不能静默吞掉。"""
        raw = bytes([ord("A"), core.IAC, core.IAC, ord("B"),
                     core.IAC, core.DO, 1, core.IAC, core.WILL, 3])
        txt, rep = core._parse(raw)
        self.assertEqual(txt, b"A\xffB".decode("utf-8", "replace"))
        self.assertEqual(rep, bytes([core.IAC, core.WONT, 1, core.IAC, core.DONT, 3]))


class TelnetRunTests(unittest.TestCase):
    def test_pty_echo_does_not_truncate_slow_output(self):
        """慢命令尚未结束时 pty 会先回显 echo marker，不能在回显处提前截断。"""
        tn, srv = _make_telnet_pair()

        def pty_server():
            try:
                cmd_line, rest = _recv_line(srv)
                srv.sendall(cmd_line + b"first_line\r\n")
                echo_line, _ = _recv_line(srv, rest)
                # pty 收到输入立即回显，此时命令后半段尚未输出
                srv.sendall(echo_line)
                time.sleep(0.08)
                tag = echo_line.strip().split(b" ", 1)[1]
                srv.sendall(b"s2@We3%Dc#\r\n$ " + tag + b"\r\n$ ")
            finally:
                srv.close()

        t = threading.Thread(target=pty_server)
        t.start()
        try:
            out = tn.run("cat /tmp/cfg", timeout=1.5)
        finally:
            t.join()
            tn.close()
        self.assertEqual(out, "first_line\ns2@We3%Dc#")

    def test_interleaved_pty_echo_does_not_split_xml_line(self):
        """pty 回显穿插在单行 XML 中间时，剔除回显不能把该行劈成两半。"""
        tn, srv = _make_telnet_pair()

        def pty_server():
            try:
                cmd_line, rest = _recv_line(srv)
                srv.sendall(cmd_line + b'<Row No="0"><DM name="Pass" val="')
                echo_line, _ = _recv_line(srv, rest)
                srv.sendall(echo_line)
                time.sleep(0.05)
                tag = echo_line.strip().split(b" ", 1)[1]
                srv.sendall(b'aDm8H%MdA#"/></Row>\r\nroot@zte:~# ' + tag + b"\r\nroot@zte:~# ")
            finally:
                srv.close()

        t = threading.Thread(target=pty_server)
        t.start()
        try:
            out = tn.run("cat /tmp/debug-decry-cfg", timeout=1.5)
        finally:
            t.join()
            tn.close()
        self.assertEqual(out, '<Row No="0"><DM name="Pass" val="aDm8H%MdA#"/></Row>')

    def test_consecutive_runs_after_slow_command_do_not_collide(self):
        """前一条慢命令与后一条校验命令连续执行时，marker 与残留提示符不能串台。"""
        tn, srv = _make_telnet_pair()

        def pty_server():
            try:
                # 第 1 条：模拟耗时的 sidbg 解密
                cmd1, rest = _recv_line(srv)
                srv.sendall(cmd1)
                echo1, rest = _recv_line(srv, rest)
                srv.sendall(echo1)
                time.sleep(0.06)
                tag1 = echo1.strip().split(b" ", 1)[1]
                srv.sendall(b"decrypt done\r\n/ # " + tag1 + b"\r\n/ # ")

                # 第 2 条：模拟紧随其后的 test -s 校验
                cmd2, rest = _recv_line(srv, rest)
                srv.sendall(cmd2 + b"__OK__\r\n/ # ")
                echo2, _ = _recv_line(srv, rest)
                tag2 = echo2.strip().split(b" ", 1)[1]
                srv.sendall(echo2 + tag2 + b"\r\n/ # ")
            finally:
                srv.close()

        t = threading.Thread(target=pty_server)
        t.start()
        try:
            out1 = tn.run("sidbg 1 DB decry /userconfig/cfg/db_user_cfg.xml", timeout=1.5)
            out2 = tn.run("test -s /tmp/debug-decry-cfg && echo __OK__ || echo __NO__", timeout=1.5)
        finally:
            t.join()
            tn.close()
        self.assertEqual(out1, "decrypt done")
        self.assertEqual(out2, "__OK__")

    def test_non_root_prompt_does_not_leave_trailing_echo(self):
        """提示符为 '$ ' 或 'WAP(Dopra Linux) # ' 时，返回值末尾不能残留 '$ echo'。"""
        for prompt in (b"$ ", b"# ", b"WAP(Dopra Linux) # "):
            tn, srv = _make_telnet_pair()

            def pty_server(p=prompt):
                try:
                    cmd_line, rest = _recv_line(srv)
                    srv.sendall(cmd_line + b"uid=1000(user)\r\n" + p)
                    echo_line, _ = _recv_line(srv, rest)
                    tag = echo_line.strip().split(b" ", 1)[1]
                    srv.sendall(echo_line + tag + b"\r\n" + p)
                finally:
                    srv.close()

            t = threading.Thread(target=pty_server)
            t.start()
            try:
                out = tn.run("id", timeout=1.5)
            finally:
                t.join()
                tn.close()
            self.assertEqual(out, "uid=1000(user)")

    def test_short_command_substring_does_not_drop_real_output(self):
        """当回显行带 '/ # ' 前缀或无回显时，不能因 'id' in 'uid=0...' 误删首行真实输出。"""
        tn, srv = _make_telnet_pair()

        def pty_server():
            try:
                cmd_line, rest = _recv_line(srv)
                srv.sendall(b"/ # " + cmd_line + b"uid=0(root) gid=0(root)\r\n/ # ")
                echo_line, _ = _recv_line(srv, rest)
                tag = echo_line.strip().split(b" ", 1)[1]
                srv.sendall(echo_line + tag + b"\r\n/ # ")
            finally:
                srv.close()

        t = threading.Thread(target=pty_server)
        t.start()
        try:
            out = tn.run("id", timeout=1.5)
        finally:
            t.join()
            tn.close()
        self.assertEqual(out, "uid=0(root) gid=0(root)")

    def test_single_recv_drains_more_than_8kb(self):
        """单次 _recv() 应尽量读空内核缓冲区，而不是只取 8192 字节。"""
        tn, srv = _make_telnet_pair()
        try:
            payload = b"x" * 65536
            srv.sendall(payload)
            self.assertTrue(tn._recv(0.2))
            self.assertEqual(len(tn.buf), len(payload))
        finally:
            srv.close()
            tn.close()

    def test_large_burst_drains_without_truncation(self):
        """大体积配置（>200 KB）穿插 pty 回显连续输出时应完整读回。"""
        tn, srv = _make_telnet_pair()
        rows = ['<Row No="%d"><DM name="User" val="u%d"/></Row>' % (i, i) for i in range(4500)]
        payload = ("<Tbl name=\"DevAuthInfo\">\n" + "\n".join(rows) + "\n</Tbl>").encode()
        self.assertGreater(len(payload), 200 * 1024)

        def pty_server():
            try:
                cmd_line, rest = _recv_line(srv)
                srv.sendall(cmd_line)
                view = memoryview(payload)
                mid = len(view) // 2
                for off in range(0, mid, 32768):
                    srv.sendall(view[off:min(mid, off + 32768)])
                echo_line, _ = _recv_line(srv, rest)
                srv.sendall(echo_line)
                for off in range(mid, len(view), 32768):
                    srv.sendall(view[off:off + 32768])
                tag = echo_line.strip().split(b" ", 1)[1]
                srv.sendall(b"\r\n/ # " + tag + b"\r\n/ # ")
            finally:
                srv.close()

        t = threading.Thread(target=pty_server)
        t.start()
        try:
            out = tn.run("cat /tmp/debug-decry-cfg", timeout=3.0)
        finally:
            t.join()
            tn.close()
        self.assertEqual(out, payload.decode())


if __name__ == "__main__":
    unittest.main()
