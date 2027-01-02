# -*- coding: utf-8 -*-
"""公共部件：日志、HTTP 会话、Telnet 客户端。"""
import http.cookiejar
import random
import re
import select
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36"

_CHARSET_RE = re.compile(r"charset=([A-Za-z0-9_-]+)", re.I)


def decode_body(raw, ctype=""):
    """光猫页面常为 GBK：先按响应头 charset，再 utf-8 → gbk → gb18030 回退。"""
    encs = []
    m = _CHARSET_RE.search(ctype or "")
    if m:
        encs.append(m.group(1))
    encs += ["utf-8", "gbk", "gb18030"]
    for enc in encs:
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace")


def log(tag, msg):
    print("[%s] %-6s %s" % (time.strftime("%H:%M:%S"), tag, msg), flush=True)


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """拒绝跨主机重定向，避免把带凭据的 URL 转发到第三方。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlparse(req.full_url)
        new = urllib.parse.urlparse(newurl)
        if (new.scheme, new.hostname, new.port) != (old.scheme, old.hostname, old.port):
            raise urllib.error.HTTPError(
                newurl, code, "拒绝跨主机重定向（可能泄露凭据）", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Http:
    """带 Cookie 的极简 HTTP 会话。"""

    def __init__(self, base, timeout=8):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.cj = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cj), _SameHostRedirect)
        self.op.addheaders = [("User-Agent", UA), ("Referer", self.base + "/")]

    def get(self, path, raw=False):
        try:
            with self.op.open(self.base + path, timeout=self.timeout) as r:
                data = r.read()
                if raw:
                    return data, r.status
                return decode_body(data, r.headers.get("Content-Type", "")), r.status
        except urllib.error.HTTPError as e:
            if "重定向" in str(getattr(e, "msg", "")):
                log("WARN", "已拦截跨主机重定向（可能把凭据转发到第三方）")
                return (b"" if raw else ""), e.code
            data = e.read() or b""
            if raw:
                return data, e.code
            return decode_body(data, (e.headers or {}).get("Content-Type", "")), e.code

    def post(self, path, body, raw=False, ctype=None):
        if isinstance(body, str):
            body = body.encode()
        req = urllib.request.Request(self.base + path, data=body)
        if ctype:
            req.add_header("Content-Type", ctype)
        try:
            with self.op.open(req, timeout=self.timeout) as r:
                data = r.read()
                if raw:
                    return data, r.status
                return decode_body(data, r.headers.get("Content-Type", "")), r.status
        except urllib.error.HTTPError as e:
            if "重定向" in str(getattr(e, "msg", "")):
                log("WARN", "已拦截跨主机重定向（可能把凭据转发到第三方）")
                return (b"" if raw else ""), e.code
            data = e.read() or b""
            if raw:
                return data, e.code
            return decode_body(data, (e.headers or {}).get("Content-Type", "")), e.code

    def post_form(self, path, data):
        return self.post(path, urllib.parse.urlencode(data), ctype="application/x-www-form-urlencoded")


# ───────────────────────────── Telnet ─────────────────────────────
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


def _parse(buf):
    out, rep, i = bytearray(), bytearray(), 0
    while i < len(buf):
        b = buf[i]
        if b == IAC and i + 1 < len(buf):
            cmd = buf[i + 1]
            if cmd == IAC:          # 0xFF 转义，输出一个真实的 0xFF
                out.append(IAC)
                i += 2
                continue
            if cmd in (DO, DONT, WILL, WONT) and i + 2 < len(buf):
                rep += bytes([IAC, WONT if cmd == DO else DONT, buf[i + 2]])
                i += 3
                continue
            if cmd == SB:
                j = buf.find(bytes([IAC, SE]), i + 2)
                i = (j + 2) if j != -1 else len(buf)
                continue
            i += 2
            continue
        out.append(b)
        i += 1
    return bytes(out).decode("utf-8", "replace"), bytes(rep)


class Telnet:
    def __init__(self, host, port=23, timeout=8):
        self.s = socket.create_connection((host, port), timeout=timeout)
        try:
            self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        except OSError:
            pass
        self.s.setblocking(False)
        self.buf = ""

    def _recv(self, wait=0.3):
        r, _, _ = select.select([self.s], [], [], wait)
        if not r:
            return False
        got = False
        # 一次把内核缓冲区读空，避免设备高速输出大配置时 pty 队列溢出丢数据；
        # 同时限制单轮读空总时长，防止设备持续输出时外层超时失效。
        deadline = time.time() + max(wait, 0.05)
        while True:
            try:
                data = self.s.recv(65536)
            except (BlockingIOError, InterruptedError):
                break
            if not data:
                break
            txt, rep = _parse(data)
            if rep:
                self.s.sendall(rep)
            self.buf += txt
            got = True
            if time.time() >= deadline or not select.select([self.s], [], [], 0)[0]:
                break
        return got

    def read_until_any(self, tokens, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            for t in tokens:
                if t in self.buf:
                    return t
            self._recv(0.25)
        return None

    def read_for(self, seconds=2.0):
        end = time.time() + seconds
        while time.time() < end:
            self._recv(0.2)
        return self.buf

    def send(self, line, crlf=True):
        self.s.sendall(line.encode() + (b"\r\n" if crlf else b""))

    def run(self, cmd, timeout=12):
        while self._recv(0):
            pass
        self.buf = ""
        tag = "__X%08x__" % random.getrandbits(32)
        self.send(cmd)
        pause_end = time.time() + min(0.2, max(0.0, timeout * 0.1))
        while time.time() < pause_end:
            self._recv(max(0.0, pause_end - time.time()))
        self.send("echo %s" % tag)
        # pty 会立即回显 "echo <tag>"，必须排除回显里的 tag，等真正执行输出的 <tag> 换行后再截断。
        end_re = re.compile(r"(?<!echo )(?<!\r)" + re.escape(tag) + r"\r?\n")
        end = time.time() + timeout
        m = None
        while time.time() < end:
            m = end_re.search(self.buf)
            if m:
                break
            self._recv(min(0.25, max(0.01, end - time.time())))
        if m is None:
            m = end_re.search(self.buf)
        out = self.buf[:m.start()] if m else self.buf
        out = re.sub(
            r"(?:^|(?<=\n))[^<\r\n]*[#$>][ \t]*echo " + re.escape(tag) + r"\r?\n?\Z",
            "", out)
        out = re.sub(
            r"(?<=>)[^<>\r\n]{0,48}[#$][ \t]+echo " + re.escape(tag) + r"\r?\n?\Z",
            "", out)
        out = re.sub(r"(?:^|(?<=\n))[^<\r\n]*[#$>][ \t]*\Z", "", out)
        out = re.sub(r"(?<=>)[^<>\r\n]{0,48}[#$][ \t]+\Z", "", out)
        # pty 回显可能穿插在高速输出的任意位置，连同回显自身的换行一起剔除，避免劈断单行 XML
        for junk in ("echo " + tag + "\r\n", "echo " + tag + "\n", "echo " + tag):
            out = out.replace(junk, "")
        out = out.replace("\r\n", "\n")
        cmdline = cmd.strip()
        lines = out.split("\n")
        while lines and not lines[0].strip():
            lines.pop(0)
        if lines and cmdline:
            first = lines[0].strip()
            if (first == cmdline
                    or (first.endswith(cmdline)
                        and re.match(r"^.*[#$>]\s*$", first[:-len(cmdline)]))
                    or ("\r" in first and len(cmdline) >= 20 and cmdline[:20] in first)):
                lines.pop(0)
        return "\n".join(l.rstrip() for l in lines if l.strip()).strip()

    def login(self, user, passwords, timeout=8):
        self.read_until_any(["login:", "Login:"], timeout)
        for pw in passwords:
            self.buf = ""
            self.send(user)
            got = self.read_until_any(["assword:", "incorrect", "Login:"], timeout)
            if got != "assword:":
                return False
            self.buf = ""
            self.send(pw)
            got = self.read_until_any(["/ #", "$", "#", "incorrect", "Login:"], timeout)
            if got in ("/ #", "#", "$"):
                return True
        return False

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass
