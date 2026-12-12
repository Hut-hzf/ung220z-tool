# -*- coding: utf-8 -*-
"""华为系（ssmp / CtcApp）：Web 登录、开启 Telnet、shell 登录。

适用：HS8145X6、B866-L1、HN8141N（e8-c）、HG8321R / WO-27s（联通定制）等。

⚠ 状态：实验性，未在真机验证。以下流程依据 issue #18 的实测报告
（WO-27s / EchoLife HG8321R，V3R016C10S138）整理。

关键事实（来自该报告）：
  * 联通系设备有**两套登录页**：`/` 是「用户账户」，`/cu.html` 是「管理员账户」。
    超管账号在 `/` 上会返回「当前用户不允许登录」——这不是口令错误，是入口不对。
  * 登录算法：POST `/asp/GetRandCount.asp` 取 token →
    `PassWord=base64(明文)`，表单带 `x.X_HW_Token`，提交到 `/login.cgi`。
  * `login.cgi` 成功与失败**都可能返回同一个 Waiting... 跳转页**，
    不能据此判断成败，必须看登录后受保护页是否可读。
  * 联通默认超管：`CUAdmin / CUAdmin`（在 /cu.html 上）。
  * 该固件的 Web 层**没有**修改管理员口令的入口，只能装维/TR-069 下发；
    口令被改且设备未注册时，「恢复默认配置」是最实际的兜底。
"""
import base64
import re

from .core import Http, Telnet, log

MAX_ATTEMPTS = 3   # 多数设备连续错 3 次就会锁账号，必须克制

# (账号, 口令, 对应登录入口)
DEFAULT_ACCOUNTS = [
    ("CUAdmin", "CUAdmin", "/cu.html"),        # 联通
    ("telecomadmin", "nE7jA%5m", "/cu.html"),  # 电信
    ("CMCCAdmin", "aDm8H%MdA", "/"),           # 移动
    ("telecomadmin", "admintelecom", "/"),
    ("root", "admin", "/"),
]

ENTRY_PATHS = [("/cu.html", ("管理员账户", "CtcApp")), ("/", ("用户账户", "ssmp"))]

WAITING_MARKERS = ("Waiting...", "top.location.replace('/')")

TELNET_ENDPOINTS = [
    "/onttelnet.cgi",
    "/enableTelnet.cgi",
    "/cgi-bin/telnetenable.cgi?telnetenable=1",
    "/html/ssmp/telnet/telnet.asp",
]


def _b64(s):
    return base64.b64encode(s.encode()).decode()


class HuaweiWeb:
    def __init__(self, host, port=80, timeout=8):
        self.base = "http://%s" % host if port in (80, None) else "http://%s:%d" % (host, port)
        self.host, self.port = host, port
        self.http = Http(self.base, timeout)
        self.attempts = 0
        self.entry = None

    # ── 指纹 ──
    def fingerprint(self):
        body, st = self.http.get("/")
        marks = {
            "ssmp": "ssmp" in (body or "").lower(),
            "华为": "huawei" in (body or "").lower() or "华为" in (body or ""),
            "管理员页": "管理员账户" in (body or ""),
        }
        log("PROBE", "GET / → %d，特征 %s" % (st, marks))
        return body

    # ── 入口探测 ──
    def detect_entry(self):
        """返回 (path, 类型)；类型为 admin / user / unknown。"""
        for path, markers in ENTRY_PATHS:
            try:
                body, st = self.http.get(path)
            except Exception:
                continue
            if st != 200:
                continue
            hit = [m for m in markers if m in (body or "")]
            if hit:
                kind = "admin" if path == "/cu.html" else "user"
                log("DATA", "登录入口 %s（%s，命中 %s）" % (path, kind, hit[0]))
                self.entry = path
                return path, kind
        log("WARN", "未能识别登录页类型，默认使用 /")
        self.entry = "/"
        return "/", "unknown"

    # ── 登录 ──
    def _token(self):
        try:
            body, st = self.http.post("/asp/GetRandCount.asp", b"")
            raw = (body or "").lstrip("\ufeff").strip()
            # R25 平台返回 64 位十六进制随机串；老平台返回纯数字。
            # 旧实现 re.sub(r"\D","") 会把 hex 里的字母全吃掉，token 必然错。
            if raw and re.fullmatch(r"[0-9A-Fa-f]{8,256}", raw):
                return raw
            token = re.sub(r"\D", "", raw)
            if token:
                return token
        except Exception as e:
            log("DEBUG", "GetRandCount 失败: %s" % e)
        return ""

    def login(self, user, pw, entry="/cu.html"):
        """返回 ok / denied_entry / bad / unknown。"""
        # 先访问对应入口页，建立会话上下文（/cu.html 与 / 的账号域不同）
        try:
            self.http.get(entry)
        except Exception:
            pass
        token = self._token()
        data = {
            "UserName": user,
            "PassWord": _b64(pw),
            "Language": "chinese",
            "x.X_HW_Token": token,
        }
        # 页面 JS 在提交前会先清掉 cookie 并写入这一条；缺了它 login.cgi 不认登录
        ck = ("Cookie", "body:Language:chinese:SubmitType=Login:id=-1")
        self.http.op.addheaders.append(ck)
        try:
            body, st = self.http.post_form("/login.cgi?&SubmitType=Login", data)
        except Exception as e:
            log("WARN", "login.cgi 异常: %s" % e)
            return "unknown"
        finally:
            try:
                self.http.op.addheaders.remove(ck)
            except ValueError:
                pass

        if "当前用户不允许登录" in (body or ""):
            log("AUTH", "%s 不允许从 %s 登录（入口不对，不计入失败次数）" % (user, entry))
            return "denied_entry"

        # login.cgi 成败同形，必须用受保护页判定
        if self._logged_in():
            log("AUTH", "%s / %s @ %s → 登录成功" % (user, pw, entry))
            return "ok"
        return "bad"

    def _logged_in(self):
        for probe in ("/CtcApp/preindex.asp", "/html/ssmp/common/status.asp",
                      "/CustomApp/index.asp", "/frame.asp"):
            try:
                body, st = self.http.get(probe)
            except Exception:
                continue
            if st != 200:
                continue
            text = body or ""
            if any(m in text for m in WAITING_MARKERS):
                continue
            if "登录" in text and len(text) < 800:
                continue
            return True
        return False

    # ── 批量尝试 ──
    def try_default_accounts(self):
        log("INFO", "尝试默认账号（每账号 1 次，共 %d 次）" % MAX_ATTEMPTS)
        for user, pw, entry in DEFAULT_ACCOUNTS:
            if self.attempts >= MAX_ATTEMPTS:
                break
            self.attempts += 1
            res = self.login(user, pw, entry)
            if res == "ok":
                log("DATA", "可用账号 %s / %s（入口 %s）" % (user, pw, entry))
                return user, pw, entry
            if res == "denied_entry":
                self.attempts -= 1      # 入口不对不算口令失败
                continue
        log("WARN", "默认账号未成功；如确认账号，请用 -u/-P 指定")
        return None

    # ── 开 Telnet ──
    def enable_telnet(self):
        for ep in TELNET_ENDPOINTS:
            try:
                body, st = self.http.get(ep)
            except Exception as e:
                log("DEBUG", "%s → %s" % (ep, e))
                continue
            hit = st == 200 and len(body or "") < 2000
            log("HTTP", "%s → %d %s" % (ep, st, "（可能已开启）" if hit else ""))
            if hit and ("success" in (body or "").lower() or "成功" in (body or "")):
                return True
        log("WARN", "自动开启 Telnet 未成功：请在 Web「安全 → 设备访问控制」手动开启")
        return False


def telnet_shell(host, user="root", passwords=("adminHW", "admin", "root"), port=23):
    t = Telnet(host, port)
    for pw in passwords:
        if t.login(user, [pw]):
            log("AUTH", "Telnet %s/%s 登录成功" % (user, pw))
            return t
    t.close()
    return None


SU_HINT = """
华为 ONT 进入 shell 后通常还需要 su 提权：

    login: root
    password: adminHW
    > su
    password: <由设备序列号推算，各固件算法不同>

补充（issue #18 实测，联通 WO-27s）：
  * 该固件 Web 层没有「修改管理员口令」的入口，管理员口令只能装维/TR-069 下发
  * 口令被改且设备未注册时，可用普通账号点「恢复默认配置」：
    约 65 秒重启，私有配置丢失、Telnet 关闭，但 CUAdmin 回到出厂默认
"""
