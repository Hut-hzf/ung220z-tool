# -*- coding: utf-8 -*-
"""华为系（ssmp / CtcApp）：Web 登录、开启 Telnet、shell 登录。

适用：HS8145X6、B866-L1、HG8321R / WO-27s（联通定制）等。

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

WO-37 / OptiXstar V175（V5R023C10S330，CfgFtWord=HLJCU）实测补充：
  * `/` 与 `/cu.html` 返回同一张登录页（29939 字节，普通/超管表单都在），
    入口必须按**账号类型**选，不能按页面特征猜。
  * 已登录时 `/CtcApp/preindex.asp`、`/html/ssmp/common/status.asp` 仍返回 403，
    不能用来判定登录；改用 `/index.asp`、`/frame.asp`、设备信息页。
  * 失败 3 次即锁定（`errloginlockNum=3`）。因此默认口令表改为显式
    `--try-defaults` 才执行，`--enable-telnet` 也改为显式开关。
  * `x.X_HW_Token` 是 **40 位十六进制**（如 4f1e900a…），不是纯数字；
    早期实现按 `\\D` 过滤会删掉字母，导致登录必失败。
  * 登录页 JS 提交前会写 `Cookie=body:Language:chinese:id=-1` 和
    `MenuJumpIndex=0`，服务端会校验，脚本必须一并带上。
  * `--audit` 只读枚举登录后的菜单/页面，不写入任何设置。

e8-c 平台（HN8141N，V5.25.C00S112，issue #64）实测补充：
  * 80 是电信天翼门户（LuCI 壳），**8080 才是华为原生 e8-c 界面**；
    probe 看到 LuCI 就把方向指到中兴是错的，要探 8080 的
    `POST /asp/GetRandCount.asp` 是否返回十六进制 token。
  * `login.cgi` 必须带 `Cookie=body:Language:chinese:SubmitType=Login:id=-1`，
    缺了只回 `Waiting...`，不建立会话（WO-37 不需要这一段）。
  * `/CtcApp/preindex.asp`、`/html/ssmp/common/status.asp` 在 e8-c 上都是 404，
    应看 `/CustomApp/index.asp`、`/frame.asp`。
  * 普通账号 useradmin 能登录，但菜单里没有 Telnet 开关；开 Telnet 需超密。

海外英文固件（EG8141A5，V5R019C20S168，印尼）实测补充：
  * 登录页带 `Var_DefaultLang = 'english'`，`/cu.html` 会跳 `Waiting...` 回 `/`；
    提交的 `Language` 必须跟随页面，写死 `chinese` 会被拒。
  * 印尼 ISP 的 Web 默认超管是 `Epadmin / adminEp`；`Eproot / adminEp` 是 SSH/Telnet 侧账号。
  * 失败 3 次锁定约 60 秒，默认口令仍只在 `--try-defaults` 时尝试。
"""
import base64
import http.cookiejar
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

# 海外英文固件（印尼等）的 Web 默认超管；只在英文登录页优先，中文固件不受影响
OVERSEAS_DEFAULT_ACCOUNTS = [
    ("Epadmin", "adminEp", "/"),
]


def default_accounts(language="chinese"):
    if (language or "").lower() != "chinese":
        return OVERSEAS_DEFAULT_ACCOUNTS + DEFAULT_ACCOUNTS
    return DEFAULT_ACCOUNTS

# 普通账号优先 /，超管账号优先 /cu.html。WO-37 上两者返回同一张合并登录页，
# 所以这里按账号类型排序，而不是按页面特征猜。
ENTRY_PATHS = [
    ("/", ("用户账户", "ssmp", "txt_normalUsername")),
    ("/cu.html", ("管理员账户", "CtcApp", "txt_Password")),
]
ADMIN_USERS = ("cuadmin", "telecomadmin", "cmccadmin", "root")

# 登录后判定：优先用 index/frame，其次用真实受保护页。
# 不能用 /CtcApp/preindex.asp 或 /html/ssmp/common/status.asp：
# WO-37 已登录时对这两页仍返回 403，会把成功判成失败。
LOGIN_PROBES = (
    "/",
    "/index.asp",
    "/frame.asp",
    "/html/ssmp/deviceinfo/cudeviceinfo.asp",
    "/CustomApp/index.asp",        # e8-c 平台（HN8141N，issue #64）
)

WAITING_MARKERS = ("Waiting...", "top.location.replace('/')")

TELNET_ENDPOINTS = [
    "/onttelnet.cgi",
    "/enableTelnet.cgi",
    "/cgi-bin/telnetenable.cgi?telnetenable=1",
    "/html/ssmp/telnet/telnet.asp",
]


def _b64(s):
    return base64.b64encode(s.encode()).decode()


_MENU_ITEM_RE = re.compile(
    r"""name\s*:\s*["']([^"']*)["'][^}]*?url\s*:\s*["']([^"']*)["']""", re.S)


def parse_menu(text):
    """从 frame.asp 的 menuArray 里提取 (name, url)，保持原顺序。"""
    if not text:
        return []
    start = text.find("menuArray")
    if start < 0:
        return []
    open_at = text.find("[", start)
    if open_at < 0:
        return []

    depth, in_str, quote, end = 0, False, "", -1
    i = open_at
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                in_str = False
        elif ch in "\"'":
            in_str, quote = True, ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
            if depth == 0 and ch == "]":
                end = i + 1
                break
        i += 1
    if end < 0:
        return []

    out, seen = [], set()
    for name, url in _MENU_ITEM_RE.findall(text[open_at:end]):
        key = (name, url)
        if key in seen:
            continue
        seen.add(key)
        out.append({"name": name, "url": url})
    return out


class HuaweiWeb:
    def __init__(self, host, port=80, timeout=8):
        self.base = "http://%s" % host if port in (80, None) else "http://%s:%d" % (host, port)
        self.host, self.port = host, port
        self.http = Http(self.base, timeout)
        self.attempts = 0
        self.entry = None
        self.language = "chinese"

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

    def _set_language(self, page):
        # 海外版页面是 Var_DefaultLang = 'english'，写死 chinese 会被拒
        m = re.search(r"Var_DefaultLang\s*=\s*['\"]([A-Za-z0-9_-]+)['\"]", page or "")
        if m:
            self.language = m.group(1)

    # ── 入口探测 ──
    def detect_entry(self, user=None):
        """返回 (path, 类型)；类型为 admin / user / unknown。

        入口取决于要登录的账号，而不是页面长什么样：WO-37 的 / 和 /cu.html
        返回同一张页（29939 字节，两种表单都在），按特征选会永远选错。
        """
        order = list(ENTRY_PATHS)
        if (user or "").strip().lower() in ADMIN_USERS:
            order.reverse()

        for path, markers in order:
            try:
                body, st = self.http.get(path)
            except Exception:
                continue
            if st != 200:
                continue
            # 海外版没有 /cu.html，会 302 成 Waiting... 跳回 /，不能当入口
            if "Waiting..." in (body or "") or "top.location.replace" in (body or ""):
                continue
            self._set_language(body)
            hit = [m for m in markers if m in (body or "")]
            kind = "admin" if path == "/cu.html" else "user"
            log("DATA", "登录入口 %s（%s%s）" % (
                path, kind, "，命中 " + hit[0] if hit else "，按账号类型选择"))
            self.entry = path
            return path, kind
        log("WARN", "未能识别登录页类型，默认使用 /")
        self.entry = "/"
        return "/", "unknown"

    # ── 登录 ──
    def _token(self):
        """取 x.X_HW_Token。

        WO-37 返回的是 **40 位十六进制**（形如 4f1e900a…），不是纯数字。
        旧实现 re.sub(r"\\D","") 会把字母全部删掉，导致 token 永远错误。
        """
        try:
            body, st = self.http.post("/asp/GetRandCount.asp", b"")
            token = (body or "").strip().lstrip("\ufeff").strip()
            token = re.sub(r"\s+", "", token)
            if token:
                return token
        except Exception as e:
            log("DEBUG", "GetRandCount 失败: %s" % e)
        return ""

    def _set_login_cookies(self, language="chinese", submit_login=False):
        """登录页 JS 在提交前写入 Cookie 与 MenuJumpIndex，服务端会校验。

        e8-c 平台（HN8141N，issue #64）必须带 `SubmitType=Login`，否则
        `login.cgi` 只回 Waiting... 且不建立会话；WO-37 则不带。
        由登录页 JS 里是否出现 SubmitType=Login 决定。
        """
        cookie_val = "body:Language:%s%s:id=-1" % (
            language, ":SubmitType=Login" if submit_login else "")
        for name, value in (
            ("Cookie", cookie_val),
            ("MenuJumpIndex", "0"),
        ):
            self.http.cj.set_cookie(http.cookiejar.Cookie(
                version=0, name=name, value=value, port=None, port_specified=False,
                domain=self.host, domain_specified=False, domain_initial_dot=False,
                path="/", path_specified=True, secure=False, expires=None,
                discard=True, comment=None, comment_url=None, rest={}, rfc2109=False,
            ))

    def login(self, user, pw, entry="/cu.html"):
        """返回 ok / denied_entry / bad / unknown。"""
        # 先访问对应入口页，建立会话上下文（/cu.html 与 / 的账号域不同）
        page = ""
        try:
            page, _st = self.http.get(entry)
        except Exception:
            pass
        # 海外版页面是 Var_DefaultLang = 'english'，写死 chinese 会被拒
        self._set_language(page)
        # e8-c 的登录页 JS 带 SubmitType=Login；WO-37 不带
        self._set_login_cookies(self.language, submit_login="SubmitType=Login" in (page or ""))
        token = self._token()
        data = {
            "UserName": user,
            "PassWord": _b64(pw),
            "Language": self.language,
            "x.X_HW_Token": token,
        }
        try:
            body, st = self.http.post_form("/login.cgi", data)
        except Exception as e:
            log("WARN", "login.cgi 异常: %s" % e)
            return "unknown"

        if "当前用户不允许登录" in (body or ""):
            log("AUTH", "%s 不允许从 %s 登录（入口不对，不计入失败次数）" % (user, entry))
            return "denied_entry"

        # login.cgi 成败同形，必须用受保护页判定
        if self._logged_in():
            log("AUTH", "%s / %s @ %s → 登录成功" % (user, pw, entry))
            return "ok"
        return "bad"

    def _logged_in(self):
        for probe in LOGIN_PROBES:
            try:
                body, st = self.http.get(probe)
            except Exception:
                continue
            if st != 200:
                continue
            text = body or ""
            if any(m in text for m in WAITING_MARKERS):
                continue
            # 登录页本身也含 login.cgi 字样，但读不到 frame/index 的内容：
            # 用长度兜底，避免把 602 字节的 403 页或登录页当成成功。
            if len(text) < 800 and "登录" in text:
                continue
            if "txt_Password" in text or "txt_normalUsername" in text:
                continue
            return True
        return False

    # ── 批量尝试 ──
    def try_default_accounts(self):
        log("INFO", "尝试默认账号（每账号 1 次，共 %d 次）" % MAX_ATTEMPTS)
        for user, pw, entry in default_accounts(self.language):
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

    # ── 只读审计 ──
    def audit(self):
        """枚举登录后可访问的菜单与页面，不改任何设置。"""
        info = {
            "authenticated": self._logged_in(),
            "entry": self.entry,
            "menu": [],
            "pages": [],
        }
        try:
            body, st = self.http.get("/frame.asp")
        except Exception as e:
            log("WARN", "读取 frame.asp 失败：%s" % e)
            return info
        if st != 200:
            log("WARN", "frame.asp → %d" % st)
            return info

        menu = parse_menu(body or "")
        info["menu"] = menu
        seen = set()
        for item in menu:
            url = (item.get("url") or "").strip().lstrip("/")
            if not url or url in seen:
                continue
            seen.add(url)
            page = {"name": item.get("name", ""), "url": url,
                    "status": 0, "size": 0, "controls": 0}
            try:
                text, pst = self.http.get("/" + url)
            except Exception:
                info["pages"].append(page)
                continue
            text = text or ""
            page["status"] = pst
            page["size"] = len(text)
            page["controls"] = len(re.findall(
                r"""type\s*=\s*["']?(?:button|submit)""", text, re.I))
            info["pages"].append(page)
        return info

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
    try:
        t = Telnet(host, port)
    except Exception as e:
        log("WARN", "Telnet %s:%d 连接失败：%s" % (host, port, e))
        return None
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
