# -*- coding: utf-8 -*-
"""烽火联通 CU 平台（`/cgi-bin/ajax` 后端）：Web 登录与只读信息读取。

适用：HG6142A-C（湖北联通，issue #46）等采用扁平 `ajaxmethod` 接口的烽火光猫。
与 `fiberhome.py`（`telnetenable.cgi?key=<MAC>` + 工厂 CLI）是**两套不同后端**，
不要混用。

已确认的接口（来自 issue #46 实测）：
  * `GET  /cgi-bin/ajax?ajaxmethod=get_login_user&tkn=<User-Agent>`
       → JSON，含 `sessionid`、`ModelName`（江苏版强制 tkn 与 UA 一致）
  * `POST /cgi-bin/ajax`
       body: `username=&loginpd=<sha256(明文) 小写 hex>&port=0&sessionid=&ajaxmethod=do_login`
  * `GET  ?ajaxmethod=get_username`
       → `{"common_user":..,"admin_user":"CUAdmin","area_code":..,"status":"0","result":"1"}`
       **普通账号就能读出超管账号名（没有密码字段）**
  * `GET  ?ajaxmethod=get_allwan_info`
       → 完整 WAN 表，`user` 权限下 PPPoE 账号是明文（字段级过滤缺失）

尚未找到：读取 `X_CU_Function.Web.AdminPassword` 的等价方法（issue #46 仍在问）。
本模块只做**只读**，不写入设备配置。
"""
import hashlib
import json
import time
import urllib.parse

from .core import Http, UA, log

LOGIN_PATH = "/cgi-bin/ajax"
SHA256_PREFIX = "sha256"


def _parse_json(text):
    """设备常返回带前后空白的 JSON；解析失败返回 {}。"""
    text = (text or "").strip().lstrip("\ufeff")
    if not text:
        return {}
    try:
        return json.loads(text)
    except ValueError:
        # 有的固件在 JSON 前带 BOM/提示行，截取第一个 { 到最后一个 }
        a, b = text.find("{"), text.rfind("}")
        if a >= 0 and b > a:
            try:
                return json.loads(text[a:b + 1])
            except ValueError:
                return {}
    return {}


def password_digest(pw):
    """`do_login` 的 loginpd：sha256(明文) 的小写 hex。"""
    return hashlib.sha256(pw.encode("utf-8")).hexdigest()


def _walk_values(obj, key_hint=("user", "account", "ppp")):
    """递归找出键名含提示词的非空字符串值，返回 [(键路径, 值)]。"""
    out = []

    def walk(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, path + [str(k)])
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, path + [str(i)])
        elif isinstance(node, str):
            key = path[-1].lower() if path else ""
            if any(h in key for h in key_hint) and node.strip():
                out.append((".".join(path), node.strip()))

    walk(obj, [])
    return out


class CuAjax:
    def __init__(self, host, port=80, timeout=8):
        base = "http://%s" % host if port in (80, None) else "http://%s:%d" % (host, port)
        self.host, self.port = host, port
        self.http = Http(base, timeout)
        self.sessionid = ""
        self.model = ""
        self.logged_in = False

    # ── 基础请求 ──
    def _get(self, method, **params):
        # 新版固件（江苏联通，issue #46 评论）要求 tkn 必须存在且等于请求头
        # 里的 User-Agent；湖北版不校验，多带一个参数不影响。
        q = {"ajaxmethod": method, "tkn": UA}
        if self.sessionid:
            q["sessionid"] = self.sessionid
        q.update({k: str(v) for k, v in params.items() if v is not None})
        path = LOGIN_PATH + "?" + urllib.parse.urlencode(q)
        try:
            body, st = self.http.get(path)
        except Exception as e:
            log("WARN", "GET %s 失败：%s" % (method, e))
            return {}, 0
        return _parse_json(body), st

    def fingerprint(self):
        """返回 (是否命中, ModelName, sessionid)。"""
        data, st = self._get("get_login_user")
        if not isinstance(data, dict):
            return False, "", ""
        self.sessionid = str(data.get("sessionid") or "")
        self.model = str(data.get("ModelName") or data.get("model") or "")
        hit = bool(self.sessionid and (st == 200 or data))
        if hit:
            log("PROBE", "烽火 CU ajax：ModelName=%s，sessionid 已取得" % (self.model or "?"))
        return hit, self.model, self.sessionid

    def login(self, user, pw):
        """返回 ok / bad。密码明文只在这一层转 sha256。"""
        if not self.sessionid:
            self.fingerprint()
        data = {
            "username": user,
            "loginpd": password_digest(pw),
            "port": "0",
            "sessionid": self.sessionid,
            "ajaxmethod": "do_login",
        }
        try:
            body, st = self.http.post_form(LOGIN_PATH, data)
        except Exception as e:
            log("WARN", "do_login 异常：%s" % e)
            return "bad"
        res = _parse_json(body)
        if not isinstance(res, dict):
            res = {}
        ok = (st == 200 and str(res.get("result", "")) in ("1", "true", "True")) \
            or "sessionid" in res
        explicit_fail = "result" in res and str(res.get("result")) in ("0", "false", "False")
        if not ok and not explicit_fail:
            # 江苏联通版（issue #46 评论）：do_login 的响应不能直接用来判定，
            # 真实流程是再次 get_login_user → is_logined.cgi → get_heartbeat。
            # 这里按该顺序确认，并允许用 get_username 兜底；
            # 但响应明确 result=0/ false 时就是口令错误，不能再兜底。
            self._get("get_login_user")
            ok = self._is_logined() or self._probe_logged_in()
        if ok:
            self.logged_in = True
            if res.get("sessionid"):
                self.sessionid = str(res["sessionid"])
            log("AUTH", "CU ajax 登录成功（%s）" % user)
            return "ok"
        log("AUTH", "CU ajax 登录失败（result=%r）" % res.get("result"))
        return "bad"

    def _is_logined(self):
        """GET /cgi-bin/is_logined.cgi?_=<rand>&tkn=<UA>，解析 result。"""
        try:
            body, st = self.http.get(
                "/cgi-bin/is_logined.cgi?_=%s&tkn=%s" % (time.time(), urllib.parse.quote(UA, safe="")))
        except Exception as e:
            log("DEBUG", "is_logined.cgi 失败：%s" % e)
            return False
        data = _parse_json(body)
        if isinstance(data, dict):
            if str(data.get("result", "")) in ("1", "true", "True"):
                return True
            if data.get("login") is True:
                return True
        return False

    def _probe_logged_in(self):
        """兜底：能读到 get_username（common_user/admin_user）就说明登录态有效。"""
        try:
            data = self.get_username()
        except Exception:
            return False
        return isinstance(data, dict) and bool(
            data.get("common_user") or data.get("admin_user"))

    # ── 只读接口 ──
    def get_username(self):
        data, st = self._get("get_username")
        return data if isinstance(data, dict) else {"_status": st}

    def get_allwan_info(self):
        data, st = self._get("get_allwan_info")
        return data if isinstance(data, (dict, list)) else {"_status": st}

    # ── 组合流程 ──
    def run(self, user, pw):
        """登录并读取只读信息，返回 dict 结果。"""
        hit, model, _sid = self.fingerprint()
        if not hit:
            log("WARN", "未命中烽火 CU ajax 接口（get_login_user 无 sessionid）")
            return {"ok": False, "reason": "not_cu_ajax"}
        if self.login(user, pw) != "ok":
            return {"ok": False, "reason": "login_failed", "model": model}

        info = self.get_username()
        wan = self.get_allwan_info()
        admin_user = str(info.get("admin_user") or "")
        common_user = str(info.get("common_user") or "")
        if admin_user:
            log("DATA", "超管账号名 → %s（接口未返回密码）" % admin_user)
        if common_user:
            log("DATA", "普通账号 → %s" % common_user)

        creds = _walk_values(wan)
        for key, val in creds[:20]:
            log("DATA", "WAN 字段 %s = %s" % (key, val))
        if creds:
            log("HINT", "以上来自 get_allwan_info；该接口对 user 权限未做字段过滤（issue #46）")
        else:
            log("WARN", "get_allwan_info 未读到账号类字段")
        return {
            "ok": True, "model": model, "admin_user": admin_user,
            "common_user": common_user, "wan_creds": creds, "raw_wan": wan,
        }


def probe_ajax(host, port=80, timeout=5):
    """轻量探测：只发一次 get_login_user，供 probe / detect_family 调用。"""
    try:
        c = CuAjax(host, port, timeout)
        hit, model, sid = c.fingerprint()
        return hit, model, sid
    except Exception:
        return False, "", ""
