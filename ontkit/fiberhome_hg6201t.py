# -*- coding: utf-8 -*-
"""烽火 HG6201T（电信天翼网关）：USB 配置备份取超管与 Telnet 口令。

适用：8080 端口为 FiberHome GateWay 界面、U 盘可写的 HG6201T。

流程：
  1. useradmin 登录 8080 WebUI（IPv4 8080 不可达时经 IPv6 链路本地转发）
  2. 调 /cgi-bin/imagefileupdate.cgi 把配置备份到 U 盘
  3. 经 21 端口 FTP 下载 e8_Config_Backup/ctce8_HG2xxG.cfg
  4. 解 tar → Base64 → factory.conf / param.xml，读出超管与 Telnet 口令
"""
import base64
import ftplib
import http.client
import io
import json
import os
import re
import select
import socket
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse

from .core import Telnet, log

LOGIN_PATH = "/cgi-bin/login.htm.cgi"
IMAGE_PATH = "/cgi-bin/imagefileupdate.cgi"
BACKUP_DIRNAME = "e8_Config_Backup"
BACKUP_FILENAME = "ctce8_HG2xxG.cfg"


class AuthError(RuntimeError):
    """Web 账号口令校验失败。"""


# ─────────────────────────── 本机连接辅助 ───────────────────────────

def _run_cmd(cmd, timeout=3):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True, timeout=timeout)
        return p.stdout or ""
    except Exception:
        return ""


def _parse_mac(text):
    m = re.search(r"([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})", text)
    if not m:
        return None
    try:
        parts = [int(x, 16) for x in m.group(1).split(":")]
        if len(parts) == 6:
            return parts
    except ValueError:
        pass
    return None


def discover_ipv6_link_local(ip):
    """从邻居表取光猫 MAC 与出口网卡，推导 IPv6 链路本地地址。"""
    iface = None
    mac_parts = None

    out = _run_cmd(["arp", "-n", ip])
    mac_parts = _parse_mac(out)
    mi = re.search(r"\bon\s+([A-Za-z0-9_.:-]+)", out)
    if mi:
        iface = mi.group(1)

    if mac_parts is None:
        out2 = _run_cmd(["ip", "neigh", "show", ip])
        mac_parts = _parse_mac(out2)
        mi = re.search(r"\bdev\s+(\S+)", out2)
        if mi:
            iface = mi.group(1)

    if mac_parts is None:
        if sys.platform == "darwin":
            _run_cmd(["ping", "-c", "1", "-W", "1000", ip], timeout=4)
        else:
            _run_cmd(["ping", "-c", "1", "-W", "1", ip], timeout=4)
        out = _run_cmd(["arp", "-n", ip])
        mac_parts = _parse_mac(out)
        mi = re.search(r"\bon\s+([A-Za-z0-9_.:-]+)", out)
        if mi:
            iface = iface or mi.group(1)

    if mac_parts is None:
        raise RuntimeError("ARP 中找不到光猫 %s 的 MAC，且 IPv4 8080 不通" % ip)

    if not iface:
        if sys.platform == "darwin":
            out = _run_cmd(["route", "-n", "get", ip])
            mi = re.search(r"interface:\s*(\S+)", out)
        else:
            out = _run_cmd(["ip", "route", "get", ip])
            mi = re.search(r"\bdev\s+(\S+)", out)
        if mi:
            iface = mi.group(1)
    if not iface:
        iface = "en0" if sys.platform == "darwin" else "eth0"

    m = mac_parts
    b0 = m[0] ^ 0x02
    groups = [
        (b0 << 8) | m[1],
        (m[2] << 8) | 0xFF,
        (0xFE << 8) | m[3],
        (m[4] << 8) | m[5],
    ]
    ll = "fe80::" + ":".join(format(g, "x") for g in groups)
    return ll, iface


class _LinkLocalForwarder:
    """把本机 127.0.0.1 的随机端口转发到 IPv6 链路本地目标。"""

    def __init__(self, ll_host, iface, target_port, timeout=8):
        self.ll_host = ll_host
        self.target_port = target_port
        self.timeout = timeout
        self.scope = socket.if_nametoindex(iface)
        self._listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listen.bind(("127.0.0.1", 0))
        self._listen.listen(8)
        self.port = self._listen.getsockname()[1]
        self._closed = False
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        while not self._closed:
            try:
                client, _ = self._listen.accept()
            except OSError:
                return
            threading.Thread(target=self._relay, args=(client,), daemon=True).start()

    def _relay(self, client):
        server = None
        try:
            server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            server.settimeout(self.timeout)
            server.connect((self.ll_host, self.target_port, 0, self.scope))
            server.settimeout(None)
            client.settimeout(None)
            while True:
                r, _, _ = select.select([client, server], [], [], 30)
                if not r:
                    continue
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (server if s is client else client).sendall(data)
        except Exception:
            pass
        finally:
            try:
                client.close()
            except Exception:
                pass
            if server is not None:
                try:
                    server.close()
                except Exception:
                    pass

    def close(self):
        self._closed = True
        try:
            self._listen.close()
        except Exception:
            pass


def _port_open(host, port, timeout=1.5):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except OSError:
        return False


# ─────────────────────────── 8080 WebUI 会话 ───────────────────────────

class FhSession:
    """8080 FiberHome UI 会话：登录会话绑定在同一条 TCP 连接上。"""

    def __init__(self, host, port=8080, timeout=8):
        self.host = host
        self.port = port
        self.conn = http.client.HTTPConnection(host, port, timeout=timeout)

    def request(self, method, path, body=None, headers=None):
        self.conn.request(method, path, body=body, headers=headers or {})
        r = self.conn.getresponse()
        data = r.read()
        return r.status, data, dict(r.getheaders())

    def get(self, path, headers=None):
        st, data, _ = self.request("GET", path, headers=headers)
        return st, data

    def get_json(self, path):
        st, data = self.get(path)
        try:
            return st, json.loads(data.decode("utf-8", "replace"), strict=False)
        except Exception:
            return st, None

    def post_form(self, path, fields, headers=None):
        h = {"Content-Type": "application/x-www-form-urlencoded"}
        if headers:
            h.update(headers)
        return self.request("POST", path, urllib.parse.urlencode(fields), h)

    def login(self, user, password):
        self.get("/")
        self.get(LOGIN_PATH)
        enc = base64.b64encode(
            ("user_name=%s&password=%s" % (user, password)).encode()).decode()
        st, data, _ = self.post_form(LOGIN_PATH, {"encodeUP": enc})
        if b"index_main" not in data:
            return False
        st, data = self.get("/index_main")
        return st == 200 and len(data) > 100

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass


# ─────────────────────────── 备份 / FTP / 解析 ───────────────────────────

def _ftp_connect(host, port, user, password, timeout=10):
    ftp = ftplib.FTP()
    ftp.connect(host, port, timeout=max(10.0, float(timeout)))
    ftp.login(user, password)
    return ftp


def _ftp_basenames(ftp, path):
    try:
        names = ftp.nlst(path)
    except ftplib.error_perm:
        return []
    out = []
    for n in names:
        base = os.path.basename(str(n).rstrip("/"))
        if base and base not in (".", ".."):
            out.append(base)
    return out


def ftp_backup_exists(host, ftp_port, user, password, usb_name, timeout=10):
    """U 盘上是否已有可下载的旧备份。"""
    ftp = _ftp_connect(host, ftp_port, user, password, timeout=timeout)
    try:
        names = _ftp_basenames(ftp, "/%s/%s" % (usb_name, BACKUP_DIRNAME))
        return BACKUP_FILENAME in names
    finally:
        try:
            ftp.close()
        except Exception:
            pass


def usbdev_candidates(info):
    """imagefileupdate_usbdev 正常是 "usb1_0"；/mnt 下多出目录时固件会用
    裸换行拼接多个目录名，导致 JSON 里出现控制字符。"""
    raw = (info or {}).get("imagefileupdate_usbdev", "") or ""
    return [x.strip() for x in re.split(r"[\r\n]+", raw) if x.strip()]


def pick_usb_name(candidates):
    for name in candidates:
        if name.lower().startswith("usb"):
            return name
    return candidates[0] if candidates else ""


def delete_stale_backups(host, ftp_port, user, password, usb_name, extra_dirs, timeout=10):
    """删除 /mnt 下被误识别为 USB 的冗余备份目录，以及 U 盘里的旧备份文件。"""
    ftp = _ftp_connect(host, ftp_port, user, password, timeout=timeout)
    try:
        for d in extra_dirs:
            if not d or d == usb_name or "/" in d or d in (".", ".."):
                continue
            for name in _ftp_basenames(ftp, "/" + d):
                try:
                    ftp.delete("/%s/%s" % (d, name))
                except ftplib.error_perm:
                    pass
            try:
                ftp.rmd("/" + d)
            except ftplib.error_perm:
                pass
        bdir = "/%s/%s" % (usb_name, BACKUP_DIRNAME)
        for name in _ftp_basenames(ftp, bdir):
            if name.startswith(BACKUP_FILENAME):
                try:
                    ftp.delete(bdir + "/" + name)
                except ftplib.error_perm:
                    pass
        try:
            ftp.rmd(bdir)
        except ftplib.error_perm:
            pass
    finally:
        try:
            ftp.close()
        except Exception:
            pass


def read_backup_state(session):
    st, state = session.get_json(IMAGE_PATH)
    if not isinstance(state, dict) or not isinstance(state.get("IMAGEFILEUPDATE"), dict):
        raise RuntimeError("读取 imagefileupdate.cgi 状态失败")
    return state["IMAGEFILEUPDATE"]


def _wait_backup_success(session):
    st, after = session.get_json(IMAGE_PATH)
    if (after or {}).get("IMAGEFILEUPDATE", {}).get("imagefileupdate_sucess") == "1":
        return True
    for _ in range(10):
        time.sleep(0.3)
        st, after = session.get_json(IMAGE_PATH)
        if (after or {}).get("IMAGEFILEUPDATE", {}).get("imagefileupdate_sucess") == "1":
            return True
    return False


def trigger_usb_backup(session, usb_name):
    """调隐藏的 imagefileupdate.cgi 把配置备份到光猫 U 盘。"""
    params = urllib.parse.urlencode({"localdev": usb_name})
    body = params + "&sessionkey=" + ("%04d" % len(params))
    st, data, _ = session.request(
        "POST", IMAGE_PATH, body,
        {"Content-Type": "application/x-www-form-urlencoded",
         "Referer": "http://%s:%d/index_main" % (session.host, session.port)})
    if st != 200 or (b'"success": true' not in data and b'"success":true' not in data):
        raise RuntimeError("触发备份失败: HTTP %s %r" % (st, data[:120]))
    if not _wait_backup_success(session):
        raise RuntimeError("备份未成功（U 盘空间、只读或已有同名文件？）")


def download_backup(host, ftp_port, user, password, usb_name, timeout=10):
    remote = "/%s/%s/%s" % (usb_name, BACKUP_DIRNAME, BACKUP_FILENAME)
    ftp = _ftp_connect(host, ftp_port, user, password, timeout=timeout)
    try:
        buf = bytearray()
        ftp.retrbinary("RETR " + remote, buf.extend)
        try:
            ftp.quit()
        except Exception:
            ftp.close()
        return bytes(buf)
    finally:
        try:
            ftp.close()
        except Exception:
            pass


def parse_backup(data):
    """ctce8_HG2xxG.cfg：tar → 每个成员是 Base64 → 解出配置，返回凭据。"""
    tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    decoded = {}
    for m in tf.getmembers():
        if not m.isfile():
            continue
        raw = tf.extractfile(m).read()
        try:
            decoded[m.name] = base64.b64decode(raw)
        except Exception:
            pass
    tf.close()
    if "factory.conf" not in decoded or "param.xml" not in decoded:
        raise RuntimeError("备份包结构不符合预期（缺少 factory.conf / param.xml）")

    conf_text = decoded["factory.conf"].decode("utf-8", "replace")
    conf = {}
    for line in conf_text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            conf[k.strip()] = v.strip()

    xml_text = decoded["param.xml"].decode("utf-8", "replace")
    xml_params = {}
    for name in ("TelnetUserName", "TelnetPassword", "TelnetPort"):
        m = re.search(r'<param name="' + name + r'"[^>]*value="([^"]*)"', xml_text)
        if m:
            xml_params[name] = m.group(1)
    m = re.search(r'<param name="Password"[^>]*dev_func="dev_X_CT_COM_TeleComAccount_Password"[^>]*value="([^"]*)"', xml_text)

    super_user = conf.get("TelecomAccount") or "telecomadmin"
    super_pwd = conf.get("TelecomPasswd") or (m.group(1) if m else "")
    telnet_user = xml_params.get("TelnetUserName") or "root"
    telnet_pwd = xml_params.get("TelnetPassword") or ""
    if not super_pwd or not telnet_pwd:
        raise RuntimeError("未能从备份中解出超级密码或 Telnet 密码")
    if m and super_pwd != m.group(1):
        raise RuntimeError("factory.conf 与 param.xml 中的超管密码不一致")
    return {
        "super_user": super_user,
        "super_pwd": super_pwd,
        "telnet_user": telnet_user,
        "telnet_pwd": telnet_pwd,
        "telnet_port": xml_params.get("TelnetPort") or "23",
        "brmac": conf.get("brmac", ""),
        "serial": conf.get("SerialNumber", ""),
        "software": conf.get("SoftwareVersion", ""),
    }


# ─────────────────────────── HG6201T 分支 ───────────────────────────

def ask_backup_choice():
    log("INFO", "发现旧的备份文件，可下载现有备份或重新生成")
    log("HINT", "  1. 直接下载该备份")
    log("HINT", "  2. 删除并重新备份")
    while True:
        try:
            choice = input("请选择 [1/2]: ").strip()
        except EOFError:
            raise RuntimeError("未选择备份处理方式")
        if choice == "1":
            return "download"
        if choice == "2":
            return "renew"
        log("WARN", "请输入 1 或 2")


class HG6201T:
    def __init__(self, host, port=8080, timeout=15, ftp_port=21, telnet_port=23):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.ftp_port = ftp_port
        self.telnet_port = telnet_port
        self.forwarder = None
        self.web_host = host
        self.web_port = port
        self._prepared = False

    def prepare(self):
        if self._prepared:
            return
        direct = False
        try:
            s = socket.create_connection((self.host, self.port), timeout=min(2.5, self.timeout))
            s.close()
            direct = True
        except OSError:
            direct = False
        if not direct:
            ll, iface = discover_ipv6_link_local(self.host)
            self.forwarder = _LinkLocalForwarder(ll, iface, self.port, timeout=self.timeout)
            self.web_host = "127.0.0.1"
            self.web_port = self.forwarder.port
            log("INFO", "8080 直连不可达，改走 IPv6 链路本地 %s（%s）" % (ll, iface))
        self._prepared = True

    def new_session(self):
        return FhSession(self.web_host, self.web_port, timeout=self.timeout)

    def close(self):
        if self.forwarder is not None:
            self.forwarder.close()
            self.forwarder = None

    def _verify_super(self, user, password):
        s = self.new_session()
        try:
            ok = s.login(user, password)
        finally:
            s.close()
        if not ok:
            raise RuntimeError("超管口令登录校验失败")
        log("AUTH", "超管账号 %s 登录校验通过" % user)

    def _telnet_verify(self, user, password):
        try:
            tn = Telnet(self.host, self.telnet_port, timeout=self.timeout)
        except OSError:
            return False
        try:
            return tn.login(user, [password])
        finally:
            tn.close()

    def _enable_telnet(self, user, password, brmac):
        key = re.sub(r"[^0-9A-Fa-f]", "", brmac or "").upper()
        if len(key) != 12:
            raise RuntimeError("brmac 无效，无法开启 Telnet")
        s = self.new_session()
        try:
            if not s.login(user, password):
                raise RuntimeError("超管登录失败，无法开启 Telnet")
            path = "/cgi-bin/telnetenable.cgi?telnetenable=1&key=" + key
            st, data, _ = s.request("GET", path)
            text = re.sub(r"<[^>]+>", " ", data.decode("utf-8", "replace")).strip()
            log("HTTP", "%s → %d %s" % (path, st, (text[:60] or "空响应")))
        finally:
            s.close()
        for _ in range(20):
            if _port_open(self.host, self.telnet_port, 1.0):
                return True
            time.sleep(0.25)
        return False

    def run(self, user, password, choice=None, enable_telnet=False):
        log("INFO", "烽火 HG6201T 流程  目标 %s:%d" % (self.host, self.port))
        self.prepare()
        try:
            session = self.new_session()
            try:
                try:
                    ok = session.login(user, password)
                except Exception as e:
                    raise RuntimeError("8080 WebUI 连接失败：%s" % e)
                if not ok:
                    raise AuthError("8080 WebUI 登录失败（%s）" % user)
                log("AUTH", "8080 WebUI %s 登录成功" % user)

                info = read_backup_state(session)
                candidates = usbdev_candidates(info)
                if not candidates:
                    raise RuntimeError("U 盘未挂载或未被识别（imagefileupdate_usbdev 为空）")
                usb_name = pick_usb_name(candidates)
                extra_dirs = [c for c in candidates if c != usb_name]

                try:
                    has_old = ftp_backup_exists(self.host, self.ftp_port, user, password, usb_name)
                except Exception as e:
                    has_old = False
                    log("DEBUG", "FTP 检查旧备份失败：%s" % e)

                if extra_dirs or has_old:
                    if choice is None:
                        choice = ask_backup_choice()
                    if choice == "download" and has_old:
                        log("INFO", "直接下载 U 盘已有备份")
                    else:
                        if choice == "download":
                            log("WARN", "U 盘没有可直接下载的备份，改为重新备份")
                        log("INFO", "清理旧备份并重新生成")
                        delete_stale_backups(self.host, self.ftp_port, user, password,
                                             usb_name, extra_dirs, timeout=self.timeout)
                        info = read_backup_state(session)
                        usb_name = pick_usb_name(usbdev_candidates(info)) or usb_name
                        trigger_usb_backup(session, usb_name)
                else:
                    log("INFO", "生成配置备份")
                    trigger_usb_backup(session, usb_name)

                data = download_backup(self.host, self.ftp_port, user, password, usb_name,
                                       timeout=self.timeout)
                log("HTTP", "FTP /%s/%s/%s → %d 字节"
                    % (usb_name, BACKUP_DIRNAME, BACKUP_FILENAME, len(data)))
                creds = parse_backup(data)
            finally:
                session.close()

            self._verify_super(creds["super_user"], creds["super_pwd"])

            if not _port_open(self.host, self.telnet_port, 1.5):
                if enable_telnet:
                    log("INFO", "Telnet 端口未开放，尝试使用 brmac 开启")
                    if not self._enable_telnet(creds["super_user"], creds["super_pwd"],
                                               creds.get("brmac", "")):
                        log("WARN", "Telnet 开启失败")
                else:
                    log("INFO", "Telnet 端口未开放（可加 --enable-telnet 尝试开启）")
            if _port_open(self.host, self.telnet_port, 1.0):
                if self._telnet_verify(creds["telnet_user"], creds["telnet_pwd"]):
                    log("AUTH", "Telnet %s 登录成功" % creds["telnet_user"])
                else:
                    log("WARN", "Telnet 口令登录校验失败")
            return creds
        finally:
            self.close()
