# -*- coding: utf-8 -*-
"""星网锐捷 SG350HXV3（中国移动 HSAN webcmcc 定制，XG-PON 智能家庭网关）

设备上 Telnet 登录普通账号后执行 /tmp/sh（固件生成的 setuid busybox sh）即
euid=0；把 /config/work{,b}/lastgood.xml 拷进 8686 的 httpd 根目录取回，
本地按 hi_encrypt.so 的容器格式解密，再从明文 XML 里取账号与 WAN 信息。

流程：
  1. Telnet(23) → /tmp/sh                    → uid=1003(admin) euid=0(root)
  2. cp lastgood.xml /tmp/www/pull/          → 记录设备侧 md5
  3. 裸 socket GET :8686/pull/<name>         → 取回容器（走系统代理会被拦成 503）
  4. 容器 = u32LE 头长 + 4×0x80 blob + h1/h2 十六进制串 + 0x410 帧序列
  5. 明文 = gzip(tar(tmp_encrypt_file))      → 解析账号表 / WAN 连接表

设计取舍：每次运行都重新读一遍。TR-069 会下发新的超管口令，工具只保证
「随时能读回当前明文」，不写设备配置、不改任何口令，也不碰 Web 登录。

容器头部（相对偏移）：
  0x000  u32 LE  L           总头长 = 0x200 + 十六进制串长度（实测 0x2C2）
  0x004  blob1..blob4        各 0x80 字节，到 0x204 结束
  0x204  h1hex ", " h2hex    各 96 个十六进制字符（48 字节 = 16B IV + 32B 密文）
  0x204+(L-0x200)            帧序列，每帧 0x410 字节

密钥派生（hi_encrypt.so sub_30f4）：
  pwd  = blob1 XOR blob2 XOR blob3   （与直觉相反：第 4 个 blob 当 salt）
  salt = blob4
  k0   = PBKDF2-HMAC-SHA256(pwd, salt, 10000, 16)
  p2   = AES128-CBC-dec(k0, h2)      32B，其中 p2[:16] 是下一级的 IV
  key  = AES128-CBC-dec(p2[:16], h1)[:16]

帧格式（hi_encrypt_aes_cbc_de）：16B 随机 IV + 最多 1024B 密文，帧内 CBC，
末块 PKCS7；不足 32 字节的尾帧直接丢弃。
"""
import hashlib
import html
import io
import json
import os
import re
import socket
import struct
import tarfile
import time
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .core import Telnet, log

FRAME = 0x410                 # 每帧 16B IV + 1024B 密文
BLOB = 0x80                   # 头里的 4 个 128B blob
HEAD = 4 + 4 * BLOB           # 0x204，十六进制串的起始偏移
MAIN_CFG = "/config/work/lastgood.xml"
BAK_CFG = "/config/workb/lastgood.xml"
WWW_DIR = "/tmp/www/pull"
SHELL = "/tmp/sh"
MAKE_SHELL = ("cp -f /bin/busybox %s; chown root:root %s; chmod 4755 %s"
              % (SHELL, SHELL, SHELL))

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_PROMPT = re.compile(r"^[~\w./\- ]{0,24}[#$]$")


class AuthError(Exception):
    """Telnet 口令不对，或者登录后没拿到 root。"""


class FormatError(Exception):
    """取回的内容不是已知的配置容器格式。"""


def _aes_cbc(key, data, encrypt=False):
    """data = 16B IV + N*16B；返回 N*16B。"""
    if len(data) < 32 or (len(data) - 16) % 16:
        raise FormatError("AES 数据块长度不对：%d" % len(data))
    c = Cipher(algorithms.AES(key), modes.CBC(data[:16]))
    op = c.encryptor() if encrypt else c.decryptor()
    return op.update(data[16:]) + op.finalize()


def _unpad(buf):
    pad = buf[-1] if buf else 0
    if 1 <= pad <= 16 and buf[-pad:] == bytes([pad]) * pad:
        return buf[:-pad]
    return buf


def decrypt_container(raw):
    """配置容器 → (gzip 明文, 16B mainkey)。"""
    if len(raw) < HEAD + 32:
        raise FormatError("容器太短：%d 字节" % len(raw))
    hlen = struct.unpack("<I", raw[:4])[0]
    if hlen < 0x200 or HEAD + (hlen - 0x200) > len(raw):
        raise FormatError("头部长度字段不合法：0x%X" % hlen)
    blobs = [raw[4 + i * BLOB:4 + (i + 1) * BLOB] for i in range(4)]
    hx = raw[HEAD:HEAD + (hlen - 0x200)].decode("ascii", "replace")
    h1_hex, _, h2_hex = (part.strip() for part in hx.partition(","))
    if len(h1_hex) != 96 or len(h2_hex) != 96:
        raise FormatError("h1/h2 长度不是 96：%d/%d" % (len(h1_hex), len(h2_hex)))

    pwd = bytes(a ^ b ^ c for a, b, c in zip(*blobs[:3]))
    k0 = hashlib.pbkdf2_hmac("sha256", pwd, blobs[3], 10000, 16)
    p2 = _aes_cbc(k0, bytes.fromhex(h2_hex))
    key = _aes_cbc(p2[:16], bytes.fromhex(h1_hex))[:16]

    body = raw[HEAD + (hlen - 0x200):]
    frames = len(body) // FRAME
    plain = bytearray()
    for i in range(0, len(body), FRAME):
        frame = body[i:i + FRAME]
        if len(frame) < 32:
            break                      # 尾部残帧
        plain += _unpad(_aes_cbc(key, frame))
    log("DATA", "头长 0x%X，主体 %d 字节 / %d 帧，明文 %d 字节，mainkey=%s"
        % (hlen, len(body), frames, len(plain), key.hex()))
    return bytes(plain), key


def unpack(plain):
    """gzip → tar → [(成员名, 字节)]。"""
    if plain[:2] != b"\x1f\x8b":
        raise FormatError("明文不是 gzip（magic=%s）" % plain[:2].hex())
    tar_bytes = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(plain)
    files = []
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tf:
        for member in tf.getmembers():
            if member.isfile():
                files.append((member.name, tf.extractfile(member).read()))
    if not files:
        raise FormatError("tar 里没有文件")
    return files


def _dirs(xml, name):
    return re.findall(r'<Dir Name="%s">(.*?)</Dir>' % re.escape(name), xml, re.S)


def _values(block):
    return {k: html.unescape(v)
            for k, v in re.findall(r'<Value Name="([^"]+)" Value="([^"]*)"', block)}


def parse_accounts(xml):
    """SYSMNG_ACCOUNT_ATTR_TAB → 超管 / 普通账号。"""
    blocks = _dirs(xml, "SYSMNG_ACCOUNT_ATTR_TAB")
    if not blocks:
        raise FormatError("配置里没有 SYSMNG_ACCOUNT_ATTR_TAB")
    v = _values(blocks[0])
    return {
        "tele_user": v.get("aucTeleAccountName", ""),
        "tele_password": v.get("aucTeleAccountPassword", ""),
        "user_user": v.get("aucUserAccountName", ""),
        "user_password": v.get("aucUserAccountPassword", ""),
        "tele_enable": v.get("ucTeleAccountEnable", ""),
        "web_disable": v.get("web_disable", ""),
    }


WAN_FIELDS = ("aucWanName", "aucWanIfName", "ulVlanIdMark", "uc8021pMark",
              "aucUsername", "aucPassword", "ucConnectionType", "ucServiceList",
              "ucNATEnabled", "aucMACAddress")


def parse_wan(xml):
    """WAN_CONNECTION_ATTR_TAB → 每条 WAN 连接（桥接改造要用的字段一并在内）。"""
    out = []
    for block in _dirs(xml, "WAN_CONNECTION_ATTR_TAB"):
        v = _values(block)
        if not v.get("aucWanName"):
            continue
        out.append({k: v.get(k, "") for k in WAN_FIELDS})
    return out


def port_open(host, port, timeout=2):
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return True
    except OSError:
        return False


def _run(t, cmd, timeout=20, quiet=0.6):
    """执行一条命令并返回输出。

    自己按「连续 quiet 秒没有新字节」判定结束，不用 core.Telnet.run 的
    echo 哨兵——哨兵法会把 `~ # echo` 这类回显残留在输出里。
    """
    t.buf = ""
    t.send(cmd)
    end = time.time() + timeout
    idle = 0.0
    while time.time() < end:
        before = len(t.buf)
        t.read_for(0.2)
        idle = 0.0 if len(t.buf) > before else idle + 0.2
        if idle >= quiet:
            break
    raw = _ANSI.sub("", t.buf)
    lines = [l.strip() for l in raw.splitlines() if l.strip()]
    lines = [l for l in lines if not _PROMPT.match(l) and l != "echo"]
    if lines and cmd[:20] in lines[0]:
        lines = lines[1:]
    return "\n".join(lines).strip()


def _enter_shell(t):
    t.send(SHELL)
    time.sleep(0.8)
    t.read_for(0.8)


def root_shell(host, telnet_port=23, user="admin", password="", timeout=10):
    """Telnet 登录后切到 setuid root shell，返回可用的 Telnet 句柄。"""
    t = Telnet(host, telnet_port, timeout)
    if not t.login(user, [password], timeout):
        t.close()
        raise AuthError("Telnet 口令不对：%s@%s:%d" % (user, host, telnet_port))
    _enter_shell(t)
    out = _run(t, "id")
    if "euid=0" not in out:
        log("WARN", "%s 没生效，尝试重建 setuid shell" % SHELL)
        _run(t, MAKE_SHELL)
        _enter_shell(t)
        out = _run(t, "id")
    if "euid=0" not in out:
        t.close()
        raise AuthError("已登录 Telnet，但没拿到 root：%s" % out.replace("\n", " / "))
    log("AUTH", "Telnet 登录成功，%s" % out.splitlines()[0])
    return t


def pull(host, name, port=8686, timeout=20):
    """裸 socket 取 /pull/<name>：宿主 / 网关代理会把 8686 拦成 503，故绕开 urllib。"""
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        s.sendall(("GET /pull/%s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n"
                   % (name, host)).encode())
        buf = bytearray()
        while True:
            data = s.recv(65536)
            if not data:
                break
            buf += data
    finally:
        s.close()
    head, _, body = bytes(buf).partition(b"\r\n\r\n")
    status = head.split(b"\r\n")[0].decode("latin-1", "replace")
    if " 200 " not in status + " ":
        raise FormatError("8686 返回 %s（%d 字节）" % (status, len(body)))
    return body


def extract(host, port=8686, telnet_port=23, user="admin", password="",
            save_dir=None, timeout=20):
    """完整流程。返回 dict：ok / reason / tele / user / wan / mainkey / verified。"""
    res = {"ok": False, "host": host}
    if not port_open(host, telnet_port):
        res["reason"] = "telnet_closed"
        log("WARN", "Telnet %d 端口不通" % telnet_port)
        return res
    try:
        t = root_shell(host, telnet_port, user, password)
    except AuthError as e:
        res["reason"] = "telnet_auth"
        res["error"] = str(e)
        log("WARN", "%s" % e)
        return res

    names = ("cred_main.enc", "cred_bak.enc")
    try:
        _run(t, "mkdir -p %s" % WWW_DIR)
        for name, src in zip(names, (MAIN_CFG, BAK_CFG)):
            out = _run(t, "cp -f %s %s/%s" % (src, WWW_DIR, name))
            if out:
                log("WARN", "复制 %s 有输出：%s" % (src, out))
        listing = _run(t, "ls -l %s" % " ".join("%s/%s" % (WWW_DIR, n) for n in names))
        md5_out = _run(t, "md5sum %s" % " ".join("%s/%s" % (WWW_DIR, n) for n in names))
    finally:
        t.close()
    for line in listing.splitlines():
        log("DATA", line)

    want = {}
    for line in md5_out.splitlines():
        parts = line.split()
        if len(parts) == 2:
            want[os.path.basename(parts[1])] = parts[0].lower()

    blobs = {}
    for name in names:
        blobs[name] = pull(host, name, port, timeout)
        got = hashlib.md5(blobs[name]).hexdigest()
        log("DATA", "%s %d 字节 md5=%s" % (name, len(blobs[name]), got))
        if want.get(name) and want[name] != got:
            res["reason"] = "transfer_mismatch"
            log("WARN", "%s 传输校验失败：设备 %s / 本地 %s" % (name, want[name], got))
            return res

    parsed = {}
    for name, raw in blobs.items():
        plain, key = decrypt_container(raw)
        xml = unpack(plain)[0][1].decode("utf-8", "replace")
        parsed[name] = (parse_accounts(xml), parse_wan(xml), key)

    acc_main, wan_main, key_main = parsed["cred_main.enc"]
    acc_bak, _, key_bak = parsed["cred_bak.enc"]
    verified = (acc_main["tele_password"] == acc_bak["tele_password"]
                and key_main == key_bak)

    res.update({
        "ok": bool(acc_main["tele_user"] and acc_main["tele_password"]),
        "tele": [acc_main["tele_user"], acc_main["tele_password"]],
        "user": [acc_main["user_user"], acc_main["user_password"]],
        "tele_enable": acc_main["tele_enable"],
        "web_disable": acc_main["web_disable"],
        "mainkey": key_main.hex(),
        "wan": wan_main,
        "verified": verified,
        "size": len(blobs["cred_main.enc"]),
    })
    if not res["ok"]:
        res["reason"] = "no_account"
        log("WARN", "账号表为空，检查固件是否换了表名")
        return res

    log("DATA", "超管账号 %s / %s" % tuple(res["tele"]))
    log("DATA", "普通账号 %s / %s" % tuple(res["user"]))
    log("DATA", "主/备分区交叉验证：%s" % ("一致" if verified else "不一致"))
    for w in wan_main:
        log("DATA", "WAN %-22s vlan=%-3s type=%-2s pppoe=%s"
            % (w["aucWanName"], w["ulVlanIdMark"], w["ucConnectionType"],
               w["aucUsername"] or "-"))

    if save_dir:
        os.makedirs(save_dir, exist_ok=True)
        dst = os.path.join(save_dir, "SG350HXV3_cred.json")
        with open(dst, "w", encoding="utf-8") as fp:
            json.dump(res, fp, ensure_ascii=False, indent=2)
        log("INFO", "已写入 %s" % dst)
    return res
