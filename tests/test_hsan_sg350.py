# -*- coding: utf-8 -*-
"""星网锐捷 SG350HXV3 配置容器离线测试（合成容器，不联网、不碰真机）。

只覆盖纯本地逻辑：容器解密、gzip/tar 解包、账号表与 WAN 表解析。
设备侧流程（Telnet → 8686 → 取回）由真实运行验证，这里不 mock 网络。
"""
import gzip
import hashlib
import io
import os
import random
import struct
import sys
import tarfile
import unittest

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ontkit import hsan_sg350  # noqa: E402

XML = """<?xml version="1.0" encoding="UTF-8"?>
<Config>
 <Dir Name="SYSMNG_ACCOUNT_ATTR_TAB"> <!--index=0-->
  <Value Name="ucTeleAccountEnable" Value="1"/>
  <Value Name="web_disable" Value="0"/>
  <Value Name="aucTeleAccountName" Value="tele&lt;admin&gt;"/>
  <Value Name="aucTeleAccountPassword" Value="p&amp;ss#1"/>
  <Value Name="aucUserAccountName" Value="user"/>
  <Value Name="aucUserAccountPassword" Value="u12345"/>
 </Dir>
 <Dir Name="WAN_CONNECTION_ATTR_TAB"> <!--index=0-->
  <Value Name="aucWanName" Value="1_TR069_R_VID_46"/>
  <Value Name="aucWanIfName" Value="wan1_46"/>
  <Value Name="ulVlanIdMark" Value="46"/>
  <Value Name="ucConnectionType" Value="1"/>
  <Value Name="aucUsername" Value=""/>
  <Value Name="aucPassword" Value=""/>
  <Value Name="aucMACAddress" Value="aabbccddeeff"/>
 </Dir>
 <Dir Name="WAN_CONNECTION_ATTR_TAB"> <!--index=1-->
  <Value Name="aucWanName" Value="2_INTERNET_R_VID_41"/>
  <Value Name="aucWanIfName" Value="pppoe-wan2_41"/>
  <Value Name="ulVlanIdMark" Value="41"/>
  <Value Name="ucConnectionType" Value="1"/>
  <Value Name="aucUsername" Value="13800000000@139.gd"/>
  <Value Name="aucPassword" Value="pppoe-pass"/>
  <Value Name="ucNATEnabled" Value="1"/>
  <Value Name="aucMACAddress" Value="aabbccddeeff"/>
 </Dir>
 <Dir Name="WAN_CONNECTION_ATTR_TAB"> <!--index=2-->
  <Value Name="aucWanName" Value=""/>
 </Dir>
</Config>
"""


def _aes(key, iv, data, encrypt):
    c = Cipher(algorithms.AES(key), modes.CBC(iv))
    op = c.encryptor() if encrypt else c.decryptor()
    return op.update(data) + op.finalize()


def pad(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def build_container(xml_bytes=None, key=None, seed=20261231, blob=None):
    """按设备侧的格式反向合成一个容器：tar/gzip → 帧序列 → 头部 → 容器。"""
    xml_bytes = XML.encode("utf-8") if xml_bytes is None else xml_bytes
    rnd = random.Random(seed)
    key = key or bytes(rnd.randrange(256) for _ in range(16))

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        info = tarfile.TarInfo("tmp_encrypt_file")
        info.size = len(xml_bytes)
        tf.addfile(info, io.BytesIO(xml_bytes))
    gz = gzip.compress(tar_buf.getvalue(), mtime=0)   # 设备侧是 gzip，不是裸 zlib

    frames = bytearray()
    for i in range(0, len(gz), 1023):          # 每帧明文 <= 1023，末帧可短
        iv = bytes(rnd.randrange(256) for _ in range(16))
        frames += iv + _aes(key, iv, pad(gz[i:i + 1023]), True)

    blobs = blob or [bytes(rnd.randrange(256) for _ in range(0x80)) for _ in range(4)]
    pwd = bytes(a ^ b ^ c for a, b, c in zip(*blobs[:3]))
    k0 = hashlib.pbkdf2_hmac("sha256", pwd, blobs[3], 10000, 16)

    p2 = bytes(rnd.randrange(256) for _ in range(32))     # p2[:16] 是 h1 的 AES key
    iv2 = bytes(rnd.randrange(256) for _ in range(16))
    h2 = iv2 + _aes(k0, iv2, p2, True)
    iv1 = bytes(rnd.randrange(256) for _ in range(16))
    h1 = iv1 + _aes(p2[:16], iv1,
                    key + bytes(rnd.randrange(256) for _ in range(16)), True)

    hx = h1.hex() + ", " + h2.hex()
    head = struct.pack("<I", 0x200 + len(hx)) + b"".join(blobs) + hx.encode("ascii")
    return head + bytes(frames), key


class ContainerTests(unittest.TestCase):
    def test_roundtrip_accounts_and_wan(self):
        raw, key = build_container()
        plain, got_key = hsan_sg350.decrypt_container(raw)
        self.assertEqual(got_key, key)
        self.assertEqual(plain[:2], b"\x1f\x8b")

        files = hsan_sg350.unpack(plain)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0], ("tmp_encrypt_file", XML.encode("utf-8")))

        acc = hsan_sg350.parse_accounts(XML)
        self.assertEqual(acc["tele_user"], "tele<admin>")
        self.assertEqual(acc["tele_password"], "p&ss#1")
        self.assertEqual(acc["user_password"], "u12345")
        self.assertEqual(acc["tele_enable"], "1")
        self.assertEqual(acc["web_disable"], "0")

    def test_parse_wan_skips_empty_rows(self):
        wan = hsan_sg350.parse_wan(XML)
        self.assertEqual([w["aucWanName"] for w in wan],
                         ["1_TR069_R_VID_46", "2_INTERNET_R_VID_41"])
        self.assertEqual(wan[1]["ulVlanIdMark"], "41")
        self.assertEqual(wan[1]["aucPassword"], "pppoe-pass")

    def test_multiframe_container(self):
        big = ("<!-- %s -->" % ("x" * 4000)) + XML
        raw, key = build_container(big.encode("utf-8"), seed=7)
        plain, got_key = hsan_sg350.decrypt_container(raw)
        self.assertEqual(got_key, key)
        self.assertEqual(hsan_sg350.unpack(plain)[0][1], big.encode("utf-8"))

    def test_short_container_rejected(self):
        with self.assertRaises(hsan_sg350.FormatError):
            hsan_sg350.decrypt_container(b"\x01\x02\x03")

    def test_wrong_header_length_rejected(self):
        raw, _ = build_container()
        with self.assertRaises(hsan_sg350.FormatError):
            hsan_sg350.decrypt_container(struct.pack("<I", 0x10) + raw[4:])

    def test_non_container_body_rejected(self):
        raw, _ = build_container()
        with self.assertRaises(hsan_sg350.FormatError):
            hsan_sg350.decrypt_container(b"<html>" + raw[6:])

    def test_not_gzip_rejected(self):
        with self.assertRaises(hsan_sg350.FormatError):
            hsan_sg350.unpack(b"PK\x03\x04not-a-gzip-stream")

    def test_missing_account_table_rejected(self):
        with self.assertRaises(hsan_sg350.FormatError):
            hsan_sg350.parse_accounts("<Config></Config>")


if __name__ == "__main__":
    unittest.main()
