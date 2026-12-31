#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""星网锐捷 SG350HXV3（中国移动，HSAN webcmcc 定制，XG-PON）

家族：HSAN webcmcc + hi_encrypt 配置容器（与九联 UNG953H 的 boaform CGI 流程不同）
默认端口：80（管理页）；另有 8686 的 busybox httpd，用于取回配置容器
用法：python3 models/sg350hxv3.py -H 192.168.1.1 -P '<Telnet 口令>'

流程要点：
  * Telnet(23) 用设备普通账号登录，执行 /tmp/sh 拿到 setuid root（uid=1003 euid=0）
  * 把 /config/work{,b}/lastgood.xml 拷进 /tmp/www/pull/，用裸 socket 从 8686 取回
  * 容器 = 4×0x80 blob + h1/h2 + 0x410 帧，PBKDF2 + 两级 AES-CBC 派生 mainkey
  * 明文 = gzip(tar(tmp_encrypt_file))，解析 SYSMNG_ACCOUNT_ATTR_TAB 取超管账号
  * 主备两个分区交叉校验，口令与 mainkey 都对得上才算成功
  * 只读：不写设备配置、不改任何口令；TR-069 改了超管口令时重跑一次即可读回当前值
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models._base import run  # noqa: E402

if __name__ == "__main__":
    sys.exit(run("sg350", 80))
