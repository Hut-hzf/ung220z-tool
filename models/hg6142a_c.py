#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""烽火 HG6142A-C（湖北联通，CU 平台）

家族：烽火联通 CU 平台（/cgi-bin/ajax 后端，issue #46）
默认端口：80（23/443/8080/8443 全关）
已确认：普通账号登录后可读超管账号名（CUAdmin）与完整 WAN 表（PPPoE 账号明文）；
        尚未找到读取超管口令的接口。
用法：python3 models/hg6142a_c.py -H 192.168.1.1 -u user -P '贴纸密码'
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from models._base import run

if __name__ == "__main__":
    sys.exit(run("fiberhome_cu", 80))
