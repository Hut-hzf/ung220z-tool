#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""烽火 HG6201T（电信天翼网关）

家族：烽火 FiberHome
默认端口：8080（FiberHome GateWay 界面）
用法：python3 models/hg6201t.py -H 192.168.1.1 -u useradmin -P '普通用户密码'

流程：
  1. useradmin 登录 8080 WebUI
  2. imagefileupdate.cgi 把配置备份到 U 盘
  3. FTP 下载 ctce8_HG2xxG.cfg → 解 tar/Base64 → 超管与 Telnet 口令
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from models._base import run

if __name__ == "__main__":
    sys.exit(run("hg6201t", 8080))
