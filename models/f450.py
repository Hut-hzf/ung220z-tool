#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""中兴 ZXHN F450（天翼智能网关，V2.0.0P1T1）

家族：ZTE 系 · LuCI 分支（/cgi-bin/luci/*）
默认端口：门户/静态 8080，LuCI 管理面 80
用法：python3 models/f450.py -H 192.168.1.1 -u useradmin -P '背面贴纸密码' --extract
注意：本机型 telnet 三开关默认全 0，.gch 与 webFac 均不存在，只能走存储接口外带链路。
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from models._base import run

if __name__ == "__main__":
    sys.exit(run("luci", 8080))