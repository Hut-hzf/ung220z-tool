#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""华为 HN8141N（XG-PON 天翼网关，e8-c 平台，无 WiFi）

家族：华为 ssmp（e8-c）
默认端口：8080（80 是电信定制门户，8080 才是华为原生 Web）
用法：python3 models/hn8141n.py -H 192.168.1.1 -u useradmin -P '贴纸密码'
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from models._base import run

if __name__ == "__main__":
    sys.exit(run("huawei", 8080))
