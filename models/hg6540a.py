#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""烽火 HG6540A

家族：烽火 FiberHome fhtool
默认端口：8080
适用：硬件 V4.3.1

用法：
  python3 models/hg6540a.py -H 192.168.1.1 -m AA:BB:CC:DD:EE:FF

流程：/fh_tool/api TelnetEnable（AES-CBC）→
      telnetadmin / FH-nE7jA%5m<MAC后6位> → su → load_cli factory →
      show admin_name / admin_pwd
"""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
from models._base import run

if __name__ == "__main__":
    sys.exit(run("fiberhome_fhtool", 8080))
