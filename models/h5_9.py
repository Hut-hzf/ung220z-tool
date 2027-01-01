#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""吉比特/中兴 H5-9（中国移动「智能家庭网关 类型十八」）

家族：ZTE 系（.gch 框架 + sendcmd）
默认端口：80
兼容两条固件路径：
  * 旧版/部分省份：telnet.gch → Telnet → sidbg 解密
  * V32.AA1.04/A1.05：telnet.gch 已移除，自动回退 td.gch 打开 LAN Telnet；
    再按表读取大配置，避开 Telnet 整文件传输截断
注意：:8080 无 webFac 工厂口，不要用 --mode factory。
用法：python models/h5_9.py -i 192.168.1.1 -u user -p '贴纸密码' --no-browser
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ung220z

if __name__ == "__main__":
    sys.exit(ung220z.main())
