#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""烽火 HG6145D1（中国移动 吉比特无源光纤接入用户端设备 / 智能家庭网关 类型2）

家族：烽火（FiberHome），thttpd + /cgi-bin/ajax 框架
默认端口：80（8080 上是 Jetty 的另一个 JSON 服务，与本流程无关）
用法：python3 models/hg6145d1.py -H 192.168.1.1 -m AA:BB:CC:DD:EE:FF

流程要点（与老机型 HG6042A1/HG6543C1 的差异）：
  * telnetenable.cgi 在 80 端口，不在 8080
  * key 用 br0（LAN 口）MAC，即标签 MAC 的 +1；用标签基础 MAC 会回 '0'（失败）
  * 判定成功看页面里的 if( '1' == '1' )，HTTP 200 不代表成功
  * Telnet：admin / Fh@<开启成功那个 MAC 的后 6 位大写>
  * load_cli factory → show admin_name / show admin_pwd
  * 老的 Web 页面登录：POST /cgi-bin/ajax（ajaxmethod=do_login，密码 base64），
    该 CGI 只吃 HTTP/1.0，HTTP/1.1 keep-alive 会 502
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from models._base import run

if __name__ == "__main__":
    sys.exit(run("fiberhome", 80))
