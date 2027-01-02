# ZXHN F450 超管凭据获取与桥接改造实践笔记

> 面向 [Hut-hzf/ung220z-tool](https://github.com/Hut-hzf/ung220z-tool) 的机型补充案例。
> 记录一台中国电信天翼智能网关 ZXHN F450（固件 `V2.0.0P1T1`）上，**如何拿回超管账号密码**、
> **如何把 WAN 改成桥接交给下级路由器拨号**，以及沿途踩到的坑与对应的处理方式。
> 文末给出 `ontkit` 适配这一固件家族的模块设计与 PR 清单。
>
> ⚠️ **本文所有凭据均已脱敏为 `<REDACTED>` 或占位符**，不含任何可直接使用的明文口令。
> 全部操作仅针对**本人自有设备**，用于找回自己遗忘的管理密码与网络结构调整。

---

## 目录

- [0. 一页速览](#0-一页速览)
- [1. 获取超管账号密码](#1-获取超管账号密码)
- [2. 改成桥接：流程与验证证据链](#2-改成桥接流程与验证证据链)
- [3. 难点分析](#3-难点分析)
- [4. 遇到的问题与处理方式](#4-遇到的问题与处理方式)
- [5. 对接参考项目 ung220z-tool](#5-对接参考项目-ung220z-tool)
- [附录 A. 配置包结构速查](#附录-a-配置包结构速查)
- [附录 B. 术语对照](#附录-b-术语对照)
- [附录 C. 素材出处与声明](#附录-c-素材出处与声明)

---

## 0. 一页速览

| 维度 | 结论 |
|---|---|
| 设备 | ZXHN F450（中兴，天翼智能网关，EPON），固件 `V2.0.0P1T1` |
| 管理面 | `192.168.1.1` — **80 端口 LuCI 管理面** / **8080 端口天翼自助门户（Mini web server）** |
| 默认超管口令 `nE7jA%5m` | ❌ **已被运营商改掉**，网页登录直接失败 |
| 突破口 | 普通用户 `useradmin` 登录 80 端口后，LuCI `storage` 三个接口无路径约束，可把任意文件**外带**到 Web 可下载目录 |
| 核心外带链 | `copyMove` → `rename`（改后缀绕白名单）→ `GET` docroot 下载 → 本地复原 |
| docroot | `/home/httpd/public`（不是 `/home/httpd`，需全盘搜索特征静态文件定位） |
| 配置包 `db_user_cfg.xml` | **不是加密**，是「72 字节文件头 + 分块 zlib 压缩」，无密钥，纯解压即可 |
| 取到的关键凭据 | 超管 `telecomadmin`、宽带 PPPoE 账号密码、WiFi PSK、root 哈希、FTP/Samba/TR069 账密（本文全部脱敏） |
| 桥接操作 | 8080 门户超管登录 → 网络 → 宽带设置 → `2_INTERNET_R_VID_41` → 路由改桥接 → 保存 |
| 桥接验证 | 路由器 `eth1.41` 上 `pppoe-wan` 拨号成功取到 CGNAT 地址；光猫 `192.168.1.1` 从路由器侧变为不可达 |
| 最大反直觉点 | 桥接后备份配置库里那条 WAN 仍记 `WANCType=0`（路由），**不能用配置库判断桥接是否生效** |
| 对参考项目的意义 | `zte_factory` / `zte_web` 两条主力路径在本机型**全部不可用**，需新增 `ontkit/zte_luci.py` 分支 |

---

## 1. 获取超管账号密码

### 1.1 起点：默认口令为什么不行

中兴天翼网关的教科书式超管口令是 `telecomadmin / nE7jA%5m`。本机的实际情况：

1. 用 `nE7jA%5m` 在 8080 门户登录 → 密码错误；
2. 用 `useradmin` + 设备背面贴纸密码登录 80 端口 LuCI → **成功**，但界面被裁掉大半（无 WAN 配置、无 TR069、无设备管理）；
3. 说明超管口令已被运营商在开通时改过，贴纸只剩普通用户凭据。

于是目标从「猜密码」切换为「**把设备自己的账号库读出来**」。这正是 `ung220z-tool` 的解题思路，但它的两条主力通道在本机型都不通（见 §1.2）。

### 1.2 前置判断：为什么不能照抄参考项目

开工前先做两分钟端口/指纹探测，避免在错误方向上耗时间：

| 探测项 | 结果 | 含义 |
|---|---|---|
| `23/telnet` | 关闭（`TS_Enable=0`、`Wan_Enable=0`、`Lan_Enable=0`） | `sidbg 1 DB decry` 这条最省事的路直接断掉 |
| `7547/TR-069` | 不可达 | 不能走 ACS 侧下发 |
| `8080` `Server` 头 | `Mini web server` | **不是** `.gch` CGI 框架 |
| `8080` 首页特征 | 无 `getpage.gch`、无 `Frm_Logintoken` 自增 | 天翼自助门户，不是中兴标准 Web 框架 |
| `/webFac`、`/webFacEntry` | 404 | `zte_factory` 的 webFac AES 工厂模式无入口 |
| `80` 首页特征 | LuCI 结构（`/cgi-bin/luci/...`） | 真正的可攻击面在这里 |

结论：**这台机器是「LuCI 分支」，不是 `.gch` 分支**。`ung220z-tool` 现有 `zte_factory`（webFacEntry AES）与 `zte_web`（依赖 telnet + `sidbg`）两条路径同时失效，必须另找入口。可用的入口就是 LuCI 自带的存储管理模块。

### 1.3 主链路：LuCI `storage` 三接口外带

思路一句话：**这台设备的存储管理接口只校验会话、不校验路径**，所以「复制 → 改名 → 从 Web 下载 → 复原」就能把设备上任意文件搬到自己电脑上。

#### 1.3.1 登录 LuCI（用普通用户即可）

用 `useradmin` / `<REDACTED>` 登录 80 端口，拿到会话 cookie 与页面内嵌的 `token` 参数。
本次实测中登录页的表单令牌是固定常量（不同设备一致），不是随机下发，因此脚本化登录不需要处理令牌轮换。

#### 1.3.2 三个接口

三个接口都在 `/cgi-bin/luci/admin/storage/` 下，方法均为 `POST`，请求需携带会话 cookie 与 URL 上的 `token`：

| 接口 | 关键参数 | 本次用途 |
|---|---|---|
| `openFolder` | `path=<绝对路径>` | 列任意目录，确认目标文件存在与权限 |
| `copyMove` | `opstr=copy\|<绝对源文件>\|<绝对目标目录>\|<文件名>`<br>`fileLists=<文件名>/` | 把 `/etc/shadow`、`/userconfig/cfg/*.xml` 复制到可写目录 |
| `rename` | `oldName=<绝对路径>/x.xml`<br>`newName=<绝对路径>/x.png` | 改后缀，绕过 8080 静态服务的白名单 |

关键点：`rename` 的存在是整条链的闭合点。8080 静态服务**只按后缀白名单放行**（`.gch` / `.png` / `.css` / `.gif` 等），不做路径归属校验；把 `.xml` 改成 `.png` 就能被当静态资源直接下载。

#### 1.3.3 定位 docroot（本次最绕的一步）

第一轮尝试把文件复制到 `/home/httpd/img/`，`GET` 返回 404 —— 说明 Web 根目录不在这里。
由于 `openFolder` 可以枚举任意目录，于是做了一次**全盘广度优先搜索**，找特征静态文件（门户 logo，例如 `ct_logo.png`）的真实落点，最终定位到：

```
/home/httpd/public/          ← 8080 门户的真实 docroot
/home/httpd/public/img/      ← 可写且可 GET 的落点
```

#### 1.3.4 外带与复原

对每个目标文件执行同一套四步：

1. `openFolder` 确认源文件存在；
2. `copyMove` 复制到 `/home/httpd/public/img/<随机名>.xml`；
3. `rename` 改成 `<随机名>.png`；
4. `GET http://192.168.1.1:8080/img/<随机名>.png` 下载原始字节。

本次搬出的四个文件（实测 HTTP 均返回 200）：

| 源文件 | 大小 | 用途 |
|---|---|---|
| `/etc/passwd` | 1705 B | 账户清单，确认残余高权限账户 |
| `/etc/shadow` | 1043 B | root 哈希 |
| `/userconfig/cfg/db_user_cfg.xml` | 32678 B | 当前运行配置包（含全部凭据） |
| `/userconfig/cfg/db_backup_cfg.xml` | 32678 B | 备份配置包（与主包内容一致） |

**收尾（必做）**：把 docroot 下所有新写入的文件删除，`/home/httpd/public/img/` 目录状态复原，最后用 `GET` 复核，全部返回 `404` 才算干净。本次复核通过。

> 之所以强调复原：这类设备 `/home/httpd` 可能是只读 squashfs + overlay，写进去的东西掉电不一定消失，会留在设备上成为长期暴露面。

### 1.4 配置包解包（真正的「解密」其实不涉及解密）

拿到 `db_user_cfg.xml`（32678 B）后，第一直觉是找 AES 密钥。**这是错的，本次浪费最多时间的地方就在这**。

实测结构（小端/大端均为大端）：

```
off 0x00 : 01 02 03 04 | 00 00 00 00 | 00 06 37 1a | 00 00 7f a6
           ↑固定魔数      ↑填充           ↑明文总长 407322  ↑文件长度 32678
off 0x10 : 00 01 00 00 | 65 d6 27 8b | 95 92 a7 d6 | 00 00 00 00
off 0x20 : 全 0 填充 …
off 0x3c : 00 01 00 00
off 0x40 : 00 00 19 b0 (=6576，首段压缩长度) | 00 00 19 f8 (=6648，下一段起始偏移)
off 0x48 : 78 da …   ← zlib 流，共 7 段，每段解压约 64 KB
```

解包算法只有一行核心逻辑：**从 `0x48` 起按段头给出的长度切块，逐段 `zlib.decompressobj().decompress()`，按顺序拼接**。没有任何密钥参与，也不需要构造 AES 上下文。

解包结果：明文 407,188 字符 / 324 张配置表。文件头里记录的总长 407,322 与实际长度差 134 字节（尾部边界与段尾填充），量级吻合，可作为解包成功与否的**自校验**。

### 1.5 解析配置表，提取凭据

解包出的 XML 是按 `<Tbl name="...">` 组织的「表-行-字段」三层结构，字段是 `<DM name="xxx" val="yyy">`。需要关注的表：

| 表名 | 取出的内容 |
|---|---|
| `DevAuthInfo` | 全部 Web 账户及明文口令（含超管与已禁用账户） |
| `WANCPPP` / `WANConnectionDevice` | PPPoE 账号、口令、认证方式、绑定的 WAN 连接名与 VLAN |
| `WLANCfg` / `WLANPSK` | SSID、PSK 口令、加密方式、射频参数 |
| `MgtServer` | TR-069 ACS 地址与账密、周期上报间隔 |
| `FTPServerCfg` / `TelnetCfg` / `Samba` 相关表 | 各服务的开关与账密 |
| `VoIPSIPLine` | SIP 注册口令 |

解包后的明文配置与解析脚本留在本地工作目录，未随本文外发。

### 1.6 取到的结果（全部脱敏）

| 类别 | 账号 | 口令 | 备注 |
|---|---|---|---|
| 超管（Web） | `telecomadmin` | `<REDACTED>` | 80/8080 全功能，口令**含逗号**，是设备存储原值 |
| 普通用户（Web） | `useradmin` | `<REDACTED>` | 贴纸密码同值，仅 80 端口受限界面 |
| 系统 | `root` | `<REDACTED>`（哈希见 `/etc/shadow`，离线可还原） | 需 telnet/串口才可用，本机均关闭 |
| 调试 | `admin` | `<REDACTED>` | 网页不可登 |
| 宽带（PPPoE） | `<PPPOE_ACCOUNT>` | `<REDACTED>` | 13 位电信账号，`AuthType=0`，VLAN 41 |
| WiFi PSK | SSID `<SSID>` | `<REDACTED>` | WPA/WPA2-PSK，弱口令 |
| FTP | `useradmin` | `<REDACTED>` | 服务已关（`FtpEnable=0`） |
| Samba | `useradmin` | `<REDACTED>` | 仅 LAN 侧开启 |
| TR-069 ACS | `<ACS_USER>` | `<REDACTED>` | 桥接后仍由光猫自建 |
| 设备标识 | MAC / SN | `<REDACTED>` | 8 位十六进制段 |

整个取证链的规模：**5 个 HTTP 请求拿到设备全部系统凭据**，不需要 telnet、不需要超管权限。

---

## 2. 改成桥接：流程与验证证据链

### 2.1 目标与前置条件

**目标**：让设备只做二层透传（纯光猫），由下级路由器 PPPoE 直拨。带来三个好处——去掉双重 NAT、拿到可申请公网 IPv4 的资格、QoS/端口映射只在路由器一侧维护。

**前置条件**清单（缺一不可）：

1. 已拿到**超管**账号（8080 门户的桥接选项对普通用户不可见）；
2. 已记录**PPPoE 账号与口令**（桥接后光猫不再拨号，口令只能在路由器上重填）；
3. 已知 WAN 连接的**准确名字与 VLAN**（本次为 `2_INTERNET_R_VID_41`，VLAN 41）；
4. 下级路由器已就绪，WAN 口能与光猫 LAN1 通物理链路；
5. 手边有能直连光猫 LAN2/LAN3/LAN4 的条件（改造后光猫管理面会「失联」，见 §2.4）。

### 2.2 操作步骤

在 **8080 天翼自助门户**用超管登录（不要用 80 端口的 LuCI，那里没有完整的 WAN 配置页）：

1. 登录 `http://192.168.1.1:8080`，账号 `telecomadmin` / `<REDACTED>`；
2. 进入 **网络 → 宽带设置**；
3. 在连接列表中找到 `2_INTERNET_R_VID_41`（VLAN 41，服务类型 INTERNET，当前为路由模式）；
4. 把「连接模式」由 **路由** 改为 **桥接**；
5. **端口绑定保持原样不动**——改造前是 LAN1/LAN2/LAN3/LAN4/WLAN1 全部绑定该连接，改造后继续保留，这样 LAN1 才能把 PPPoE 帧透传给路由器；
6. 保存，等待页面提示配置生效。

> 第二条 WAN `1_TR069_R_VID_46`（VLAN 46）**完全没有动**。它由光猫自己维护，用于电信远程管理，与桥接互不干扰。

### 2.3 验证证据链

单看门户页面提示「保存成功」**不算验证**。本次采用的判定链如下（三个证据互相独立）：

| # | 证据 | 实测结果 | 说明 |
|---|---|---|---|
| E1 | 路由器侧 PPPoE 是否拨通 | `eth1.41`（VLAN 41）上 `pppoe-wan` 拨号**成功**，取到 CGNAT 地址段（`100.64.x.x`，网关 `100.64.0.1`） | 只有桥接生效，路由器才能直接在 VLAN 41 上建 PPPoE 会话；路由模式下这条路走不通 |
| E2 | 光猫三层地址是否消失 | 从路由器内网 `192.168.2.0/24` 访问 `192.168.1.1` → **不可达**（`Network unreachable`） | 光猫不再持有 LAN 侧三层网关角色，符合桥接语义 |
| E3 | 数据面是否通 | 路由器下挂终端正常上网，IPv6 公网直通 | 桥接后转发正常，不是「改坏了但碰巧拨上」 |

**必须强调的反直觉点（E4）**：把桥接前后导出的 `db_user_cfg.xml` 解包对比，`2_INTERNET_R_VID_41` 里 `WANCType` **仍然是 `0`（PPPoE 路由模式）**。

这不是没改成功，而是配置库快照与运行态不同步：要么导出的是改造前的快照，要么门户只改了运行态、没回写持久化配置库。

**判定原则：以路由器能否拨号为准，不以配置库字段为准。** 这一点如果不写清楚，后来人一定会怀疑自己没改成功，然后反复折腾。

### 2.4 改造后的访问路径变化（最容易自锁的地方）

桥接一生效，光猫就从「三层网关」降级成「二层透传设备」。后果：

- 路由器内网 `192.168.2.x` 的终端 **再也 ping 不到 `192.168.1.1`**；
- 原先把 `192.168.1.1` 当网关/管理地址的书签、脚本、监控全部失效。

要重新进光猫管理面，只有两条路：

1. **物理直连（推荐）**：网线插光猫 **LAN2/LAN3/LAN4**（**不要插 LAN1**，LAN1 已作为桥接透传口绑定给路由器，插上去你抢不到管理面），本机网卡手工设 `192.168.1.10 / 255.255.255.0`，浏览器开 `http://192.168.1.1`；
2. **软件绕行（不推荐）**：在路由器上建一个 `192.168.1.x/24` 的静态接口绑到 `eth1`。会和桥接流量共用一个口，存在干扰风险，非必要不做。

> 桥接前请先把这条写进备忘录。很多人改完桥接才发现「再也进不去光猫了」，就是因为不知道 LAN1 已经是透传口。

### 2.5 回退方案

改动只涉及一条 WAN 连接的「连接模式」单选项，回退成本极低：

1. 物理直连 LAN2-4 进光猫（§2.4 路径 1）；
2. 超管登录 8080 门户；
3. 把 `2_INTERNET_R_VID_41` 的「连接模式」改回 **路由**；
4. 填回 PPPoE 账号密码（§1.6 记录的那组）；
5. 保存后，把路由器 WAN 口从 PPPoE 改回 DHCP，由光猫重新拨号并下发地址。

因此**改造前必须先把 PPPoE 账号密码记下来**，否则回退时会卡住。

---

## 3. 难点分析

按「实际耗时占比」排序，本次五个真正的难点：

### 难点 1：默认超管口令失效，且没有 telnet 兜底

教科书路径是「`telecomadmin / nE7jA%5m` 登录 → 完事」。本机这条被运营商在开通时改掉了，同时 telnet 全关、`sidbg` 用不了——`ung220z-tool` 最成熟的两条路（webFac 工厂模式、telnet 读库解密）**同时失效**。

**破局思路**：不去打「登录」，而是打「读文件」。只要能把设备上的账号库文件搬到本地，就不需要任何超管权限。

### 难点 2：`db_user_cfg.xml` 不是加密，却被当成加密处理

看到「`db_user_cfg.xml` + 中兴 + 需要密钥」这几个关键词，第一反应必然是中兴的私有加密格式，于是去试 `zte_factory.py` 里的 96 字节密钥池、去试 AES/3DES 各种派生组合。**全部跑空**。

真相是：这个固件把配置包做成了 **「72 字节文件头 + 分块 zlib 压缩」**，压根没加密。判断依据其实很直接——`0x48` 起就是 `78 da`，这是 zlib 的标准魔数（`CMF=0x78`、`FLG=0xda`）。

**教训**：拿到未知二进制容器，第一步永远是**看魔数、看熵**，不要先看文件名和厂商。

### 难点 3：docroot 位置与直觉不符

8080 门户的 Web 根目录**不是** `/home/httpd`，而是 `/home/httpd/public`。而 `rename` 接口在目标目录不存在时会**静默丢弃文件**（不报错、返回成功），于是第一轮尝试表现为「复制成功、改名成功、下载 404」，看起来像白名单没绕过，实际是文件根本没落地。

**破局思路**：用 `openFolder` 做全盘 BFS，搜门户自己的静态资源（logo 图片）真实落点，反推 docroot。这个手法对同源固件的天翼网关是通用的，已写进 §5.3 的模块设计。

### 难点 4：后缀白名单要绕，且只有一次机会

8080 静态服务只放行 `.gch` / `.png` / `.css` / `.gif` 等后缀。`copyMove` 只负责搬运，不改名，所以直接把 `.xml` 搬进 docroot 依然 404。必须用 `rename` 把后缀改成白名单内的（`.png` 最稳），才能被当静态资源吐出来。

### 难点 5：桥接之后的「自我失联」与配置库假象

两个叠加的认知陷阱：

1. **访问陷阱**：桥接生效瞬间，光猫管理面从路由器侧消失。如果事先不知道「LAN1 已是透传口、必须插 LAN2-4、还要手工配 `192.168.1.10`」，就会误以为设备变砖。
2. **数据陷阱**：配置库里 `WANCType` 仍为 `0`，与「已桥接」的事实矛盾。若按配置库下结论，会误判改造失败并重复操作。

**处理原则**：桥接状态以**数据面行为**（路由器能否在 VLAN 41 上拨号）为唯一判据，配置库字段只作参考。

---

## 4. 遇到的问题与处理方式

> 格式统一为 **现象 → 根因 → 处理**。共 10 条，均为本次实际遇到。

### P-01 默认超管口令登录失败

- **现象**：8080 门户用 `telecomadmin / nE7jA%5m` 登录，提示密码错误；80 端口 LuCI 同样失败。
- **根因**：运营商在开通时改写了超管口令，设备存储里的值与出厂默认值不同（`DevAuthInfo` 表中原值为含逗号的字符串）。贴纸只印普通用户凭据。
- **处理**：放弃猜口令，转「读设备账号库」路线（§1.3）。取到超管口令后**原样输入**，包括其中的逗号，不要做任何转义或去空格。

### P-02 `telnet.gch` 类入口与 23 端口均不可用

- **现象**：探测 `23/telnet` 不通；`/webFac`、`/webFacEntry` 返回 404；`Server` 头是 `Mini web server`。
- **根因**：本机固件不是 `.gch` CGI 框架，8080 是天翼自助门户（Mini web server），没有中兴标准 Web 框架的工厂模式入口；telnet 在配置里三处开关（`TS_Enable`、`Wan_Enable`、`Lan_Enable`）全为 0。
- **处理**：指纹判定为「LuCI 分支」后立即切换攻击面到 80 端口的 `/cgi-bin/luci/admin/storage/*`。这也说明参考项目的 `probe` 需要能区分 `.gch` 与 LuCI 两个分支（§5.3）。

### P-03 按 AES 思路解配置包，全部密钥组合失败

- **现象**：用已知的中兴密钥池（96 字节两套）对所有偏移做 AES-ECB/AES-CBC 尝试，无一命中，输出全是乱码。
- **根因**：容器**不是加密格式**，是「72 字节文件头 + 分块 zlib 压缩」。拿对称解密去解一个 zlib 流，自然全失败。
- **处理**：改看魔数。`0x48` 起为 `78 da` → zlib 标准头。改用逐段 `zlib.decompressobj()` 解压拼接，一次成功。自校验用文件头 `0x04` 处的明文总长（`0x0006371a` = 407322）与解包结果比对。

### P-04 配置包能解出明文，但表结构一锅粥

- **现象**：解包得到 40 万字符，直接正则抓 `UserName` / `Password` 全串在一起，PPPoE 账号被误当成 Web 账号。
- **根因**：明文 XML 的 `<Tbl>` 与 `<Row>` **大量压在同一行**，按行做区间匹配会跨表。
- **处理**：整份读入后**在本地按 `<Tbl name="...">` 切表**，再在表内按 `<Row No="n">` 切行、按 `<DM name="..." val="...">` 取字段。与参考项目 v1.1 修掉的「单行 XML 下 `sed` 区间失效」是同一个坑（`Cfg` 类的由来），此处直接沿用该思路，不要用 shell 侧 `sed`/`grep` 做切分。

### P-05 外带文件下载 404：「复制成功」但文件不存在

- **现象**：`copyMove` 返回成功、`rename` 返回成功，`GET http://192.168.1.1:8080/img/<name>.png` 返回 404。
- **根因**：目标目录是**臆测**的（`/home/httpd/img`，实际不存在）。`rename` 接口在目标目录不存在时**静默丢弃文件而不报错**，于是「看起来都成功」。
- **处理**：先用 `openFolder` 做全盘 BFS 定位 docroot 真实路径（`/home/httpd/public`），确认 `/home/httpd/public/img/` 存在且可写，再重跑链路。**结论：任何「接口返回成功」都不能当落盘证据，必须以 `GET` 结果为准。**

### P-06 `.xml` 搬进 docroot 仍然 404

- **现象**：文件确实在 docroot 下，直接 `GET /img/x.xml` 返回 404。
- **根因**：8080 静态服务**只按后缀白名单**放行（`.gch` / `.png` / `.css` / `.gif` 等），不管文件归属，也不看内容。
- **处理**：`rename` 改成白名单后缀（用 `.png`），再 `GET`。这也是为什么链路上 `rename` 是不可省的一环。

### P-07 取证完成后必须复原，否则留下长期暴露面

- **现象**：外带完成后，docroot 下残留了若干「伪装成图片」的敏感文件，任何人都能直接下载。
- **根因**：`/home/httpd` 可能是只读 squashfs + overlay 结构，写进去的文件不一定随断电消失，等于在设备上留了一个无鉴权的下载点。
- **处理**：取证完毕立刻删除 docroot 下的全部新增文件，复原 `/home/httpd` 与 `/home/httpd/public/img` 的目录状态，最后用 `GET` 逐个复核，全部返回 `404` 才结束。此条已作为硬性约束写进 §5.3 的模块设计（`finally` 中强制清理）。

### P-08 桥接改完，光猫「失联」了

- **现象**：桥接保存生效后，路由器内网访问 `192.168.1.1` 返回 `Network unreachable`，管理页面打不开，疑似改坏。
- **根因**：这是桥接的**正常语义**。光猫不再承担 LAN 侧三层网关，`192.168.1.1/24` 这个网段在路由器拓扑里已不存在；同时 LAN1 已作为 PPPoE 透传口绑定给路由器。
- **处理**：网线插 **LAN2/LAN3/LAN4**（避开 LAN1），本机网卡手工设 `192.168.1.10 / 255.255.255.0`，即可打开 `http://192.168.1.1`。桥接前就应把这条写进备忘录。

### P-09 配置库里 WAN 仍是「路由模式」，与事实矛盾

- **现象**：桥接后重新导出 `db_user_cfg.xml` 解包，`2_INTERNET_R_VID_41` 里 `WANCType` 仍为 `0`（PPPoE 路由）。看起来像改造没生效。
- **根因**：配置库快照与运行态不同步——要么导出的是改造前快照，要么门户只修改了运行态而未回写持久化配置库。
- **处理**：以**数据面**为唯一判据：路由器能否在 VLAN 41 上建 PPPoE 会话并取到地址。本次证据链（§2.3 E1/E2/E3）三项全绿，判定桥接**已生效**。切勿据配置库字段重复改配置，容易把在用的桥接改回路由。

### P-10 超管口令含特殊字符，脚本化时易踩转义坑

- **现象**：把口令写进脚本/URL 时出现截断或认证失败。
- **根因**：本机超管口令**内部含逗号**（设备存储原值），且这类设备口令常见 `%`、`&`、`#`、`?`、`+`、空格等字符。直接拼进 URL 会被当成分隔符或非法百分号转义。
- **处理**：口令**永远不作为字符串拼接的一部分**。表单提交走 `application/x-www-form-urlencoded` 编码，URL 拼装场景对 `% & # ? + 空格` 做百分号编码（参考项目 v1.2 的 `aDm8H%MdA → aDm8H%25MdA` 修法）。取回口令后先肉眼确认首尾没有空格、内部符号原样保留，再入库。

---

## 5. 对接参考项目 ung220z-tool

### 5.1 现状：ontkit 已有什么

| 模块 | 能力 | 依赖 |
|---|---|---|
| `ontkit/cli.py` | 子命令 `probe` / `zte` / `fiberhome` / `huawei`；`probe` 做 80/8080/443 端口探测 + 首页特征匹配 + `/webFac` 探测，输出固件家族 | 无 |
| `ontkit/zte_factory.py` | 中兴 webFac **工厂模式**：`SendSq.gch` → `RequestFactoryMode.gch` → `CheckLoginAuth.gch`（AES-ECB，96 字节双密钥池，`version=2` 时用本机 MAC 反推 `SendInfo` payload）→ `FactoryMode.gch` 拿 telnet 账密；`enable_permanent_telnet` 写 `TelnetCfg` | `cryptography` |
| `ontkit/zte_web.py` | `.gch` 框架 Web 登录（口令 base64、`Frm_Logintoken` 回填）、页面枚举、`Transfer_meaning` 取值、`decrypt_config`（telnet + `sidbg 1 DB decry`）、`extract_credentials`（`DevAuthInfo` / `TelnetUser` / `WANCPPP` / `WLANPSK` + `/etc/shadow`） | telnet 可用 |
| `ontkit/core.py` | HTTP 会话 + Telnet 客户端 + `log` | — |

### 5.2 边界结论：为什么在本机型上全部不可用

| 现有能力 | 在 F450 上 | 具体原因 |
|---|---|---|
| `zte_factory`（webFac AES 工厂模式） | ❌ 不可用 | 8080 是 Mini web server，`/webFac`、`/webFacEntry` 均 404，没有 `CheckLoginAuth.gch` / `FactoryMode.gch` 入口，AES 协议无从谈起 |
| `zte_web.decrypt_config` | ❌ 不可用 | 依赖 telnet 进 shell 跑 `sidbg 1 DB decry`；本机 telnet 三开关全 0，23 端口不通 |
| `zte_web.table` / `extract_credentials` | ⚠️ 逻辑可复用，前置依赖不成立 | 表名（`DevAuthInfo` / `WANCPPP` / `WLANPSK`）与字段名（`Name` / `Pass` / `UserName` / `KeyPassphrase`）**在本机型明文里同样存在**，切表/切行逻辑可复用；缺的是「怎么把配置库拿到手」 |
| `zte_web.login`（`.gch` 表单） | ❌ 不可直接复用 | 本机 8080 登录表单字段与提交路径自成一套（`dosubmit()`），且 80 端口是 LuCI 自己的登录流程；`Frm_Logintoken` 在本机是固定常量而非自增，`_token()` 的正则与「实时回填」假设只在 `.gch` 分支成立 |
| `zte_web` 的 AES 密钥池解 DB | ❌ 不适用 | F450 的配置包不是该加密体系，是「72 字节头 + 分块 zlib」，无密钥 |
| `fiberhome`（MAC 开 telnet） | ❌ 不适用 | 非烽火机型 |
| **项目完全未覆盖** | ✅ 本次的真实攻击面 | LuCI `storage` 三接口（`openFolder` / `copyMove` / `rename`）+ docroot BFS 定位 + 分块 zlib 解包 |

**边界一句话总结**：

> `ung220z-tool` 现有实现面向 **`.gch` / webFac 分支**（中兴标准 Web 框架）。
> ZXHN F450（`V2.0.0P1T1`）属于 **LuCI 分支**：管理面是 `/cgi-bin/luci/*`，配置包是分块 zlib 而非私有加密，凭据获取靠「存储接口越权外带」而非 telnet 读库。
> 两个分支在登录方式、配置包格式、出口通道上**三者全不相同**，无法靠加参数兼容，应新增独立模块 `ontkit/zte_luci.py`，与 `zte_factory.py` / `zte_web.py` 平级。

### 5.3 新增模块 `ontkit/zte_luci.py` 设计

#### 5.3.1 定位与职责

- **定位**：中兴 **LuCI 分支**（天翼网关 / 部分定制固件）的凭据自查实现。
- **职责边界**：只做「拿配置 + 解包 + 提凭据」，复用 `core.Http` 与 `core.log`，不重复实现 HTTP 栈；不做 `.gch` 相关任何事。
- **默认只读**：默认流程走 `copyMove` + `rename` + `GET`，**不删除设备上的任何原始文件**；对外带副本强制 `finally` 清理。

#### 5.3.2 模块接口

```python
# ontkit/zte_luci.py
"""中兴 LuCI 分支（天翼网关）：存储接口越权外带 → 配置解包 → 凭据提取。

适用：ZXHN F450（V2.0.0P1T1）等以 /cgi-bin/luci/* 为管理面的定制固件。
不适用：.gch 框架（见 zte_web.py）、webFac 工厂模式（见 zte_factory.py）。
"""

CFG_CANDIDATES = (
    "/userconfig/cfg/db_user_cfg.xml",
    "/userconfig/cfg/db_backup_cfg.xml",
)
DOCROOT_MARKERS = ("ct_logo.png", "logo.png", "favicon.ico")  # BFS 定位 docroot 的特征文件
STATIC_SUFFIX = ".png"                                       # 白名单后缀，rename 时使用


class ZteLuci:
    def __init__(self, host, port=8080, timeout=8):
        """port: 静态服务/门户端口，默认 8080；LuCI 管理面通常在 80。"""

    # ── 会话 ──
    def login(self, user, password) -> bool:
        """LuCI 登录。取页面内嵌 token 与会话 cookie；表单令牌按页面实际值回填。"""

    def token(self) -> str:
        """从当前页面 JS 中提取 storage 接口所需的 token 参数。"""

    # ── 存储接口封装（与设备交互的最小原语）──
    def open_folder(self, path: str) -> list:
        """POST storage/openFolder {path} → 目录条目列表。也用作路径存在性探测。"""

    def copy_move(self, src: str, dst_dir: str, name: str = None) -> bool:
        """POST storage/copyMove opstr=copy|<src>|<dst_dir>|<name>, fileLists=<name>/"""

    def rename(self, old: str, new: str) -> bool:
        """POST storage/rename {oldName, newName}。注意：目标目录不存在时设备会静默丢弃。"""

    # ── docroot 定位与外带 ──
    def find_docroot(self) -> str:
        """从 /home 起 BFS，用 DOCROOT_MARKERS 命中，返回可 GET 的 Web 根目录。"""

    def exfiltrate(self, src: str, keep: bool = False) -> bytes:
        """单文件外带：copy → rename(改 STATIC_SUFFIX) → GET → 清理。返回原始字节。"""

    # ── 配置包解包 ──
    @staticmethod
    def decode_cfg(raw: bytes) -> str:
        """72 字节头 + 分块 zlib 解压拼接。用 0x04 处明文总长做自校验。"""

    # ── 凭据提取 ──
    def extract_credentials(self, xml_text: str) -> dict:
        """按 <Tbl> 切表 → 按 <Row> 切行 → 按 <DM name val> 取字段。

        返回 {"web": [...], "pppoe": [...], "wifi": [...],
              "tr069": [...], "ftpserver": [...], "shadow": {...}}
        """
```

**实现要点（必须遵守的约束）**

1. **登录与 token 分两步**：LuCI 的会话 cookie 与 `token` 参数来源不同，不要假设「登录成功就等于拿到了 token」。
2. **`rename` 前必须 `open_folder` 确认目标目录存在**。设备在目标目录不存在时静默丢弃文件，接口仍返回成功，这是本机型最主要的假成功来源。
3. **「成功」的判据是 `GET` 返回 200 且字节数非 0**，绝不采信 `copyMove` / `rename` 的返回。
4. **`exfiltrate` 必须在 `finally` 里清理**：删除 docroot 下的副本、复原目录状态，并在结束时用 `GET` 复核 404。
5. **`decode_cfg` 先验魔数再解压**：`raw[0:4] == b"\x01\x02\x03\x04"` 且 `0x48` 起为 `78 da` 才走 zlib 分支；否则明确报「未知容器格式」，**不要**回退去试 AES 密钥池。
6. **不得对设备配置做任何写入**：模块不提供改 WAN / 改 WiFi / 写 `TelnetCfg` 的能力，桥接类操作留给用户在 Web 界面手工完成。
7. **日志脱敏**：与 `ung220z.py` 保持一致，口令一律 `***`，配置文件 `0600`。

#### 5.3.3 CLI 子命令草案

在 `ontkit/cli.py` 增加 `zte_luci` 子命令（与 `zte` / `huawei` / `fiberhome` 同级）：

```bash
# 1) 指纹判定：确认是否 LuCI 分支（新增分支判定，输出分支名与判定依据）
python3 -m ontkit probe -H 192.168.1.1
#   分支判定补充：命中 /cgi-bin/luci/ 或首页含 luci 资源 → 输出 "zte(luci)"

# 2) 主流程：登录 → 定位 docroot → 外带配置包 → 解包 → 提凭据
python3 -m ontkit zte_luci -H 192.168.1.1 -u useradmin -P '贴纸密码' --extract

# 3) 只取指定文件，不解包（自证链路是否通）
python3 -m ontkit zte_luci -H 192.168.1.1 -u useradmin -P '贴纸密码' \
    --cat /etc/shadow --no-decode

# 4) 只做 docroot 定位，用于排障
python3 -m ontkit zte_luci -H 192.168.1.1 -u useradmin -P '贴纸密码' --docroot

# 5) 保留 docroot 副本（默认清理；排障时谨慎开启）
python3 -m ontkit zte_luci -H 192.168.1.1 -u useradmin -P '贴纸密码' \
    --extract --keep-copy
```

| 参数 | 说明 |
|---|---|
| `-H, --host` | 光猫地址，必填 |
| `-p, --port` | 门户/静态服务端口，默认 `8080` |
| `${LUCI_PORT}` → `--luci-port` | LuCI 管理面端口，默认 `80` |
| `-u, --user` | Web 账号，默认 `useradmin`（本机型普通用户即可完成外带） |
| `-P, --password` | Web 口令；为空则交互输入（不回显） |
| `--cat <path>` | 外带指定绝对路径文件（可重复），仅输出大小与 sha256，不打印正文 |
| `--extract` | 外带 `CFG_CANDIDATES` 并解包提凭据 |
| `--no-decode` | 只取文件不解包 |
| `--docroot` | 只执行 docroot BFS 定位并打印命中路径 |
| `--keep-copy` | 不在 `finally` 中清理 docroot 副本（默认清理） |
| `--suffix` | `rename` 使用的白名单后缀，默认 `.png` |
| `--timeout` | 网络超时秒数，默认 `8` |

**退出码**：沿用现有语义并新增两项

| 码 | 含义 |
|---|---|
| `0` | 成功 |
| `1` | 参数或异常 |
| `2` | 网关不可达 |
| `4` | LuCI 登录失败 |
| `5` | 配置解包失败（魔数/总长自校验不通过） |
| `6` | **新增**：docroot 定位失败（BFS 未命中特征文件） |
| `7` | **新增**：外带失败（`GET` 非 200 或字节数不符） |
| `130` | 用户中断 |

#### 5.3.4 `probe` 的分支判定需要改一处

现有 `cmd_probe` 只认 `getpage.gch` / `Frm_Logintoken` / `ssmp` / `unionman` / `fiberhome` 五类特征，F450 会被判成 `unknown` 并提示「可能是路由器」。建议增加一条：

```python
if "/cgi-bin/luci/" in low or "luci-static" in low:
    verdict.append("zte(luci)")
    log("DATA", "  特征：中兴 LuCI 管理面（非 .gch）")
```

并在家族分支里把 `zte(luci)` 与 `zte(.gch)` 区分开，提示语改成：

```
下一步：python3 -m ontkit zte_luci -H <host> -u useradmin -P '贴纸密码' --extract
```

这条改动很小，但能直接消掉「新机型被误报成路由器」这个最高频的第一道坎。

### 5.4 README 机型兼容性表：两处真实表格，别改错格式

`ung220z-tool` 仓库里有两张不同的表，列定义不同，不能混写：

| 位置 | 列定义 | 我们的行该写什么 |
|---|---|---|
| 顶层 `README.md` →「机型兼容性」 | 四列：型号 / 状态 / 关键方法 / 来源 | 状态写 `✅ 真机验证`，关键方法一段话说清链路与容器格式 |
| `ontkit/README.md` →「型号对照」 | 六列：型号 / 厂商 / 固件家族 / 默认端口 / 主要入口 / 状态 | 家族列写 `ZTE LuCI 分支`，端口列写 `80（门户 8080）`，状态写 `✅ 本人真机验证` |

状态词沿用仓库既有词库，不要自造表情：`✅ 真机验证` / `✅ 本人真机验证` / `📄 公开案例` / `⚠️ 未验证` / `❌ 无资料`。此前草稿里自造的「📄 本人实测」既不是公开案例也不是未验证，语义自相矛盾，本次已统一为 `✅`。

#### 5.4.1 顶层 `README.md` 追加行（插在 `UNP720Z` 行之前）

```markdown
| ZXHN F450 | ✅ 真机验证 | **LuCI 分支**：`openFolder` → `copyMove` → `rename`（改 `.png` 绕后缀白名单）→ `GET` docroot 下载 `/userconfig/cfg/db_user_cfg.xml`；docroot `/home/httpd/public`；配置包为「72 字节头 + 分块 zlib」，非加密 | 本人实测（V2.0.0P1T1） |
```

#### 5.4.2 `ontkit/README.md` 追加行（插在华为 B866-L1 行之后）

```markdown
| 中兴 ZXHN F450 | 中兴（天翼网关） | **ZTE LuCI 分支** | 80（门户 8080） | `/cgi-bin/luci/admin/storage/` 三接口外带 | ✅ 本人真机验证 |
```

#### 5.4.3 「已知限制」之前补一节 LuCI 流程

```markdown
## 中兴 LuCI 分支流程（F450 等天翼网关）

管理面不是 `.gch`，也没有 `webFac`，`telnet.gch` 与 23 端口一律不可用；靠 LuCI 存储模块把文件
"搬"到 Web 根目录再下载。

```bash
python3 -m ontkit luci -H 192.168.1.1 -u useradmin -P '贴纸密码' --docroot
python3 -m ontkit luci -H 192.168.1.1 -u useradmin -P '贴纸密码' --cat /etc/shadow --no-decode
python3 -m ontkit luci -H 192.168.1.1 -u useradmin -P '贴纸密码' --extract
```

三个不能踩错的点：

- `rename` / `copyMove` 对不存在的目标目录**静默丢弃且仍返回成功**，成功判据只能是 `GET` 200 且字节非 0
- `token` 必须从 storage 页面实时提取，用过期值一律 403
- 配置包 `db_user_cfg.xml` **不是加密**，是「72 字节头 + 分块 zlib」（`0x04` 明文总长、`0x48` 起 `78 da`），用 `decode_cfg()` 逐段解压，**不要**去试 `zte_factory` 的密钥池
```

#### 5.4.4 目录结构补一行

顶层 `README.md` 的目录结构代码块里，`zte_web.py` 之后加：

```
├── zte_luci.py     #   中兴 LuCI 分支（F450 等天翼网关）存储接口外带
```

### 5.5 PR 提交清单：按仓库既有范式拆成两个 PR

对照 issue #3 已明确要求「每个机型一个 family 模块、进兼容表要看有没有真机」。仓库现有 6 个 PR
全部是**单一目的**（一个改 core、一个改某 family），没有把「文档 + 代码 + 型号入口」混在一个 PR 里
的先例。因此本次拆成两个 PR，按顺序提。

#### 5.5.1 PR 拆分与标题

| # | 分支 | 标题 | 内容 |
|---|---|---|---|
| PR-1 | `feat/zte-luci` | `feat(ontkit): 新增中兴 LuCI 分支 zte_luci，覆盖 F450 等天翼网关` | `ontkit/zte_luci.py`、`ontkit/cli.py`、`models/f450.py`、两份 README |
| PR-2 | `docs/f450-notes` | `docs: 补 ZXHN F450 实操笔记与实测数据` | `docs/zxhn-f450-notes.md` + 顶层 README 兼容表行 |

先提 PR-1 再提 PR-2：PR-2 的兼容表行引用 PR-1 的模块名，评审先看代码再看文档，避免「文档先行、代码未合」的错位。

#### 5.5.2 PR-1 body 结构（照抄这个骨架）

```markdown
## 问题
<一句话说清：现有实现在什么机型上走不通、probe 会误判成什么>

## 原因（逐条对上现有代码）
- 工厂模式：`/webFac` 404 → `zte_factory` 无入口
- `.gch`：无 `getpage.gch`、无自增 `Frm_Logintoken` → `zte_web.login` 假设不成立
- telnet：三开关全 0、23 不通 → `decrypt_config` 的 `sidbg 1 DB decry` 不可达
- 容器：72 字节头 + 分块 zlib，`zte_factory` 的 96 字节密钥池全偏移不匹配

## 改动
- 新增 `ontkit/zte_luci.py`（与 `zte_web` / `zte_factory` 平级的独立 family 模块，不做 `zte --mode` 塞参数）
- `ontkit/cli.py`：新增 `luci` 子命令（别名 `zte_luci`）；`probe` 增 `/cgi-bin/luci/`、`luci-static` 特征 → 输出 `zte(luci)`
- `models/f450.py`：型号瘦入口，默认 `-p 8080 --luci-port 80`
- `README.md` / `ontkit/README.md`：兼容表两处 + LuCI 流程一节

## 不改什么（评审重点）
- 不动 `ontkit/core.py`
- 不动 `ontkit/zte_factory.py`
- 全程不写设备配置、不提供改 WAN / 改 WiFi / 写 `TelnetCfg` 的能力

## 自测
<机型 + 固件 + 账号权限 + 逐条命令与期望输出>

## 合规
自有设备；外带副本已清理并复核 404；PR 内不含真实凭据、序列号。
```

#### 5.5.3 冲突面与避让（提 PR 前必须核对）

仓库此刻有两条并行改动会撞 `cli.py` 与 `core.py`，本次改动**刻意避开**：

| 并行改动 | 文件 | 本次如何避让 |
|---|---|---|
| PR #22「捕获 4xx/5xx 避免 probe 漏检 webFac，补充 Windows MAC 枚举」 | `ontkit/core.py`（`Http.get/post` 捕获 `HTTPError`）、`ontkit/cli.py`（`_local_macs()` 加 `getmac`） | 一行不改 `core.py`；`cli.py` 只动 `cmd_probe` 特征判定、`main()` 加子命令、新增独立 `cmd_luci`，**不碰 `_local_macs()`** |
| PR #10（`zte_factory` 握手改动） | `ontkit/zte_factory.py` | 一行不改 |
| 已合入 main 的 PR #6（静默假失败） | `core.py` `log()` 级别语义 | 沿用现有 `log("WARN"/"DATA"/"INFO"/"AUTH")`，不新增级别 |

若 PR #22 先合，rebase 时只需确认：`cmd_probe` 里我们的 luci 判定插在 fiberhome 判定之后，与 #22 新增的 `_local_macs()` 无交集；`main()` 的 `luci` 子命令插在 huawei 之后、`parse_args` 之前，与 #22 无重叠。

#### 5.5.4 改动文件清单

| 文件 | 类型 | 说明 |
|---|---|---|
| `ontkit/zte_luci.py` | 新增 | `ZteLuci` 类、`decode_cfg()`、`extract_credentials()`、docroot BFS、`exfiltrate()` |
| `ontkit/cli.py` | 修改 | `cmd_luci` + `luci` 子命令 + `cmd_probe` 的 `zte(luci)` 判定（约 +90 行） |
| `models/f450.py` | 新增 | 型号瘦入口：`run("luci", 8080)` |
| `README.md` | 修改 | 机型兼容性表一行 + 目录结构一行 |
| `ontkit/README.md` | 修改 | 型号对照表一行 + LuCI 流程一节 |
| `docs/zxhn-f450-notes.md` | 新增（PR-2） | 本文档技术版：去掉设备上下文，只留方法与边界结论 |

`models/` 命名沿用仓库现状「去掉厂商前缀、只用型号」：`hs8145x6.py`、`g7615.py`、`ung853h.py`、`h3_2.py`
→ 故 F450 取 `models/f450.py`，不写 `zxhn_f450.py`。

#### 5.5.5 验证矩阵（PR body 的「自测」段直接引用）

| # | 验证项 | 通过标准 |
|---|---|---|
| 1 | 指纹判定 | `probe` 输出家族 `zte`、分支 `luci`，下一步提示改为 `ontkit luci` |
| 2 | 登录 | `useradmin` 登录成功，`token()` 返回非空 |
| 3 | docroot | `--docroot` 返回 `/home/httpd/public`，可独立复现 |
| 4 | 外带链路 | 对 `/etc/passwd` 外带，`GET` 200 且字节数与设备侧一致 |
| 5 | 清理 | 流程结束（含异常中断）后 docroot 无残留，全部 404 |
| 6 | 解包自校验 | 明文长度与 `0x04` 处记录偏差 < 1%，324 张表可切分 |
| 7 | 凭据提取 | `web` / `pppoe` / `wifi` / `tr069` 非空，字段名与设备表一致 |
| 8 | 回归 | `zte` / `huawei` / `fiberhome` 行为不变 |
| 9 | 无写入 | 全流程仅 `login` / `openFolder` / `copyMove` / `rename` / `GET` / 删自建副本 |
| 10 | 脱敏 | 日志口令 `***`、权限 `0600`、不记录配置正文 |

#### 5.5.6 复现步骤（写进 PR body）

1. 自有同固件设备，仅 LAN 侧，80 与 8080 均可达；
2. `python3 -m ontkit probe -H 192.168.1.1` → 应判 `zte(luci)`；
3. `python3 -m ontkit luci -H 192.168.1.1 -u useradmin -P '<贴纸密码>' --docroot` → 打印 docroot；
4. 追加 `--cat /etc/passwd --no-decode` → 打印 size 与 sha256，与设备侧一致；
5. 换 `--extract` → 打印凭据表摘要 + 写 `zte_luci_<时间戳>.log`；
6. 复核：手工 `GET` 外带用过的 URL → 全 404。

#### 5.5.7 提交纪律

```bash
git checkout -b feat/zte-luci main        # 禁止在 detached HEAD 或 main 上直接提交
# …改动…
git add -A && git commit -m "feat(ontkit): 新增中兴 LuCI 分支 zte_luci，覆盖 F450 等天翼网关"
git format-patch -1 --stdout > 0001-feat-zte-luci.patch   # 先出补丁自检，再 push
```

- 一个 PR 一个提交，标题用 Conventional Commits（仓库既有：`fix(ontkit):`、`feat:`、`docs:`）；
- commit 正文写「未触碰 core.py 与 zte_factory.py（与 #22 / #10 避开冲突）」，评审一眼能看出冲突已被考虑；
- **不 push 到 upstream 之前先本地 `format-patch` 自查**，避免把凭据/序列号带进历史。

#### 5.5.8 建议单开一个 issue（不要挂在 #3 下）

```
标题：[机型] ZXHN F450（V2.0.0P1T1，天翼网关）：非 .gch、非 webFac，属 LuCI 分支
```

正文四点：指纹（8080 `Server: Mini web server`、`/webFac` 404、无自增 `Frm_Logintoken`）；管理面在 80 的
`/cgi-bin/luci/*` 且 storage 三接口无路径约束；配置包是「72 字节头 + 分块 zlib」非加密；telnet 三开关全 0。
末句挂 PR 链接。

### 5.6 社区协作现状实测（2026-11-28）

对接前先摸清对方的规则，比读代码更重要。本次实际拉取仓库后的状态：

| 维度 | 实测结果 | 对我们的约束 |
|---|---|---|
| 分支 | 仅 `main`（`4eb1b1f`）与 `fix/pr6-ported`（`35574f5`，**已是 main 的祖先**，属遗留分支） | 不要照着 `fix/pr6-ported` 改动，它的内容已在 main |
| 提交 | 11 个提交，作者单一，提交信息为 Conventional Commits（`fix(ontkit):` / `feat:`） | 提交标题必须同款，否则风格突兀 |
| PR | 6 个：`#10` 改 `zte_factory`、`#22` 改 `core.py`+`cli.py`、`#6` 已合入（作者手工 port 进 main，未点合并按钮） | 提 PR 前核对 #10 / #22 触碰的文件 |
| Issue | 21 个全 OPEN，多为「某机型探不到 / 某固件判成 unknown」的日志反推贴 | 新机型先开 issue 给指纹，再提 PR |
| 代码范式 | `core.py` 公共件 → `<family>.py` 单模块 → `cli.py` 子命令 → `models/<型号>.py` 瘦入口 | 新家族必须自成一个 `<family>.py`，不许在 `zte` 子命令里加 `--mode` 分叉 |
| 文档范式 | 顶层 README 四列兼容表 + `ontkit/README.md` 六列型号表，状态分级 `✅ / 📄 / ⚠️ / ❌` | 状态词不得自造，表格列数不得改 |
| 命名 | `models/` 只用型号不带厂商前缀（`g7615.py`、`ung853h.py`、`h3_2.py`） | F450 用 `models/f450.py` |
| 合并方式 | 维护者倾向自己 port + 作者署名致谢（#6 即如此） | PR 被 close 不代表被拒，正文写清可移植性，方便对方手工 port |

一句话结论：这个仓库接受新家族，但**只接受一种形状**——独立 `<family>.py` + 一条 cli 子命令 + 瘦 `models/` 入口 + 两张表的各一行，其余一律拆到 docs PR 或 issue。按这个形状交，评审成本最低。

---

## 附录 A. 配置包结构速查

```
┌─ offset 0x00 ─ 01 02 03 04       容器魔数（据此判定是否为该格式）
├─ offset 0x04 ─ 明文总长（大端）    用于解包后自校验，示例 0x0006371a = 407322
├─ offset 0x08 ─ 文件总长（大端）    示例 0x00007fa6 = 32678
├─ offset 0x3c ─ 00 01 00 00       段信息前置
├─ offset 0x40 ─ 首段压缩长度（大端） 示例 0x000019b0 = 6576
├─ offset 0x44 ─ 下一段起始偏移      示例 0x000019f8 = 6648
└─ offset 0x48 ─ 78 da …            zlib 流；实测 7 段，每段解压约 64 KB
```

解包要点：

- 逐段取「段头 → 压缩数据 → `zlib.decompressobj()`」，按顺序拼接，**不涉及任何密钥**；
- 分块解压而非一次性 `zlib.decompress`，是因为多段流需要独立 `decompressobj`，否则后续段解码失败；
- 解包结果应为完整 XML（`<Tbl>` / `<Row>` / `<DM>` 三层结构）。

## 附录 B. 术语对照

| 术语 | 含义 |
|---|---|
| `.gch` 框架 | 中兴标准 Web 管理框架，页面为 `getpage.gch?pid=1002&nextpage=xxx.gch` |
| webFacEntry / 工厂模式 | 中兴基于 AES-ECB 的工厂调试通道，可换取 telnet 账密 |
| LuCI | OpenWrt 系 Web 管理框架，路径形如 `/cgi-bin/luci/...` |
| docroot | Web 服务的静态资源根目录，本例为 `/home/httpd/public` |
| 外带（exfiltrate） | 把设备上的文件搬到可下载位置再取出的过程 |
| CGNAT | 运营商级 NAT，地址段 `100.64.0.0/10`，不是公网 IPv4 |
| `WANCType` | 配置库中 WAN 连接模式的字段，`0` = PPPoE 路由，`1` = 桥接 |

## 附录 C. 素材出处与声明

- 设备信息、配置表内容、凭据类别来源于本机导出的配置包解包结果与 `/etc` 系统文件（已在本地复原，未外发）；
- 桥接前后状态、拨号结果、拓扑变化来源于本次改造的操作记录与现场验证；
- `ontkit` 的能力描述、CLI 结构、退出码语义、README 表格格式均以仓库当前 `main` 分支代码为准；
- 本文**不含任何可直接使用的凭据**，所有口令、账号、SSID、SN、MAC 已替换为 `<REDACTED>` 或占位符；
- 本文档为 AI 辅助整理的实践记录，技术结论均对应实测证据；方法仅适用于**自有设备**，使用者须自行确认合法管理权限。

---

*配套 PR 目标仓库：[Hut-hzf/ung220z-tool](https://github.com/Hut-hzf/ung220z-tool)*
*（内容由AI生成，仅供参考）*
