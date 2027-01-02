# 星网锐捷 SG350HXV3（中国移动 HSAN webcmcc）

> 真机验证：XG-PON 智能家庭网关，移动定制固件。本文记录「从登录 Telnet 到读出当前超管明文口令」的完整链路与原理。

## 结论速览

| 项 | 值 |
|---|---|
| 管理入口 | `http://<ip>:80`（boa / aoaform 的 webcmcc 界面） |
| 快捷通道 | Telnet 23 + `/tmp/sh`（固件预置的 setuid busybox sh，`-rwsr-xr-x root root`） |
| 配置容器 | `/config/work/lastgood.xml`、`/config/workb/lastgood.xml`（主备双分区；扩展名是 xml，**内容其实是加密容器**） |
| 取回通道 | 设备内 `busybox httpd -h /tmp/www` 监听 **8686**，把容器拷进 `/tmp/www/pull/` 直接 GET |
| 加密实现 | `/lib/libhi_encrypt.so`（密钥派生 `sub_30f4`）、帧函数 `hi_encrypt_aes_cbc_de` |
| 明文内容 | gzip → tar → 单成员 `tmp_encrypt_file`，是完整配置 XML |
| 账号表 | `SYSMNG_ACCOUNT_ATTR_TAB`：`aucTeleAccountName/Password`、`aucUserAccountName/Password` |
| 桥接相关 | `WAN_CONNECTION_ATTR_TAB`：`aucWanName`、`ulVlanIdMark`、`aucUsername/Password`、`ucConnectionType` |

```bash
python3 models/sg350hxv3.py -H 192.168.1.1 -P '<Telnet 口令>' --json
```

## 为什么走这条链，而不是 Web 口

Web 界面（`/`，boa）的账号口令校验走 `aoaform`，超管字段在页面上是掩码，也没有可直接回显明文的未鉴权接口；设备同样没开 `webFac`。相比之下 Telnet + 8686 是**只读**的：不写任何配置、不改任何口令，取回容器后在本地解密。

TR-069（ACS：`itms.*`）会周期性下发 `SYSMNG_ACCOUNT_ATTR_TAB`，超管口令随之改变。所以工具不缓存、不硬编码，**每次运行都重新读一遍**：口令变了就再读回当前值，只要读通道还在，随时拿得到当时的明文。这也是本实现刻意不做「改口令」的原因——改了口令下次下发又变，反而失去稳定性。

## 九步复现（每步都有可核对证据）

以一次真机运行为例，默认 `-p 80`、`--pull-port 8686`。

### S1 Telnet 登录 → setuid root

```text
telnet <ip>            # 普通账号（固件族默认 admin，口令见设备标签 / 运维下发）
~ $ /tmp/sh
~ # id
uid=1003(admin) gid=1000(system) euid=0(root) groups=1000(system)
~ # ls -l /tmp/sh
-rwsr-xr-x    1 root     root       1932108 /tmp/sh
```

`/tmp/sh` 由 `/etc/rc.d/starnet_boot` 在启动阶段调 `/config/work/boot_shell.sh` 生成（把 `/bin/busybox` 拷成 root 所有 + 4755），掉电后开机自愈。万一被清掉，代码会自动重建：

```sh
cp -f /bin/busybox /tmp/sh; chown root:root /tmp/sh; chmod 4755 /tmp/sh
```

### S2 容器搬进 8686 的 www 根

```text
~ # mkdir -p /tmp/www/pull
~ # cp -f /config/work/lastgood.xml  /tmp/www/pull/cred_main.enc
~ # cp -f /config/workb/lastgood.xml /tmp/www/pull/cred_bak.enc
~ # md5sum /tmp/www/pull/cred_*.enc
<md5>  /tmp/www/pull/cred_bak.enc
<md5>  /tmp/www/pull/cred_main.enc
```

`lastgood.xml` 扩展名是 xml，内容是二进制容器——别被文件名骗了，直接进解密流程，不做 XML 解析。

### S3 裸 socket 取回

宿主 / 网关常见 `http_proxy`（如 `http://100.127.x.x:19023`）会把 8686 拦成 503 或空响应，所以代码用裸 socket 而不是 urllib / requests：

```http
GET /pull/cred_main.enc HTTP/1.0
Host: <ip>
Connection: close
```

真机回 `HTTP/1.1 200 OK`，`19142` 字节，md5 与设备侧一致。代码会把两侧 md5 对比，不一致直接判失败（`transfer_mismatch`）。

### S4 容器头部

```text
偏移 0x000  u32 LE  L = 0x2C2 (706)   总头长 = 0x200 + 十六进制串长度
偏移 0x004  blob1..blob4  各 0x80，止于 0x204
偏移 0x204  h1hex ", " h2hex          各 96 个 hex 字符（48B = 16B IV + 32B 密文）
偏移 0x2C6  帧序列，每帧 0x410 (1040) 字节
```

17 帧 × 1040 = 18432 字节，与文件长度吻合。

### S5 密钥派生

```python
pwd  = blob1 ^ blob2 ^ blob3          # 注意：第 4 个 blob 不参与异或
salt = blob4
k0   = PBKDF2-HMAC-SHA256(pwd, salt, 10000, 16)     # 16 字节
p2   = AES128-CBC-dec(k0, h2)                       # 32B，p2[:16] 是下一级 IV
key  = AES128-CBC-dec(p2[:16], h1)[:16]             # mainkey
```

`h2` / `h1` 的结构都是 `16B IV || 32B CT`。这个「第 4 个 blob 当 salt、前三个异或当 password」的搭配与直觉相反，是逆向 `sub_30f4` 得出的关键点。

### S6 逐帧解密

每帧 `16B 随机 IV || N×16B 密文`，`N <= 64`（明文上限 1023 字节），帧内 CBC，末块 PKCS7；不足 32 字节的尾帧丢弃。帧与帧之间 IV 独立，拼接各帧明文得到完整 gzip 流。

### S7 gzip → tar

```text
成员 tmp_encrypt_file   220598 字节
```

即完整配置 XML（大小随配置项多少变化）。

### S8 抽账号表

```xml
<Dir Name="SYSMNG_ACCOUNT_ATTR_TAB"> <!--index=0-->
  <Value Name="ucTeleAccountEnable" Value="1"/>
  <Value Name="web_disable" Value="0"/>
  <Value Name="aucTeleAccountName" Value="<超管账号>"/>
  <Value Name="aucTeleAccountPassword" Value="<当前超管口令>"/>
  <Value Name="aucUserAccountName" Value="<普通账号>"/>
  <Value Name="aucUserAccountPassword" Value="<普通口令>"/>
</Dir>
```

XML 里字段值是 HTML 转义的（`&amp;`、`&lt;` 等），解析时要 `html.unescape` 还原，否则带特殊字符的口令会取错。

### S9 主备分区交叉验证

`/config/work`（`/dev/mtdblock6`，jffs2）与 `/config/workb`（`mtdblock7`）两份容器的 `mainkey` 与超管口令一致才算通过。主分区被写坏时备份仍可读，这条校验同时兜住了「读错分区」和「解密串了 key」两种误判。

## WAN 信息（桥接改造用）

同一个 XML 的 `WAN_CONNECTION_ATTR_TAB` 里，每条连接都有下列字段，工具已一并输出：

| 字段 | 含义 |
|---|---|
| `aucWanName` | 连接名，如 `2_INTERNET_R_VID_41`（R=Route，B=Bridge） |
| `aucWanIfName` | 接口名，如 `pppoe-wan2_41`、`wan_50` |
| `ulVlanIdMark` | VLAN ID |
| `uc8021pMark` / `uc8021pMarkEnable` | 802.1p 优先级 |
| `aucUsername` / `aucPassword` | PPPoE 账号口令（仅 Route / PPPoE 连接有值） |
| `ucConnectionType` | `1` = Route，`2` = Bridge |
| `ucServiceList` | 业务类型位图（INTERNET / TR069 / OTHER 等） |
| `ucNATEnabled` | 是否启用 NAT |
| `aucMACAddress` | 该 WAN 子接口的 MAC（16 进制，无冒号） |

想改桥接时，把 INTERNET 那条的 `ucConnectionType` 由 `1` 改成 `2`、去掉 PPPoE 账号（或保留给上层路由拨号），VLAN 与 802.1p 照抄不变即可。

## 已知限制

- `8686` 是 busybox httpd，路径前缀固定 `/pull/`；固件若把 httpd 根目录改到别处，需要同步改 `WWW_DIR`。
- 容器格式依赖 `libhi_encrypt.so` 的实现，固件大版本升级后 `sub_30f4` 可能变（换 blob 数量或 PBKDF2 轮数）。真遇到时 `decrypt_container` 会抛 `FormatError`，不会静默产出错误口令。
- Telnet 若被设备侧关闭，需要先在 Web「设备访问控制」里打开；工具检测到 23 不通会直接返回 `telnet_closed`，不做暴力尝试。
- 只读：不写设备配置，不发 `em_cli` / `hi_ipc` 写命令，不改任何口令。

## 附：相关表名定位（排查用）

设备上的 `em_cli` 不认文件路径，真正的派发器是 `hi_ipc`；`tab_name SYSMNG_ACCOUNT_ATTR_TAB` 对应 `tabid 548`。这条只用于人工排查，工具本身不依赖它。
