# proxy-console —— APP抓包工具

！！！！！最新版请关注公众号"Wangdang"，发送“小程序调试”获取！

1、最新版支持自动安装证书
2、最新版支持指定APP抓包
3、一键启动！！

配合 Burp 的 invisible proxying，按**包名**把指定 App 的流量劫持到本机 8080。
不用再手写 uid、不用记 iptables 语法。

![控制台](docs/screenshots/console.png)

顶栏五个状态标签一眼看清环境对不对：设备、root、证书、reverse、localnet。
左栏勾 App，右栏看规则和**真实命中包数**——包数在涨就说明流量确实进来了。

```
proxy-console/
├── proxyweb.py          ★ 网页控制台（推荐）
├── proxyctl.py            CLI 核心 + 命令入口
├── proxyui.py             tkinter 桌面版（备用，需要带 tk 的 Python）
├── tmp/applabels.json     应用名缓存（首次解析后秒开）
└── legacy/
    ├── transparent.py     早期版本，包名写死在代码里
    └── burp_proxy.py      抓包环境一键搭建（reverse / 证书）
```

## 快速开始

```bash
# 1) 网页控制台（推荐）
python proxyweb.py
#    自动打开 http://127.0.0.1:8899

# 2) 纯命令行
python proxyctl.py list
python proxyctl.py add com.yueme.itv
python proxyctl.py del com.yueme.itv
python proxyctl.py clear
```

## 前置条件

1. **adb 已内置** —— 项目自带 `adb.exe` + 两个配套 DLL，不用另外装
2. 手机 USB 连接、adb 已授权、有 root（脚本用 `/data/local/tmp/.cch` 提权）
3. Burp 的 Proxy Listener 勾上 **Support invisible proxying**
4. 手机**系统代理保持关闭**——否则请求走两条路

中文应用名由内置的纯 Python 解析器处理，**不需要装 aapt**。

### 多台设备怎么选

同时插了多台手机时，adb 会拒绝执行并报 `more than one device`。本工具的处理：

- **只插一台**：自动使用，无需操作
- **插了多台**：网页顶栏会出现设备下拉框，选一台即可；选完所有操作都作用于那一台
- **命令行**：

```bash
python proxyctl.py dev list              # 看有哪些设备在线
python proxyctl.py dev use <序列号>       # 指定操作哪一台
```

也可以用环境变量直接指定：`set ADB_SERIAL=<序列号>`

> 页面会明确区分三种情况：没装 adb、设备没授权、设备已连接但有多台待选，
> 不会只甩一句「未连接」。

## proxyweb.py 界面

- 左栏列出手机上的第三方 App，显示**中文应用名 + 包名**，支持搜索
- 勾选后点「加入代理」，自动查 uid、加 80 / 443 两条规则
- 右栏是当前规则，**包数列是 iptables 真实命中数**，能确认流量有没有进来
- 「清理全部代理」带二次确认，一键恢复直连

页面每 5 秒自动刷新，切到后台标签就不刷。

## 应用名是怎么来的

**不需要 aapt**。`apkname.py` 里是纯 Python 的二进制解析器，直接读 APK 里的两个文件：

```bash
adb exec-out unzip -p <base.apk> AndroidManifest.xml   # 二进制 AXML
adb exec-out unzip -p <base.apk> resources.arsc        # 资源表
```

- `AndroidManifest.xml` 是二进制 XML，`application android:label` 的值通常是资源 ID 引用
- `resources.arsc` 按 `package -> type -> entry` 组织，用那个 ID 查出真正的字符串

所以中文名能原样显示（苏服办、中国工商银行、货拉拉司机版…），也不用为了一个名字去拉 268MB 的整包。
结果缓存在 `tmp/applabels.json`，首次约 20 秒跑完 50 多个应用，之后秒开。

> 机器上恰好有 aapt 的话会作为兜底再用一次，但没有也能正常工作。

## proxyctl.py 命令

| 命令 | 作用 |
|---|---|
| `list` | 查看当前规则、reverse、route_localnet、命中计数 |
| `add <包名>` | 加入代理，**默认转该 App 所有 TCP 端口** |
| `add <包名> --only-web` | 只转 80 / 443 |
| `add <包名> --ports 80,8443` | 只转指定端口 |
| `del <包名>` | 撤掉 |
| `clear` | 清空所有转发规则 |
| `fix` | 修复 adb reverse / route_localnet |
| `root` | 获取 root（adb root / su + resetprop），`--check` 只看状态 |
| `cert install` | **一键安装证书**：从 8080 下载 Burp CA，转格式并挂载 |
| `cert status/on/off` | 证书挂载：查看 / 挂载 / 卸载 |
| `cert auto [--off]` | 配置开机自动挂载（写 `/data/adb/service.d/99-cacerts.sh`） |
| `dev list` / `dev use <序列号>` | 多设备时选择操作哪一台 |
| `doctor` | 诊断：定位 iptables 加不上的原因 |

### 证书挂载

Android 7 之后用户证书对 App 无效，必须塞进系统目录。做法是把带 Burp CA 的
`/data/adb/cacerts` bind mount 到 `/system/etc/security/cacerts`。

**一键安装（推荐）**：

```bash
python proxyctl.py cert install
```

它会自动完成这几步：

1. 检查手机当前是否已经装好证书，装好了就直接返回
2. 没装的话，从 **`http://127.0.0.1:8080/cert`** 把 Burp 的 CA 拉下来
   （监听器没提供 `/cert` 时，退一步直接对 8080 做 TLS 握手取自签证书）
3. 用 openssl 算出 Android 要求的 `<subject_hash_old>.0` 文件名
4. 推到手机，再 bind mount 进系统证书目录

网页版顶栏有对应的 **「一键安装证书」** 按钮，点一下就行。

> **原有证书不会丢**：挂载前会先把系统证书目录整份复制成底包，再把 Burp CA 叠上去，
> 整体挂载。所以系统自带的 100 多张根证书一张不少，只是多了一张 Burp。
> 用 `cert stdout` 能看到底层目录和系统目录的文件数对比。

手工操作的话，也可以把证书文件直接丢进本项目的 `certs/` 目录，
把 `.der` / `.pem` / `.crt` / 已经算好 hash 的 `.0` 都认。

```bash
python proxyctl.py cert on       # 挂载（会顺带推 certs/ 里的证书）
python proxyctl.py cert status   # 确认（系统目录数量应该从 138 涨到 140）
python proxyctl.py cert off      # 卸载，恢复原始系统证书
python proxyctl.py cert auto     # 开机自动挂，reboot 后就不用管了
```

`cert on` 会自动处理源目录为空的情况——从系统目录复制一份做底，再挂上去。
网页版点「修复环境」时也会顺带把证书挂好，顶栏有独立的状态标签。

### 端口范围

**默认转发该 App 的所有 TCP 端口**（排除回环），这样走非标准端口的 App 也能抓到：

```
-p tcp -m owner --uid-owner <uid> ! -d 127.0.0.0/8 -j REDIRECT --to-ports 8080
```

`! -d 127.0.0.0/8` 是排除回环，否则 App 连自己进程里的本地服务也会被劫持进去。

想收窄范围的话：

```bash
python proxyctl.py add com.xxx --only-web        # 只转 80 / 443
python proxyctl.py add com.xxx --ports 80,8443   # 只转指定端口
```

网页上取消勾选「全端口」等价于 `--only-web`。

> 注意：**Burp 只能解析 HTTP/HTTPS**。走私有 TCP 协议的连接也会被塞进 8080，
> Burp 认不出来就可能把连接搞死，App 表现为「网络异常」。遇到这种情况用
> `--ports` 精确指定，或者只转 80/443。

## 提权方式

工具会自己挑，顺序是：

1. **adb shell 已经就是 root** —— 直接用
2. **`adb root`** —— userdebug 固件或已置 `service.adb.root` 的设备会直接生效
3. **`su` + resetprop** —— 普通 Magisk / KernelSU 设备用这条：

```bash
adb shell su -c "resetprop ro.debuggable 1; \
                 resetprop service.adb.root 1; \
                 setenforce 0; \
                 kill -9 \$(pidof adbd)"
```

`kill adbd` 后 adb 会掉线几秒，重新连上就是 `uid=0` 了。

> 原版用的是 `kill -9 $(ps -A | grep adbd | awk '{print $2}')`，
> 换成 `pidof adbd` 是为了让整条命令里没有单引号——Windows 这边转义容易把它吃掉。

4. **`.cch` 兜底** —— 上面都不行时退回 `/data/local/tmp/.cch` 提权包装

```bash
python proxyctl.py root            # 主动提权
python proxyctl.py root --check    # 只看现在是什么方式
```

网页版顶栏有 **获取 Root** 按钮，状态栏会显示当前是 `已 root` 还是 `.cch`。

## 原理

```
iptables -t nat -A OUTPUT -p tcp -m owner --uid-owner <uid> \
  -m tcp --dport 443 -j REDIRECT --to-ports 8080
```

- 按 **uid** 匹配，一个 App 的所有进程共享 uid，`:remote` 子进程也能抓到
- `route_localnet=1` 让 127.0.0.1 的重定向能出网卡
- `adb reverse tcp:8080 tcp:8080` 把手机的 8080 接到电脑的 Burp
- 系统代理保持关闭，App 的代理检测看不到任何东西

## 常见问题

**规则加了但计数一直是 0**
App 还没发起新连接。`force-stop` 后重启 App 试试；已建立的旧连接不会被重定向。

**部分请求抓不到**

两个常见原因：

1. 走了 **QUIC**（UDP 443）。当前版本只转 TCP，QUIC 不会进 Burp。可以在 Burp 里关掉
   HTTP/2 或者让 App 侧的 QUIC 失败后回落 —— 但这属于 App 行为，不一定可控。
2. 走了**非标准端口**（8443、9000 之类）。当前版本只处理 80 / 443。

**端口 8899 被占**
脚本会自动往后找 8900/8901。注意别同时开多个实例，容易查到旧进程的数据。

**应用名显示「解析中…」**
后台正在解析，等两分钟；或者检查 aapt 是否存在（启动时会打印路径）。
