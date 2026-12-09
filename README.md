# proxy-console —— 透明代理控制台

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

1. 手机 USB 连接、adb 已授权、有 root（脚本用 `/data/local/tmp/.cch` 提权）
2. Burp 的 Proxy Listener 勾上 **Support invisible proxying**
3. 手机**系统代理保持关闭**——否则请求走两条路

## proxyweb.py 界面

- 左栏列出手机上的第三方 App，显示**中文应用名 + 包名**，支持搜索
- 勾选后点「加入代理」，自动查 uid、加 80/443/8080 三条规则
- 右栏是当前规则，**包数列是 iptables 真实命中数**，能确认流量有没有进来
- 「清理全部代理」带二次确认，一键恢复直连

页面每 5 秒自动刷新，切到后台标签就不刷。

## 应用名是怎么来的

不能直接拉 APK（小翼管家一个就 268MB）。改成只抠两个小文件：

```bash
adb exec-out unzip -p <base.apk> AndroidManifest.xml   # ~190KB
adb exec-out unzip -p <base.apk> resources.arsc        # 1-10MB
```

本地拼成只含这两个文件的最小 APK，交给 aapt 读 `application-label`。
aapt 自动从 `Android/Sdk/build-tools/` 挑最高版本，也可用环境变量 `AAPT` 指定。

结果缓存在 `tmp/applabels.json`，首次约 2 分钟跑完 57 个，之后秒开。

## proxyctl.py 命令

| 命令 | 作用 |
|---|---|
| `list` | 查看当前规则、reverse、route_localnet、命中计数 |
| `add <包名>` | 加入代理，默认只转 80 / 443 / 8080 |
| `add <包名> --all` | **该 App 所有 TCP 端口都转**（排除回环） |
| `add <包名> --ports 80,8443,9000` | 自定义端口列表 |
| `add <包名> --udp` | 同时转 UDP 443，逼 QUIC 回退 TCP |
| `del <包名>` | 撤掉（指定端口和全端口两种形式一起清） |
| `clear` | 清空所有转发规则 |
| `fix` | 修复 adb reverse / route_localnet |
| `root` | 获取 root（adb root / su + resetprop），`--check` 只看状态 |
| `cert status/on/off` | 证书挂载：查看 / 挂载 / 卸载 |
| `cert auto [--off]` | 配置开机自动挂载（写 `/data/adb/service.d/99-cacerts.sh`） |
| `doctor` | 诊断：定位 iptables 加不上的原因 |

### 证书挂载

Android 7 之后用户证书对 App 无效，必须塞进系统目录。做法是把带 Burp CA 的
`/data/adb/cacerts` bind mount 到 `/system/etc/security/cacerts`：

```bash
python proxyctl.py cert on       # 挂载
python proxyctl.py cert status   # 确认（系统目录数量应该从 138 涨到 140）
python proxyctl.py cert off      # 卸载
python proxyctl.py cert auto     # 开机自动挂，reboot 后就不用管了
```

`cert on` 会自动处理源目录为空的情况——从系统目录复制一份做底，再挂上去。
网页版点「修复环境」时也会顺带把证书挂好，顶栏有独立的状态标签。

### 端口范围

默认只挡 80/443/8080，是因为这三个覆盖了绝大多数明文和 TLS 流量。但有些 App 会走非标准端口（8443、9000、私有协议端口），这时候用 `--all`：

```bash
python proxyctl.py add com.xxx --all
```

生成的规则长这样：

```
-p tcp -m owner --uid-owner <uid> ! -d 127.0.0.0/8 -j REDIRECT --to-ports 8080
```

比默认规则少了 `--dport`，多了 `! -d 127.0.0.0/8`——排除回环，否则 App 连自己进程里的本地服务也会被劫持进去。

> 注意：**Burp 只能解析 HTTP/HTTPS**。全端口转发之后，走私有 TCP 协议的连接也会被塞进 8080，Burp 认不出来就可能把连接搞死，App 表现为「网络异常」。这种情况要么用 `--ports` 精确指定，要么在 Burp 里看是否存在可以透传的选项。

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
多半走了 QUIC（UDP 443）。`add <包名> --udp` 加上 UDP 转发，QUIC 握手失败后 App 会回退 TCP。

**端口 8899 被占**
脚本会自动往后找 8900/8901。注意别同时开多个实例，容易查到旧进程的数据。

**应用名显示「解析中…」**
后台正在解析，等两分钟；或者检查 aapt 是否存在（启动时会打印路径）。
