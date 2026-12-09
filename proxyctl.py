#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
proxyctl.py —— 按「包名」管理透明代理，不用再手写 uid 和 iptables

    python proxyctl.py list                     # 看当前谁在走代理
    python proxyctl.py add com.yueme.itv        # 让小翼管家走 Burp
    python proxyctl.py del com.yueme.itv        # 撤掉
    python proxyctl.py clear                    # 清空所有转发规则
    python proxyctl.py fix                      # 修复 adb reverse / route_localnet

原理：iptables 用 -m owner --uid-owner <uid> 匹配，一个 App 的所有进程共享 uid，
      所以按包名查一次 uid 就能精确圈住它，别的 App 不受影响。

前提：Burp 的 Proxy Listener 要勾 "Support invisible proxying"，
      手机系统代理保持关闭（否则双份代理）。
"""
import argparse
import base64
import hashlib
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ADB = os.environ.get("ADB", "adb")
CCH = "/data/local/tmp/.cch"
PORT = 8080

# 多设备时用户选中的那台。设了就所有 adb 命令自动加 -s <serial>，
# 否则 adb 会直接报 "more than one device"。
TARGET_SERIAL = os.environ.get("ADB_SERIAL") or None

# 提权方式：None=没探测，"shell"=adb shell 本身已是 root，"cch"=走 /data/local/tmp/.cch
ROOT_MODE = None

# 普通 root：Magisk/KernelSU 环境下把 adbd 拉成 root，之后 adb shell 直接 uid=0。
# 用 pidof adbd 代替 $(ps -A | grep ... | awk '{print $2}')，是为了整条命令里
# 不出现单引号——adb shell 传参时单引号容易被 Windows 这边吃掉。
ADB_ROOT_CMDS = (
    "resetprop ro.debuggable 1;"
    "resetprop service.adb.root 1;"
    "setenforce 0;"
    "kill -9 $(pidof adbd)"
)

# 默认转发该 App 的**所有 TCP 端口**（排除回环），这样走非标准端口的 App 也能抓到。
# 需要只盯 80/443 的话，网页上勾掉「全端口」即可，对应命令行 --only-web。
TCP_PORTS = (80, 443)
ALL_PORTS = True

# 系统证书目录：把带 Burp CA 的副本 bind mount 进去，App 才认
CACERT_SRC = "/data/adb/cacerts"
CACERT_ALT = "/data/local/tmp/sysca"
CACERT_DST = "/system/etc/security/cacerts"
CACERT_BOOT = "/data/adb/service.d/99-cacerts.sh"

# 项目内的证书目录（相对本文件），把 .der/.pem/.crt/.0 丢进去就会被推上手机
HERE = os.path.dirname(os.path.abspath(__file__))
CERT_DIR = os.path.join(HERE, "certs")


def _resolve_adb():
    """挑一个能用的 adb。优先级：
       1) 环境变量 ADB
       2) 本目录下的 adb.exe（用户把 platform-tools 放这里最省事）
       3) PATH 里的 adb
    """
    env = os.environ.get("ADB")
    if env:
        return env
    local = os.path.join(HERE, "adb.exe" if sys.platform == "win32" else "adb")
    if os.path.isfile(local):
        return local
    return "adb"


# 上面 ADB 只是个初值，这里按实际环境定下来
ADB = _resolve_adb()


# ---------------- adb 封装 ----------------
class AdbMissing(RuntimeError):
    """电脑上没有 adb，或者 ADB 环境变量指错了"""


def _adb_available():
    """adb 能不能真正跑起来。结果缓存，避免每个请求都探一次。

    注意不能只看有没有抛 FileNotFoundError：Windows 上常见「PATH 里有个 adb
    但依赖的 DLL 缺失」的情况，这时进程能起来、返回码却是 0xC0000135 之类的
    错误码，stdout 是空的。所以要求返回码为 0 且真的有输出。"""
    global _ADB_OK
    if _ADB_OK is not None:
        return _ADB_OK
    try:
        p = subprocess.run([ADB, "version"], capture_output=True, timeout=8)
        text = (p.stdout + p.stderr).decode("utf-8", "replace")
        # 正常输出里一定带 "Android Debug Bridge"
        _ADB_OK = p.returncode == 0 and "Android Debug Bridge" in text
        if not _ADB_OK and p.returncode not in (0, None):
            global ADB_BROKEN
            # 0xC0000135 = STATUS_DLL_NOT_FOUND，platform-tools 里只拷了 adb.exe
            if p.returncode & 0xFFFFFFFF == 0xC0000135:
                ADB_BROKEN = ("找到了 %s，但缺少依赖 DLL。platform-tools 要把 "
                              "AdbWinApi.dll、AdbWinUsbApi.dll 一起放进来" % ADB)
            else:
                ADB_BROKEN = "adb 无法运行（返回码 0x%X）" % (p.returncode & 0xFFFFFFFF)
    except (FileNotFoundError, OSError):
        _ADB_OK = False
    except subprocess.TimeoutExpired:
        _ADB_OK = False
    return _ADB_OK


_ADB_OK = None
ADB_BROKEN = None  # 有 adb 但跑不起来时的具体原因


def adb_hint():
    """给用户看的 adb 问题说明"""
    if ADB_BROKEN:
        return ADB_BROKEN
    return ("电脑上没找到可用的 adb。本程序目录里应该自带 adb.exe、"
            "AdbWinApi.dll、AdbWinUsbApi.dll 三个文件，缺了就重新解压一份；"
            "也可以用环境变量 ADB 指向自己的 adb.exe")


def _adb_cmd(sub):
    """拼出 adb 命令。多设备时自动加 -s <serial>，
    否则 adb 会以 'more than one device' 拒绝执行。"""
    cmd = [ADB]
    if TARGET_SERIAL:
        cmd += ["-s", TARGET_SERIAL]
    return cmd + list(sub)


def list_devices():
    """列出所有已连接的设备。

    返回 [{serial, state, model}]，state 一般是 device / unauthorized / offline。
    adb devices -l 的格式：
        <serial>  device product:xxx model:MI_9 device:cepheus transport_id:1
    """
    if not _adb_available():
        return []
    try:
        p = subprocess.run([ADB, "devices", "-l"],
                           capture_output=True, timeout=15)
    except Exception:
        return []
    text = (p.stdout + p.stderr).decode("utf-8", "replace")
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices"):
            continue
        # adb 启动 daemon 时会往 stderr 打日志，这些不是设备行，别混进来
        if line.startswith(("* daemon", "adb server", "* ", "error:", "cannot ")):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        # 状态必须是 adb 认识的那几种，避免把日志行当成设备
        if state not in ("device", "offline", "unauthorized", "recovery",
                         "sideload", "bootloader", "rescue", "host"):
            continue
        model = ""
        for tok in parts[2:]:
            if tok.startswith("model:"):
                # adb 把型号里的空格写成下划线
                model = tok[6:].replace("_", " ")
                break
        out.append({"serial": serial, "state": state, "model": model})
    # 同一台设备可能被列出多次，去重
    seen, uniq = set(), []
    for d in out:
        if d["serial"] not in seen:
            seen.add(d["serial"])
            uniq.append(d)
    return uniq


def set_target(serial):
    """切换目标设备。传 None / 空表示不指定（单设备时等价）。"""
    global TARGET_SERIAL
    TARGET_SERIAL = serial or None
    # 换了设备，之前探测的 root 方式不一定还成立
    global ROOT_MODE
    ROOT_MODE = None
    return TARGET_SERIAL


def pick_auto_device():
    """没指定设备时自动挑一台：优先唯一一台 device 状态的。
    返回 (serial, 说明)。多台在线时返回 (None, 提示语)，交给用户选。"""
    devs = list_devices()
    ready = [d for d in devs if d["state"] == "device"]
    if len(ready) == 1:
        return ready[0]["serial"], ""
    if not ready:
        bad = [d for d in devs if d["state"] != "device"]
        if bad:
            return None, ("设备已连接但未授权（%s）—— 看手机屏幕点「允许 USB 调试」"
                          % ", ".join(d["serial"] for d in bad))
        return None, "没有已连接的设备"
    return None, "检测到 %d 台设备，请先在上面选择要操作哪一台" % len(ready)


def adb_shell(cmd, timeout=60):
    """整个命令作为单个 argv 传，避免 Windows 下被二次拆引号"""
    try:
        p = subprocess.run(_adb_cmd(["shell", cmd]),
                           capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "[timeout]"
    except (FileNotFoundError, OSError):
        return ""
    return (p.stdout + p.stderr).decode("utf-8", "replace").strip()


def adb_host(*args, timeout=60):
    """主机端 adb 子命令（reverse / devices 之类），不能走 shell。

    找不到 adb 时返回空字符串而不是抛异常 —— 上层（网页每 5 秒轮询一次）
    要能优雅地显示「没装 adb」，不该刷一屏堆栈。"""
    if not _adb_available():
        return ""
    try:
        p = subprocess.run(_adb_cmd(args),
                           capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "[timeout]"
    except (FileNotFoundError, OSError):
        return ""
    return (p.stdout + p.stderr).decode("utf-8", "replace").strip()


def _is_root(timeout=15):
    return "uid=0" in adb_shell("id", timeout=timeout)


def detect_root_mode(recheck=False):
    """只判断现在哪条路能用，不改设备状态"""
    global ROOT_MODE
    if ROOT_MODE and not recheck:
        return ROOT_MODE
    if _is_root():
        ROOT_MODE = "shell"
    elif "uid=0" in adb_shell("%s id" % CCH, timeout=15):
        ROOT_MODE = "cch"
    else:
        ROOT_MODE = None
    return ROOT_MODE


def _wait_back(tries=15):
    """kill adbd 之后 adb 会掉线，等它回来"""
    for _ in range(tries):
        time.sleep(2)
        if adb_shell("echo ok", timeout=8).strip() == "ok":
            return True
    return False


def setup_root(verbose=True):
    """主动提权，返回方式：already / adb_root / su / cch / None"""
    global ROOT_MODE
    if _is_root():
        ROOT_MODE = "shell"
        return "already"

    # 1) adb root —— userdebug 或已置 service.adb.root 的设备直接生效
    out = adb_host("root")
    if verbose:
        print("[*] adb root -> %s" % (out.replace("\n", " ")[:100] or "无输出"))
    if "restarting adbd as root" in out or "already running as root" in out:
        _wait_back()
        if _is_root():
            ROOT_MODE = "shell"
            return "adb_root"

    # 2) su 里跑 resetprop + kill adbd
    out = adb_shell('su -c "%s"' % ADB_ROOT_CMDS, timeout=40)
    if verbose:
        print("[*] su resetprop -> %s" % (out.replace("\n", " ")[:100] or "无输出"))
    _wait_back()
    if _is_root():
        ROOT_MODE = "shell"
        return "su"

    # 3) 退回 .cch
    if "uid=0" in adb_shell("%s id" % CCH, timeout=15):
        ROOT_MODE = "cch"
        return "cch"
    return None


def root(cmd, timeout=60):
    """提权执行：内部脚本不能再出现双引号"""
    if ROOT_MODE is None:
        detect_root_mode()
    if ROOT_MODE == "shell":
        return adb_shell(cmd, timeout=timeout)
    return adb_shell('%s sh -c "%s"' % (CCH, cmd), timeout=timeout)


# ---------------- 包名 <-> uid ----------------
def get_uid(pkg):
    out = adb_shell("dumpsys package %s | grep userId" % pkg)
    m = re.search(r"userId=(\d+)", out)
    return int(m.group(1)) if m else None


def uid_map():
    """uid -> [包名]，一个 uid 可能挂多个包（共享 uid）"""
    out = adb_shell("pm list packages -U")
    mp = {}
    for line in out.splitlines():
        m = re.match(r"package:(\S+)\s+uid:(\d+)", line.strip())
        if m:
            mp.setdefault(int(m.group(2)), []).append(m.group(1))
    return mp


# ---------------- 规则 ----------------
def rule_spec(uid, proto, dport=None):
    """dport=None 表示该 App 的所有端口（只用于清理早期版本留下的宽规则）。"""
    base = "-p %s -m owner --uid-owner %d" % (proto, uid)
    if dport:
        base += " -m %s --dport %d" % (proto, dport)
    else:
        base += " ! -d 127.0.0.0/8"
    return base + " -j REDIRECT --to-ports %d" % PORT


def add_one(uid, proto, dport):
    spec = rule_spec(uid, proto, dport)
    # -C 先查，有就不重复加
    out = root("iptables -t nat -C OUTPUT %s 2>/dev/null || "
               "iptables -t nat -A OUTPUT %s; echo RC=$?" % (spec, spec))
    return "RC=0" in out


def del_one(uid, proto, dport):
    spec = rule_spec(uid, proto, dport)
    # 循环删，直到 -D 失败（可能有多条重复）
    root("i=0; while iptables -t nat -D OUTPUT %s 2>/dev/null; do "
         "i=$((i+1)); [ $i -ge 20 ] && break; done" % spec)


def list_rules():
    out = root("iptables -t nat -L OUTPUT -n -v")
    rows = []
    for line in out.splitlines():
        m = re.search(r"^\s*(\d+)\s+(\d+)\s+REDIRECT\s+(\w+)", line)
        if not m:
            continue
        uid_m = re.search(r"UID match (\d+)", line)
        if not uid_m:
            continue
        dpt_m = re.search(r"dpt:(\d+)", line)
        rows.append({
            "pkts": int(m.group(1)),
            "bytes": int(m.group(2)),
            "proto": m.group(3),
            "uid": int(uid_m.group(1)),
            "dport": int(dpt_m.group(1)) if dpt_m else 0,   # 0 = 全端口
        })
    return rows


# ---------------- 环境修复 ----------------
def ensure_reverse():
    cur = adb_host("reverse", "--list")
    if "tcp:%d" % PORT in cur:
        return True
    out = adb_host("reverse", "tcp:%d" % PORT, "tcp:%d" % PORT)
    return "error" not in out.lower()


def ensure_localnet():
    root("echo 1 > /proc/sys/net/ipv4/conf/all/route_localnet")


# ---------------- 子命令 ----------------
def _tcp_targets(args):
    """决定要转哪些端口。默认全端口；--only-web / --ports 可收窄。"""
    if getattr(args, "ports", None):
        return [int(p) for p in str(args.ports).split(",") if p.strip()]
    if getattr(args, "only_web", False):
        return list(TCP_PORTS)
    if getattr(args, "all_ports", False):
        return [None]
    return [None] if ALL_PORTS else list(TCP_PORTS)


def cmd_add(args):
    uid = get_uid(args.pkg)
    if uid is None:
        print("[!] 没查到 %s 的 uid，确认包名和是否已安装" % args.pkg)
        return 1

    ensure_localnet()
    ok_rev = ensure_reverse()

    targets = _tcp_targets(args)
    cnt = 0
    for dport in targets:
        if add_one(uid, "tcp", dport):
            cnt += 1

    scope = ("全部 TCP 端口（除回环）" if targets == [None]
             else "端口 " + ",".join(str(d) for d in targets))
    print("[+] %s  uid=%d  已加 %d 条转发规则 -> 127.0.0.1:%d"
          % (args.pkg, uid, cnt, PORT))
    print("[i] 覆盖范围: %s" % scope)
    if not ok_rev:
        print("[!] adb reverse 没建起来，试 python proxyctl.py fix")
    print("[i] 证书假定已就绪；没装过的话跑一次 fix 或 cert on")
    print("[i] 记得 Burp 勾上 invisible proxying；App 需要重启才能在已建立的连接上生效")
    return 0


def cmd_del(args):
    uid = get_uid(args.pkg)
    if uid is None:
        print("[!] 没查到 %s 的 uid" % args.pkg)
        return 1
    # 额外清一遍全端口形式，避免早期版本留下的宽规则残留在手机里
    for dport in list(TCP_PORTS) + [None]:
        del_one(uid, "tcp", dport)
    print("[-] %s (uid=%d) 的转发规则已清除" % (args.pkg, uid))
    return 0


def cmd_clear(args):
    root("iptables -t nat -F OUTPUT")
    print("[-] nat OUTPUT 已清空（所有 App 恢复直连）")
    return 0


def cmd_fix(args):
    ensure_localnet()
    ok = ensure_reverse()
    print("[+] route_localnet=1")
    print("[+] adb reverse %s" % ("ok" if ok else "失败"))

    if getattr(args, "cert", True):
        cok = ensure_cert()
        print("[%s] 证书 %s" % ("+" if cok else "!", "就绪" if cok else "未就绪"))
    else:
        print("[i] 已跳过证书检查（--no-cert）")
    return 0 if ok else 1


def cmd_root(args):
    if args.check:
        mode = detect_root_mode(recheck=True)
        label = {"shell": "adb shell 已经是 root", "cch": ".cch 提权包装"}.get(mode, "未取得 root")
        print("[i] 当前提权方式: %s" % label)
        return 0 if mode else 1

    mode = setup_root()
    names = {"already": "本来就是 root", "adb_root": "adb root",
             "su": "su + resetprop 四条命令", "cch": ".cch 兜底"}
    if mode:
        print("[+] 提权就绪: %s" % names.get(mode, mode))
        ident = adb_shell("id").split("context=")[0].strip()
        print("[i] adb shell id: %s" % ident)
        return 0
    print("[!] 提权失败：adb root 不支持、没有 su，.cch 也不可用")
    return 1


def cert_files_local():
    """项目 certs/ 目录下的证书文件"""
    if not os.path.isdir(CERT_DIR):
        return []
    out = []
    for f in sorted(os.listdir(CERT_DIR)):
        if f.lower().endswith((".der", ".pem", ".crt", ".cer", ".0")):
            out.append(os.path.join(CERT_DIR, f))
    return out


# ---------------- 从 Burp 自动取证书 ----------------
def port_alive(host="127.0.0.1", port=PORT, timeout=1.5):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def fetch_burp_cert(host="127.0.0.1", port=PORT, dst_dir=None):
    """
    从 Burp 的 Proxy Listener 拉 CA 证书。

    两个来源都试：
      1) http://host:port/cert   —— Burp 内置的证书下载端点，返回 DER
      2) 直接对 host:port 发一个 TLS 握手，抓它的自签证书 ——
         监听器没开「cert 端点」时走这条，只要 CA 已经从 Burp 导出过就能拿到

    返回保存下来的文件路径，失败抛异常。
    """
    dst_dir = dst_dir or CERT_DIR
    os.makedirs(dst_dir, exist_ok=True)
    raw = None

    # 1) /cert 端点
    try:
        url = "http://%s:%d/cert" % (host, port)
        with urllib.request.urlopen(url, timeout=6) as r:
            data = r.read()
        if data and len(data) > 100:
            raw = data
    except Exception:
        raw = None

    # 2) 握手取证书
    if raw is None:
        try:
            import ssl
            ctx = ssl._create_unverified_context()
            with socket.create_connection((host, port), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    der = ssock.getpeercert(binary_form=True)
            if der:
                raw = der
        except Exception as e:
            raise RuntimeError(
                "连不上 Burp 的 %s:%d —— 先确认 Burp 正在运行、"
                "Proxy Listener 已开启（%s）" % (host, port, e))

    if not raw:
        raise RuntimeError("没有取到证书内容")

    # 统一转成 PEM 落盘，方便 openssl 处理
    path = os.path.join(dst_dir, "_burp_download.der")
    with open(path, "wb") as f:
        f.write(raw)

    pem = os.path.join(dst_dir, "_burp_download.pem")
    if _der_to_pem(path, pem):
        try:
            os.remove(path)
        except OSError:
            pass
        return pem
    return path


def _der_to_pem(src, dst):
    """openssl 把 DER 转 PEM；失败返回 False"""
    for inform in ("DER", "PEM"):
        try:
            r = subprocess.run(
                ["openssl", "x509", "-inform", inform, "-in", src,
                 "-out", dst, "-outform", "PEM"],
                capture_output=True, timeout=20)
            if r.returncode == 0 and os.path.exists(dst) and os.path.getsize(dst) > 100:
                return True
        except Exception:
            continue
    return False


def cert_fingerprint(path):
    """算证书指纹，用于判断「手机上已经装的是不是同一张」"""
    for inform in ("PEM", "DER"):
        try:
            r = subprocess.run(
                ["openssl", "x509", "-inform", inform, "-in", path,
                 "-noout", "-fingerprint", "-sha256"],
                capture_output=True, timeout=20)
            out = r.stdout.decode("utf-8", "replace").strip()
            m = re.search(r"=([0-9A-F:]{20,})", out)
            if m:
                return m.group(1).replace(":", "").lower()
        except Exception:
            continue
    # 没有 openssl 时退化成整文件摘要（只对同一编码格式有效）
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return None


def _cert_installed(uid_name):
    """手机上自定义证书目录里是否已经有这个 hash 名字的文件"""
    out = root("ls %s 2>/dev/null" % CACERT_SRC).split()
    return uid_name in out


def ensure_cert_smart(force=False, host="127.0.0.1", port=PORT):
    """
    一键装证书：
      1. 已挂载且源里有证书 —— 直接返回
      2. 项目 certs/ 为空 —— 从 Burp 下载
      3. 算出 <subject_hash_old>.0 名字，推到手机
      4. 以系统原有证书为底包挂载（原有证书一张不丢）

    返回 (ok, 说明)
    """
    if not force:
        ok, why = cert_present()
        if ok:
            return True, why

    # 先确认有可用设备，否则后面的 push / mount 全是白跑
    if not _adb_available():
        return False, ("电脑上没找到可用的 adb —— 装 Android Platform Tools，"
                       "或设置环境变量 ADB 指向 adb.exe")
    ready = [d for d in list_devices() if d["state"] == "device"]
    if not ready:
        return False, "没有已授权的设备，先插线并在手机上允许 USB 调试"

    if not port_alive(host, port):
        return False, ("Burp 没有在 %s:%d 监听 —— 先在 Burp 里 "
                       "Proxy -> Proxy settings -> 添加 127.0.0.1:%d 监听器"
                       % (host, port, port))

    # 1) 本地有没有可用证书，没有就去 Burp 拿
    files = cert_files_local()
    downloaded = False
    if not files:
        print("[*] 本地 certs/ 为空，正在从 Burp 下载证书…")
        try:
            p = fetch_burp_cert(host, port)
            print("[+] 已下载: %s" % os.path.basename(p))
            downloaded = True
            files = cert_files_local()
        except Exception as e:
            return False, "下载证书失败：%s" % e

    if not files:
        return False, "没拿到任何证书文件"

    # 2) 算 hash 名字，检查手机是否已装
    target = None
    for f in files:
        name = _cert_hash_name(f)
        if name:
            target = (f, name)
            break
    if not target:
        return False, ("算不出 subject_hash_old —— 检查电脑上有没有 openssl "
                       "（命令行执行 openssl version 看）")

    fpath, hashname = target
    fp = cert_fingerprint(fpath)
    already = _cert_installed(hashname)

    if already and not force:
        print("[i] 手机上已有 %s，跳过重复导入" % hashname)
    else:
        print("[*] 证书指纹 %s" % (fp[:16] + "…" if fp else "未知"))
        print("[*] Android 要求的文件名: %s" % hashname)

    # 3) 挂载（ensure_cert 内部会以系统目录为底包，原有证书全部保留）
    ok = ensure_cert(force=True)
    if not ok:
        return False, "挂载失败，跑 python proxyctl.py doctor 看原因"

    if downloaded:
        return True, "已从 Burp 下载证书并挂载（%s）" % hashname
    if already:
        return True, "证书已在位（%s），挂载完成" % hashname
    return True, "证书已导入并挂载（%s）" % hashname



def _cert_hash_name(path):
    """算出 Android 认的 <subject_hash_old>.0 文件名；已经是这个名字就直接用"""
    base = os.path.basename(path)
    if re.match(r"^[0-9a-f]{8}\.0$", base):
        return base
    for inform in ("DER", "PEM"):
        try:
            r = subprocess.run(
                ["openssl", "x509", "-inform", inform, "-in", path,
                 "-noout", "-subject_hash_old"],
                capture_output=True, timeout=20)
            h = r.stdout.decode("utf-8", "replace").strip()
            if re.match(r"^[0-9a-f]{8}$", h):
                return h + ".0"
        except Exception:
            continue
    return None


def push_local_certs():
    """把项目 certs/ 里的证书推到手机的自定义证书目录，按 hash 命名 + 打 SELinux 标签"""
    files = cert_files_local()
    if not files:
        return 0
    root("mkdir -p %s" % CACERT_SRC)
    n = 0
    for f in files:
        name = _cert_hash_name(f)
        if not name:
            print("[!] %s 算不出 hash，跳过（装个 openssl 或者直接放 <hash>.0）"
                  % os.path.basename(f))
            continue
        dst = "%s/%s" % (CACERT_SRC, name)
        tmp = "/data/local/tmp/_ca_%s" % name
        # adb push 是以 shell 身份写的，写不进 /data/adb，所以先落 /data/local/tmp 再 root 拷过去
        adb_host("push", f, tmp)
        got = root("ls %s 2>/dev/null | wc -l" % tmp).strip()
        if got != "1":
            print("[!] %s 推送失败，跳过" % os.path.basename(f))
            continue
        root("cp -f %s %s; chmod 644 %s; chown root:root %s; "
             "chcon u:object_r:system_file:s0 %s 2>/dev/null"
             % (tmp, dst, dst, dst, dst))
        root("rm -f %s" % tmp)
        n += 1
    return n


def ca_src():
    """挑一个可用的自定义证书源目录。
    /data/adb/cacerts 是 Magisk 时代的约定；这台机器没有 Magisk，
    实际的证书堆在 /data/local/tmp/sysca 里，所以按文件数取多的那个。"""
    best, best_n = CACERT_SRC, -1
    for d in (CACERT_SRC, CACERT_ALT):
        n = root("ls %s 2>/dev/null | wc -l" % d).strip()
        n = int(n) if n.isdigit() else 0
        if n > best_n:
            best, best_n = d, n
    return best, max(best_n, 0)


def _cert_state():
    mnt = "cacerts" in root("grep cacerts /proc/mounts 2>/dev/null")
    sdir, s = ca_src()
    d = root("ls %s 2>/dev/null | wc -l" % CACERT_DST).strip()
    auto = root("ls %s 2>/dev/null" % CACERT_BOOT).strip()
    return (mnt,
            s,
            int(d) if d.isdigit() else 0,
            "99-cacerts" in auto)


def cert_present():
    """系统里是否已经有自定义 CA。不同环境装证书的方式不一样：
    Magisk 模块、手工塞、bind mount、或者压根不需要。
    判断依据是「自定义源里的文件是否都出现在系统目录」，不写死具体 hash。"""
    if "cacerts" in root("grep cacerts /proc/mounts 2>/dev/null"):
        return True, "已挂载"
    sdir, _ = ca_src()
    src = set(root("ls %s 2>/dev/null" % sdir).split())
    if src:
        dst = set(root("ls %s 2>/dev/null" % CACERT_DST).split())
        if src.issubset(dst):
            return True, "证书已在系统目录（非挂载方式）"
    return False, ""


def app_target_sdk(pkg):
    """targetSdk < 24 的 App 认用户证书，不一定需要系统证书"""
    out = adb_shell("dumpsys package %s | grep -m1 targetSdk" % pkg)
    m = re.search(r"targetSdk=(\d+)", out)
    return int(m.group(1)) if m else None


def ensure_cert(force=False):
    """确保证书可用，返回是否成功。force=True 时不管现状直接挂"""
    if not force:
        ok, why = cert_present()
        if ok:
            return True
    mnt, src, dst, _ = _cert_state()
    if mnt:
        return True

    # 1) 准备底包：系统 CA 的完整副本（没有就更一份）
    n = root("ls %s 2>/dev/null | wc -l" % CACERT_SRC).strip()
    n = int(n) if n.isdigit() else 0
    if n == 0:
        root("mkdir -p %s && cp -a %s/. %s/" % (CACERT_SRC, CACERT_DST, CACERT_SRC))

    # 2) 把项目 certs/ 里的证书推上去（有就推，重复推也没关系）
    added = push_local_certs()

    # 3) 目录整体的权限与标签
    root("chmod 755 %s; chown -R root:root %s; "
         "chcon -R u:object_r:system_file:s0 %s 2>/dev/null"
         % (CACERT_SRC, CACERT_SRC, CACERT_SRC))

    # 4) 挂进系统目录
    root("mount --bind %s %s 2>/dev/null" % (CACERT_SRC, CACERT_DST))
    mnt, _, _, _ = _cert_state()
    if added:
        print("[i] 从项目 certs/ 推了 %d 个证书" % added)
    return mnt


def cmd_cert(args):
    act = getattr(args, "action", None) or "status"
    mnt, src, dst, auto = _cert_state()

    if act == "install":
        # 一键安装：没证书就从 Burp 下，有就复用，最后挂进去
        ok, why = ensure_cert_smart(force=getattr(args, "force", False))
        print(("[+] " if ok else "[!] ") + why)
        if not ok:
            return 1
        mnt2, src2, dst2, _ = _cert_state()
        print("挂载状态 : %s" % ("已挂载" if mnt2 else "未挂载"))
        print("自定义源 : %s  (%d 个)" % (ca_src()[0], src2))
        print("系统目录 : %s  (%d 个)" % (CACERT_DST, dst2))
        print("[i] 原有系统证书已保留（以系统目录为底包整体挂载）")
        print("[i] 重启手机后会自动失效，需要重新执行一次，或先跑 cert auto")
        return 0

    if act == "status":
        ok, why = cert_present()
        print("证书状态 : %s" % (why if ok else "未安装"))
        print("挂载状态 : %s" % ("已挂载" if mnt else "未挂载"))
        print("自定义源 : %s  (%d 个)" % (ca_src()[0], src))
        print("系统目录 : %s  (%d 个)" % (CACERT_DST, dst))
        print("开机自启 : %s" % ("已配置" if auto else "未配置"))
        # Android 只认 <subject_hash_old>.0，名字不对等于没装
        bad = root("ls %s 2>/dev/null | grep -vE '^[0-9a-f]{8}\\.0$' | wc -l"
                   % ca_src()[0]).strip()
        if bad.isdigit() and int(bad) > 0:
            print("[!] 有 %s 个文件名不符合 <8位hash>.0，系统不会加载" % bad)
            print("    用 cert fix 自动改名（需要电脑上有 openssl）")
        return 0

    if act == "on":
        if mnt:
            print("[i] 已经挂着了，不用重复挂")
            return 0
        before = dst
        if not ensure_cert():
            print("[!] 挂载失败，检查 SELinux 或 /data/adb/cacerts")
            return 1
        _, _, dst2, _ = _cert_state()
        print("[+] 挂载成功：%s 现在 %d 个（原来 %d）" % (CACERT_DST, dst2, before))
        return 0

    if act == "off":
        out = root("umount %s 2>&1; echo RC=$?" % CACERT_DST)
        print("[-] 已卸载" if "RC=0" in out else "[!] 卸载失败: %s" % out)
        return 0

    if act == "fix":
        csdir = ca_src()[0]
        out = root("ls %s 2>/dev/null" % csdir)
        bad = [f for f in out.split() if not re.match(r"^[0-9a-f]{8}\.0$", f)]
        if not bad:
            print("[+] 文件名都规范，无需处理")
            return 0
        tmpdir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tmp")
        os.makedirs(tmpdir, exist_ok=True)
        local = os.path.join(tmpdir, "_cert_tmp.cer")
        for f in bad:
            root("cp %s/%s /sdcard/Download/_cert_tmp.cer 2>/dev/null" % (csdir, f))
            adb_host("pull", "/sdcard/Download/_cert_tmp.cer", local)
            h = ""
            for inform in ("PEM", "DER"):
                try:
                    r = subprocess.run(
                        ["openssl", "x509", "-inform", inform, "-in", local,
                         "-noout", "-subject_hash_old"],
                        capture_output=True, timeout=20)
                    cand = r.stdout.decode("utf-8", "replace").strip()
                    if re.match(r"^[0-9a-f]{8}$", cand):
                        h = cand
                        break
                except Exception:
                    continue
            if not h:
                print("[!] %s 解析不出 hash，跳过" % f)
                continue
            newn = h + ".0"
            root("cp %s/%s %s/%s; chmod 644 %s/%s; "
                 "chcon u:object_r:system_security_cacerts_file:s0 %s/%s 2>/dev/null; "
                 "rm -f %s/%s"
                 % (csdir, f, csdir, newn, csdir, newn,
                    csdir, newn, csdir, f))
            print("[+] %s -> %s" % (f, newn))
        print("[i] 已挂载的话立即生效，否则跑一次 cert on")
        return 0

    if act == "auto":
        if getattr(args, "off", False):
            root("rm -f %s" % CACERT_BOOT)
            print("[-] 已取消开机自启")
            return 0
        script = (
            "#!/system/bin/sh\n"
            "# proxyctl 生成：开机把带 Burp CA 的证书目录挂进系统\n"
            "sleep 15\n"
            "mount --bind %s %s\n" % (ca_src()[0], CACERT_DST)
        )
        root("mkdir -p /data/adb/service.d")
        b64 = base64.b64encode(script.encode()).decode()
        root("echo '%s' | base64 -d > %s; chmod 755 %s" % (b64, CACERT_BOOT, CACERT_BOOT))
        print("[+] 开机自启已写入: %s" % CACERT_BOOT)
        print("    重启后约 15 秒生效，用 cert status 确认")
        return 0

    print("[!] 未知动作")
    return 1


def cmd_dev(args):
    act = getattr(args, "action", "list") or "list"

    if act == "list":
        devs = list_devices()
        if not devs:
            print("[!] 没有已连接的设备")
            return 1
        print("%-26s %-14s %-22s %s" % ("序列号", "状态", "型号", "当前目标"))
        for d in devs:
            mark = "←" if (TARGET_SERIAL and d["serial"] == TARGET_SERIAL) else ""
            print("%-26s %-14s %-22s %s"
                  % (d["serial"], d["state"], d["model"] or "-", mark))
        if not TARGET_SERIAL:
            ready = [d for d in devs if d["state"] == "device"]
            if len(ready) == 1:
                print("\n[i] 只有一台在线，会自动使用 %s" % ready[0]["serial"])
            elif len(ready) > 1:
                print("\n[!] 有多台在线，请指定：python proxyctl.py dev use <序列号>")
        return 0

    if act == "use":
        serial = getattr(args, "serial", None)
        if not serial:
            print("[!] 用法：python proxyctl.py dev use <序列号>")
            print("    先用 dev list 看有哪些")
            return 1
        devs = list_devices()
        hit = [d for d in devs if d["serial"] == serial]
        if not hit:
            print("[!] 没有找到序列号为 %s 的设备" % serial)
            print("    当前在线：%s" % (", ".join(d["serial"] for d in devs) or "无"))
            return 1
        if hit[0]["state"] != "device":
            print("[!] %s 当前状态是 %s，不能操作" % (serial, hit[0]["state"]))
            return 1
        set_target(serial)
        print("[+] 已切换到 %s (%s)" % (serial, hit[0]["model"] or "未知型号"))
        return 0
    return 1


def cmd_doctor(args):
    """逐层排查：设备 -> 提权 -> iptables -> nat 表 -> 环境"""
    print("=== 1. 设备 ===")
    devs = list_devices()
    if not devs:
        print("[!] 没有可用设备，先插线、开 USB 调试")
        return 1
    for d in devs:
        mark = " <- 当前目标" if (TARGET_SERIAL and d["serial"] == TARGET_SERIAL) else ""
        print("  %-24s %-14s %s%s" % (d["serial"], d["state"], d["model"], mark))
    ready = [d for d in devs if d["state"] == "device"]
    if not ready:
        print("[!] 设备未授权，看手机屏幕点「允许 USB 调试」")
        return 1
    if len(ready) > 1 and not TARGET_SERIAL:
        print("[!] 有多台设备在线，请先选择：python proxyctl.py dev use <serial>")
        return 1

    print("\n=== 2. 系统 ===")
    for k in ("ro.product.model", "ro.build.version.release",
              "ro.build.type", "ro.debuggable", "ro.secure"):
        print("  %-24s %s" % (k, adb_shell("getprop %s" % k)))

    print("\n=== 3. 提权 ===")
    print("  adb shell id : %s" % adb_shell("id"))
    print("  su           : %s" % (adb_shell("which su") or "(无)"))
    print("  .cch         : %s" % (adb_shell("ls /data/local/tmp/.cch 2>&1") or "(无)"))
    mode = detect_root_mode(recheck=True)
    print("  可用方式     : %s" % (mode or "(无)"))
    if not mode:
        print("\n[!] 没有任何提权手段，iptables 用不了。")
        print("    iptables 要写内核 netfilter 表，必须 root，这是硬前提。")
        print("    没 root 的机器上这套工具跑不起来，不是脚本的问题。")
        return 1

    print("\n=== 4. iptables ===")
    print("  路径    : %s" % (adb_shell("which iptables") or "(无)"))
    print("  nat 表  : %s" % root("iptables -t nat -L OUTPUT -n 2>&1 | head -2").replace("\n", " | "))
    test = root("iptables -t nat -A OUTPUT -p tcp -m owner --uid-owner 1000 "
                "-m tcp --dport 59999 -j REDIRECT --to-ports %d 2>&1; echo RC=$?" % PORT)
    print("  试加规则: %s" % test.replace("\n", " "))
    root("iptables -t nat -D OUTPUT -p tcp -m owner --uid-owner 1000 "
         "-m tcp --dport 59999 -j REDIRECT --to-ports %d 2>/dev/null" % PORT)

    print("\n=== 5. 环境 ===")
    print("  route_localnet: %s" % root("cat /proc/sys/net/ipv4/conf/all/route_localnet"))
    print("  adb reverse   : %s" % (adb_host("reverse", "--list").replace("\n", " ") or "(空)"))

    if "RC=0" not in test:
        print("\n[!] 规则加不进去，常见原因：")
        print("    · 内核没编 NAT（CONFIG_IP_NF_NAT），部分精简 ROM 会砍掉")
        print("    · iptables 是裁过的版本，不支持 -m owner")
        print("    · 已有冲突规则，先跑一次 clear 再试")
        return 1
    print("\n[+] 全链路正常")
    return 0


def cmd_list(args):
    rows = list_rules()
    rev = adb_host("reverse", "--list")
    amap = uid_map()

    print("Burp 监听      127.0.0.1:%d" % PORT)
    print("adb reverse    %s" % (rev.replace("\n", " ") or "(空)"))
    print("route_localnet %s" % root("cat /proc/sys/net/ipv4/conf/all/route_localnet"))
    mode = detect_root_mode()
    print("提权方式       %s" % {"shell": "adb shell 已是 root",
                                 "cch": ".cch 提权包装"}.get(mode, "未取得 root"))
    print()

    if not rows:
        print("(当前没有任何转发规则)")
        return 0

    print("%-6s %-34s %-5s %-6s %10s %12s" %
          ("UID", "包名", "协议", "端口", "包数", "字节"))
    print("-" * 82)
    for r in sorted(rows, key=lambda x: (x["uid"], x["proto"], x["dport"])):
        pkgs = ",".join(amap.get(r["uid"], [])) or "?"
        print("%-6d %-34s %-5s %-7s %10d %12d" %
              (r["uid"], pkgs[:34], r["proto"],
               r["dport"] if r["dport"] else "全部", r["pkts"], r["bytes"]))
    print()
    total = sum(r["pkts"] for r in rows)
    if total == 0:
        print("[i] 计数全是 0 —— 规则刚加，或者 App 还没发起新连接（重启 App 试试）")
    return 0


def main():
    ap = argparse.ArgumentParser(
        description="按包名管理透明代理（配合 Burp invisible proxying）")
    sub = ap.add_subparsers(dest="cmd")

    p_add = sub.add_parser("add", help="让指定 App 走 Burp")
    p_add.add_argument("pkg")
    p_add.add_argument("--all", dest="all_ports", action="store_true",
                       help="（默认就是）该 App 所有 TCP 端口都转发，排除回环")
    p_add.add_argument("--only-web", dest="only_web", action="store_true",
                       help="只转 80 / 443，不管其他端口")
    p_add.add_argument("--ports", help="只转指定端口，逗号分隔，如 80,8443,9000")
    p_add.set_defaults(func=cmd_add)

    p_del = sub.add_parser("del", help="撤掉指定 App 的转发")
    p_del.add_argument("pkg")
    p_del.set_defaults(func=cmd_del)

    p_clear = sub.add_parser("clear", help="清空所有转发规则")
    p_clear.set_defaults(func=cmd_clear)

    p_fix = sub.add_parser("fix", help="修复 adb reverse / route_localnet")
    p_fix.add_argument("--no-cert", dest="cert", action="store_false",
                       help="跳过证书检查（已经装过证书的环境用）")
    p_fix.set_defaults(func=cmd_fix)

    p_root = sub.add_parser("root", help="获取 root（adb root / su + resetprop）")
    p_root.add_argument("--check", action="store_true", help="只检查当前提权方式")
    p_root.set_defaults(func=cmd_root)

    p_doc = sub.add_parser("doctor", help="诊断：定位 iptables 加不上的原因")
    p_doc.set_defaults(func=cmd_doctor)

    p_cert = sub.add_parser("cert", help="系统证书挂载（让 App 认 Burp CA）")
    p_cert.add_argument("action", nargs="?", default="status",
                        choices=["status", "on", "off", "auto", "fix", "install"])
    p_cert.add_argument("--off", action="store_true", help="配合 auto：取消开机自启")
    p_cert.add_argument("--force", action="store_true",
                        help="配合 install：就算已装过也重新导一遍")
    p_cert.set_defaults(func=cmd_cert)

    p_dev = sub.add_parser("dev", help="多设备时选择要操作哪一台")
    p_dev.add_argument("action", nargs="?", default="list",
                       choices=["list", "use"])
    p_dev.add_argument("serial", nargs="?", default=None,
                       help="配合 use：设备序列号（dev list 里能看到）")
    p_dev.set_defaults(func=cmd_dev)

    p_list = sub.add_parser("list", help="查看当前谁在走代理")
    p_list.set_defaults(func=cmd_list)

    args = ap.parse_args()
    if not getattr(args, "func", None):
        cmd_list(args)
        ap.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
