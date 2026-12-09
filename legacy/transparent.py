#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
transparent.py —— 透明代理模式开关（配合 Burp invisible proxying）

为什么需要它：
  苏服办的 API 走自己的 native 网络栈，不读系统代理（实测直连
  124.236.19.250:443 等）。要抓只能在内核层把 443 强制转到本地 8080。
  系统代理保持关闭 → App 的代理检测（System.getProperty 6 个 key）
  天然看不到；iptables 在更底层劫持，App 无感。

前提：
  Burp 必须勾上 Proxy → Options → Proxy Listeners → Edit →
  Request handling → "Support invisible proxying"

用法：
  python transparent.py on      # 开启透明重定向
  python transparent.py off     # 关闭
  python transparent.py status  # 查看规则
"""
import subprocess
import sys

ADB = r"D:\工具\ADB\platform-tools_r34.0.4-windows\platform-tools\adb.exe"
PKG = "com.hanweb.android.jszwfw.activity"
PORT = 8080


def adb(cmd, timeout=60):
    """单参数传给 adb shell，设备端 sh 负责解析管道等"""
    p = subprocess.run([ADB, "shell", cmd],
                       capture_output=True, timeout=timeout)
    return (p.stdout + p.stderr).decode("utf-8", "replace")


def root(cmd, timeout=60):
    """root 执行：整个 '.cch sh -c "..."' 作为单个参数传，避免被拆开"""
    p = subprocess.run([ADB, "shell", "/data/local/tmp/.cch sh -c \"%s\"" % cmd],
                       capture_output=True, timeout=timeout)
    return (p.stdout + p.stderr).decode("utf-8", "replace")


def get_uid():
    out = adb("dumpsys package %s" % PKG)
    for line in out.splitlines():
        if "userId=" in line:
            return line.split("userId=")[1].split()[0]
    return None


def rule_args(uid):
    return [
        ("80", "-p tcp -m owner --uid-owner %s --dport 80" % uid),
        ("443", "-p tcp -m owner --uid-owner %s --dport 443" % uid),
    ]


def on():
    uid = get_uid()
    if not uid:
        print("[FATAL] 拿不到 App uid")
        return
    print("[INFO] App uid = %s" % uid)
    for port, spec in rule_args(uid):
        root("iptables -t nat -D OUTPUT %s -j REDIRECT --to-ports %d 2>/dev/null"
             % (spec, PORT))
        root("iptables -t nat -I OUTPUT 1 %s -j REDIRECT --to-ports %d"
             % (spec, PORT))
    print("[OK] 透明重定向已开（uid %s 的 80/443 -> 127.0.0.1:%d）"
          % (uid, PORT))
    status()


def off():
    uid = get_uid()
    if not uid:
        return
    for port, spec in rule_args(uid):
        root("iptables -t nat -D OUTPUT %s -j REDIRECT --to-ports %d 2>/dev/null"
             % (spec, PORT))
    print("[OK] 透明重定向已清")


def status():
    out = root("iptables -t nat -S OUTPUT | head -8")
    print("[STATUS] nat OUTPUT:")
    for line in out.strip().splitlines():
        print("        " + line)
    out = adb("settings get global http_proxy")
    print("[STATUS] 系统代理: %s" % out.strip())
    out = root("cat /proc/sys/net/ipv4/conf/all/route_localnet")
    print("[STATUS] route_localnet: %s" % out.strip())
    out = root("ss -tlnp 2>/dev/null | grep 8080")
    print("[STATUS] 手机侧 8080 监听: %s" % (out.strip() or "(无, 需 adb reverse)"))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "status"
    {"on": on, "off": off, "status": status}.get(mode, status)()
