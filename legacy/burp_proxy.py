#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
burp_proxy.py —— 苏服办抓包环境一键搭建（adb reverse 方案）

为什么用 adb reverse 而不是同 Wi-Fi：
  - 不受 Windows 防火墙入站限制（无需管理员权限）
  - 不受 Wi-Fi 隔离 / 网段影响
  - 手机侧代理地址固定 127.0.0.1:8080，换网络不用改

流程：
  1. 检查 Burp 是否在 127.0.0.1:8080 监听
  2. 从 http://127.0.0.1:8080/cert 下载 Burp CA (DER)
  3. 转 PEM + 按安卓规矩命名 <subject_hash_old>.0，调 cert_setup.sh 装进系统证书
  4. adb reverse tcp:8080 tcp:8080
  5. 设置手机全局代理 127.0.0.1:8080
  6. 重启苏服办（证书是进程启动时加载的）
  7. 验证：手机侧访问 https 测试站，看 Burp 有没有收到

用法：
  python burp_proxy.py           # 全流程搭建
  python burp_proxy.py --off     # 关闭代理、清理 reverse
  python burp_proxy.py --check   # 只查状态
"""
import os
import re
import socket
import subprocess
import sys
import time

ADB = r"D:\工具\ADB\platform-tools_r34.0.4-windows\platform-tools\adb.exe"
PKG = "com.hanweb.android.jszwfw.activity"
HERE = os.path.dirname(os.path.abspath(__file__))
CERTS = os.path.join(HERE, "certs")
PORT = 8080


def log(tag, msg):
    print("[%-6s] %s" % (tag, msg), flush=True)


def sh(cmd, timeout=60):
    """跑本地命令，返回 (rc, out)"""
    p = subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout)
    out = (p.stdout + p.stderr).decode("utf-8", "replace")
    return p.returncode, out


def adb(args, timeout=60):
    return sh('"%s" %s' % (ADB, args), timeout)


def adb_root(cmd, timeout=90):
    """以 root 执行设备端命令（.cch 是 su 包装）"""
    return adb('/data/local/tmp/.cch sh -c %s' % shellquote(cmd), timeout)


def shellquote(s):
    return "'" + s.replace("'", "'\\''") + "'"


def port_open(host, port):
    s = socket.socket()
    s.settimeout(1.5)
    try:
        s.connect((host, port))
        return True
    except Exception:
        return False
    finally:
        s.close()


def find_burp():
    """找 Burp 进程，用于诊断"""
    rc, out = sh('tasklist /FI "IMAGENAME eq java.exe" /FO CSV /NH')
    if "java" in out.lower():
        return out.strip().splitlines()[0] if out.strip() else "java.exe"
    return None


def download_ca():
    """从 Burp 下载 CA 证书（DER）。Burp 默认在 /cert 提供"""
    der = os.path.join(CERTS, "burp_ca.der")
    urls = [
        "http://127.0.0.1:%d/cert" % PORT,
        "http://localhost:%d/cert" % PORT,
    ]
    for u in urls:
        rc, out = sh('curl -s -m 8 -o "%s" "%s"' % (der, u))
        if rc == 0 and os.path.exists(der) and os.path.getsize(der) > 200:
            log("CA", "已下载 %s (%d 字节)" % (u, os.path.getsize(der)))
            return der
    # 兜底：从 TLS 握手直接抓服务端证书
    log("CA", "GET /cert 失败，改用 TLS 握手抓证书")
    pem = os.path.join(CERTS, "burp_ca_from_tls.pem")
    rc, out = sh('echo | openssl s_client -connect 127.0.0.1:%d -showcerts 2>/dev/null '
                 '| openssl x509 -outform PEM -out "%s"' % (PORT, pem))
    if rc == 0 and os.path.exists(pem) and os.path.getsize(pem) > 200:
        log("CA", "TLS 抓取成功")
        return pem
    return None


def install_cert(cert_path):
    """调用现有 install_cert.sh 装进系统证书"""
    script = os.path.join(CERTS, "install_cert.sh")
    if not os.path.exists(script):
        log("CERT", "FATAL: 找不到 %s" % script)
        return False
    rc, out = sh('bash "%s" "%s"' % (script, cert_path), timeout=180)
    for line in out.strip().splitlines():
        print("        " + line)
    return rc == 0


def setup_reverse():
    adb("reverse --remove-all")
    rc, out = adb("reverse tcp:%d tcp:%d" % (PORT, PORT))
    rc2, lst = adb("reverse --list")
    ok = ("tcp:%d" % PORT) in lst
    log("REVERSE", "adb reverse %s" % ("OK" if ok else "FAIL: " + lst.strip()))
    return ok


def set_proxy(host="127.0.0.1", port=PORT):
    adb_root("settings put global http_proxy %s:%d" % (host, port))
    rc, out = adb("shell settings get global http_proxy")
    val = out.strip()
    log("PROXY", "手机全局代理 = %s" % val)
    return val == "%s:%d" % (host, port)


def clear_proxy():
    adb_root("settings put global http_proxy :0")
    adb_root("settings delete global http_proxy")
    rc, out = adb("shell settings get global http_proxy")
    log("PROXY", "已清除 (当前值: %s)" % out.strip())


def restart_app():
    adb("shell am force-stop %s" % PKG)
    time.sleep(1.5)
    adb('shell monkey -p %s -c android.intent.category.LAUNCHER 1' % PKG)
    time.sleep(6)
    rc, out = adb("shell ps -A -o PID,NAME | grep hanweb")
    pid = out.strip().split()[0] if out.strip() else "?"
    log("APP", "苏服办已启动 pid=%s" % pid)
    return pid


def verify():
    """手机侧访问一个 https 站点，看能不能走通代理"""
    log("VERIFY", "手机侧测试 HTTPS（走代理）")
    # toybox 没有 curl 时用 wget 兜底
    for cmd in [
        "curl -s -m 10 -o /dev/null -w '%%{http_code}' https://example.com",
        "wget -q -O /dev/null --timeout=10 https://example.com && echo 200",
    ]:
        rc, out = adb("shell " + shellquote(cmd), timeout=30)
        code = out.strip().splitlines()[-1] if out.strip() else ""
        if code in ("200", "301", "302"):
            log("VERIFY", "OK https://example.com -> %s" % code)
            return True
    log("VERIFY", "手机侧无 curl/wget 或请求失败，改用 App 侧观察")
    return False


def status():
    log("STATUS", "8080 监听: %s" % ("是" if port_open("127.0.0.1", PORT) else "否"))
    rc, out = adb("reverse --list")
    log("STATUS", "reverse: %s" % (out.strip() or "(空)"))
    rc, out = adb("shell settings get global http_proxy")
    log("STATUS", "手机代理: %s" % out.strip())
    rc, out = adb_root("grep -c cacerts /proc/mounts")
    log("STATUS", "证书 bind mount: %s 条" % out.strip())
    rc, out = adb_root("ls /system/etc/security/cacerts | wc -l")
    log("STATUS", "系统证书数量: %s" % out.strip())


def main():
    if "--off" in sys.argv:
        clear_proxy()
        adb("reverse --remove-all")
        log("OFF", "代理与 reverse 已清理")
        return
    if "--check" in sys.argv:
        status()
        return

    print("=" * 62)
    print(" 苏服办抓包环境搭建（adb reverse + Burp）")
    print("=" * 62)

    # 0. 前置检查
    rc, out = adb("devices")
    if "device" not in out:
        log("FATAL", "手机未连接")
        return
    log("DEV", "手机在线")

    if not port_open("127.0.0.1", PORT):
        log("FATAL", "Burp 未在 127.0.0.1:%d 监听" % PORT)
        log("HINT", "请在 Burp: Proxy -> Options -> Proxy Listeners 添加 127.0.0.1:8080")
        return
    log("DEV", "Burp 已在 127.0.0.1:%d 监听" % PORT)

    # 1. 下载 CA
    cert = download_ca()
    if not cert:
        log("FATAL", "拿不到 Burp CA 证书")
        log("HINT", "浏览器打开 http://127.0.0.1:%d/cert 看是否能下载" % PORT)
        return

    # 2. 装系统证书
    if not install_cert(cert):
        log("WARN", "证书安装流程有异常，继续（可能已装过）")

    # 3. reverse
    if not setup_reverse():
        return

    # 4. 代理
    set_proxy()

    # 5. 重启 App
    restart_app()

    # 6. 验证
    verify()

    print()
    log("DONE", "现在操作 App，Burp 的 HTTP history 应该开始出现请求")
    print()
    print("常见问题：")
    print("  - Burp 一片空白 + App 有网  → App 未走系统代理（需 hook ProxySelector）")
    print("  - App 报网络错误           → TLS 被 pinning 挡了（需 hook TrustManager）")
    print("  - 证书没生效               → 重启手机或用 --check 看挂载状态")
    print()
    print("关闭：python burp_proxy.py --off")


if __name__ == "__main__":
    main()
