#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
proxyui.py —— 透明代理图形界面（配合 Burp invisible proxying）

    python proxyui.py

功能：
  · 列出手机上的第三方 App，勾选后一键加代理 / 撤代理
  · 实时显示 iptables 规则和命中计数（判断流量有没有真的进来）
  · 一键清理所有代理规则
  · 修复 adb reverse / route_localnet

逻辑复用 proxyctl.py，不重复造轮子。
"""
import os
import re
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import ttk, messagebox

import proxyctl as core

PORT = core.PORT


# ---------------- 后台执行 ----------------
def run_async(root, fn, on_done=None):
    """所有 adb 调用扔后台，避免界面卡成假死"""
    def wrapper():
        try:
            result = fn()
        except Exception as exc:                      # noqa: BLE001
            result = ("__error__", str(exc))
        if on_done:
            root.after(0, lambda: on_done(result))
    t = threading.Thread(target=wrapper)
    t.setDaemon(True)
    t.start()


def list_third_party():
    """一次拿到所有第三方包 + uid，比逐个 dumpsys 快得多"""
    out = core.adb_shell("pm list packages -3 -U")
    apps = []
    for line in out.splitlines():
        m = re.match(r"package:(\S+)\s+uid:(\d+)", line.strip())
        if m:
            apps.append((m.group(1), int(m.group(2))))
    return sorted(apps)


class ProxyUI:

    def __init__(self, root):
        self.root = root
        self.root.title("透明代理控制台  ·  Burp %d" % PORT)
        self.root.geometry("1080x680")
        self.apps = []            # [(pkg, uid)]
        self.proxied = set()      # 当前在规则里的 uid

        self._build_top()
        self._build_body()
        self._build_log()

        self.refresh_all()

    # ---------- 顶部状态 ----------
    def _build_top(self):
        bar = ttk.Frame(self.root, padding=(10, 8))
        bar.pack(fill="x")

        self.lbl_dev = ttk.Label(bar, text="设备: 检查中…", width=26)
        self.lbl_dev.pack(side="left")

        self.lbl_rev = ttk.Label(bar, text="adb reverse: ?", width=30)
        self.lbl_rev.pack(side="left")

        self.lbl_net = ttk.Label(bar, text="route_localnet: ?", width=20)
        self.lbl_net.pack(side="left")

        ttk.Button(bar, text="刷新", command=self.refresh_all).pack(side="right", padx=3)
        ttk.Button(bar, text="修复环境", command=self.fix_env).pack(side="right", padx=3)

    # ---------- 主体 ----------
    def _build_body(self):
        body = ttk.Frame(self.root, padding=(10, 0))
        body.pack(fill="both", expand=True)

        # 左：应用列表
        left = ttk.LabelFrame(body, text=" 已安装应用（按住 Ctrl / Shift 多选） ", padding=6)
        left.pack(side="left", fill="both", expand=True)

        cols = ("pkg", "uid", "state")
        self.tv_apps = ttk.Treeview(left, columns=cols, show="headings", selectmode="extended")
        self.tv_apps.heading("pkg", text="包名")
        self.tv_apps.heading("uid", text="UID")
        self.tv_apps.heading("state", text="状态")
        self.tv_apps.column("pkg", width=330)
        self.tv_apps.column("uid", width=60, anchor="center")
        self.tv_apps.column("state", width=80, anchor="center")

        sb1 = ttk.Scrollbar(left, orient="vertical", command=self.tv_apps.yview)
        self.tv_apps.configure(yscrollcommand=sb1.set)
        self.tv_apps.pack(side="left", fill="both", expand=True)
        sb1.pack(side="left", fill="y")

        self.tv_apps.tag_configure("on", foreground="#0a7d28")

        # 中：按钮列
        mid = ttk.Frame(body, padding=(8, 0))
        mid.pack(side="left", fill="y")
        ttk.Label(mid, text="").pack(pady=30)
        ttk.Button(mid, text="加入代理 →", width=14,
                   command=self.add_selected).pack(pady=4)
        ttk.Button(mid, text="← 移出代理", width=14,
                   command=self.del_selected).pack(pady=4)
        ttk.Separator(mid, orient="horizontal").pack(fill="x", pady=10)
        ttk.Button(mid, text="清理全部代理", width=14,
                   command=self.clear_all).pack(pady=4)

        # 右：规则表
        right = ttk.LabelFrame(body, text=" 当前转发规则（包数 = 真实命中） ", padding=6)
        right.pack(side="left", fill="both", expand=True)

        cols2 = ("uid", "pkg", "proto", "dport", "pkts", "bytes")
        self.tv_rules = ttk.Treeview(right, columns=cols2, show="headings")
        for c, t, w, a in (("uid", "UID", 60, "center"),
                           ("pkg", "包名", 250, "w"),
                           ("proto", "协议", 55, "center"),
                           ("dport", "端口", 55, "center"),
                           ("pkts", "包数", 70, "e"),
                           ("bytes", "字节", 90, "e")):
            self.tv_rules.heading(c, text=t)
            self.tv_rules.column(c, width=w, anchor=a)

        sb2 = ttk.Scrollbar(right, orient="vertical", command=self.tv_rules.yview)
        self.tv_rules.configure(yscrollcommand=sb2.set)
        self.tv_rules.pack(side="left", fill="both", expand=True)
        sb2.pack(side="left", fill="y")

    # ---------- 日志 ----------
    def _build_log(self):
        box = ttk.LabelFrame(self.root, text=" 日志 ", padding=6)
        box.pack(fill="x", padx=10, pady=(4, 10))
        self.txt = tk.Text(box, height=6, wrap="word")
        self.txt.pack(fill="x")
        self.txt.configure(state="disabled")

    def log(self, msg):
        self.txt.configure(state="normal")
        self.txt.insert("end", msg + "\n")
        self.txt.see("end")
        self.txt.configure(state="disabled")

    # ---------- 数据刷新 ----------
    def refresh_all(self):
        run_async(self.root, self._load, self._apply)

    def _load(self):
        devs = core.adb_host("devices")
        dev_ok = "\tdevice" in devs
        apps = list_third_party() if dev_ok else []
        rules = core.list_rules() if dev_ok else []
        rev = core.adb_host("reverse", "--list") if dev_ok else ""
        net = core.root("cat /proc/sys/net/ipv4/conf/all/route_localnet") if dev_ok else "?"
        return {"dev_ok": dev_ok, "apps": apps, "rules": rules, "rev": rev, "net": net}

    def _apply(self, data):
        if isinstance(data, tuple) and data and data[0] == "__error__":
            self.log("[!] %s" % data[1])
            return
        if not data["dev_ok"]:
            self.lbl_dev.configure(text="设备: 未连接")
            self.log("[!] 没检测到设备，插上 USB 并确认 adb 授权")
            return

        self.lbl_dev.configure(text="设备: 已连接")
        self.lbl_rev.configure(text="adb reverse: %s"
                               % ("ok" if ("tcp:%d" % PORT) in data["rev"] else "缺失"))
        self.lbl_net.configure(text="route_localnet: %s" % data["net"])

        self.proxied = set(r["uid"] for r in data["rules"])

        # 应用列表
        sel = set(self.tv_apps.selection())
        self.tv_apps.delete(*self.tv_apps.get_children())
        for pkg, uid in data["apps"]:
            on = uid in self.proxied
            self.tv_apps.insert("", "end", iid=pkg,
                                values=(pkg, uid, "✓ 代理中" if on else "—"),
                                tags=("on",) if on else ())
        for iid in sel:
            if self.tv_apps.exists(iid):
                self.tv_apps.selection_add(iid)

        # 规则表
        self.tv_rules.delete(*self.tv_rules.get_children())
        amap = {}
        for pkg, uid in data["apps"]:
            amap.setdefault(uid, []).append(pkg)
        for r in sorted(data["rules"], key=lambda x: (x["uid"], x["proto"], x["dport"])):
            name = ",".join(amap.get(r["uid"], [])) or "?"
            self.tv_rules.insert("", "end",
                                 values=(r["uid"], name, r["proto"], r["dport"],
                                         r["pkts"], r["bytes"]))

        total = sum(r["pkts"] for r in data["rules"])
        self.log("[i] 刷新完成：%d 个应用，%d 条规则，累计命中 %d 包"
                 % (len(data["apps"]), len(data["rules"]), total))

    # ---------- 操作 ----------
    def _selected_pkgs(self):
        return list(self.tv_apps.selection())

    def add_selected(self):
        pkgs = self._selected_pkgs()
        if not pkgs:
            messagebox.showinfo("提示", "先在上面选中要抓的 App")
            return
        self.log("[*] 加入代理：%s" % ", ".join(pkgs))

        def work():
            core.ensure_localnet()
            core.ensure_reverse()
            done = 0
            for pkg in pkgs:
                uid = core.get_uid(pkg)
                if uid is None:
                    continue
                for dport in core.TCP_PORTS:
                    core.add_one(uid, "tcp", dport)
                done += 1
            return done

        run_async(self.root, work, lambda n: (self.log("[+] 已处理 %d 个应用" % n),
                                              self.refresh_all()))

    def del_selected(self):
        pkgs = self._selected_pkgs()
        if not pkgs:
            messagebox.showinfo("提示", "先选中要撤掉的 App")
            return
        self.log("[*] 移出代理：%s" % ", ".join(pkgs))

        def work():
            done = 0
            for pkg in pkgs:
                uid = core.get_uid(pkg)
                if uid is None:
                    continue
                for dport in core.TCP_PORTS:
                    core.del_one(uid, "tcp", dport)
                for dport in core.UDP_PORTS:
                    core.del_one(uid, "udp", dport)
                done += 1
            return done

        run_async(self.root, work, lambda n: (self.log("[-] 已撤掉 %d 个应用" % n),
                                              self.refresh_all()))

    def clear_all(self):
        if not messagebox.askyesno("确认", "清空所有转发规则？\n所有 App 都会恢复直连。"):
            return

        def work():
            core.root("iptables -t nat -F OUTPUT")
            return True

        run_async(self.root, work, lambda _: (self.log("[-] 已清空所有代理规则"),
                                              self.refresh_all()))

    def fix_env(self):
        def work():
            core.ensure_localnet()
            ok = core.ensure_reverse()
            return ok

        run_async(self.root, work, lambda ok: (self.log("[+] 环境修复：reverse %s"
                                                        % ("ok" if ok else "失败")),
                                               self.refresh_all()))


def main():
    root = tk.Tk()
    try:
        root.tk.call("tk", "scaling", 1.2)
    except Exception:
        pass
    ProxyUI(root)

    if "--selftest" in sys.argv:
        root.after(600, root.destroy)
    root.mainloop()


if __name__ == "__main__":
    main()
