#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
proxyweb.py —— 透明代理网页控制台（配合 Burp invisible proxying）

    python proxyweb.py            # 自动打开 http://127.0.0.1:8899

优点：只用标准库，不挑 Python 版本（tkinter 那些坑全绕开）；
      浏览器里勾选 App、看命中计数、一键清理。

逻辑复用 proxyctl.py。
"""
import glob
import io
import contextlib
import json
import os
import queue
import re
import subprocess
import sys
import threading
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import proxyctl as core
import apkname

PORT_WEB = 8899
LOCK = threading.Lock()
BASE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(BASE, "tmp", "applabels.json")


# ---------------- 应用名解析 ----------------
# 不拉整个 APK（小翼管家 268MB），只用设备端 unzip 抠出
# AndroidManifest.xml + resources.arsc，拼成 mini.apk 交给 aapt 读 label。
LABELS = {}
LABEL_LOCK = threading.Lock()
_label_q = queue.Queue()
_label_seen = set()


def _find_aapt():
    env = os.environ.get("AAPT")
    if env and os.path.exists(env):
        return env
    pats = [
        os.path.expanduser("~/AppData/Local/Android/Sdk/build-tools/*/aapt.exe"),
        "C:/Android/Sdk/build-tools/*/aapt.exe",
    ]
    cands = []
    for p in pats:
        cands.extend(glob.glob(p))
    if not cands:
        return None

    def ver(path):
        m = re.search(r"build-tools[\\/](\d+)\.(\d+)\.(\d+)", path)
        return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)

    return sorted(cands, key=ver)[-1]


AAPT = _find_aapt()


def _load_labels():
    try:
        with open(CACHE, encoding="utf-8") as f:
            LABELS.update(json.load(f))
    except Exception:
        pass


def _save_labels():
    try:
        os.makedirs(os.path.dirname(CACHE), exist_ok=True)
        with LABEL_LOCK:
            snap = dict(LABELS)
        with open(CACHE, "w", encoding="utf-8") as f:
            json.dump(snap, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


def _exec_out(cmd, timeout=90):
    """exec-out 是二进制安全的，可以接 unzip 的 stdout"""
    p = subprocess.run([core.ADB, "exec-out", cmd],
                       capture_output=True, timeout=timeout)
    return p.stdout


def resolve_label(pkg):
    """返回中文应用名，失败返回 None。

    默认走 apkname.py 的纯 Python 解析（不需要 aapt）；万一解析失败、
    机器上又恰好有 aapt，再拿它兜一次底。"""
    try:
        out = core.adb_shell("pm path %s" % pkg)
        paths = [l.split(":", 1)[1].strip()
                 for l in out.splitlines() if l.startswith("package:")]
        if not paths:
            return None
        apk = paths[0]

        mani = _exec_out("unzip -p '%s' AndroidManifest.xml" % apk)
        if not mani or len(mani) < 8:
            return None
        arsc = _exec_out("unzip -p '%s' resources.arsc" % apk)

        # 1) 纯 Python 解析
        name = apkname.label_from_apk_parts(mani, arsc)
        if name:
            return name

        # 2) 有 aapt 的话再试一次
        if not AAPT:
            return None
        tmp = os.path.join(BASE, "tmp", "_lbl_%s.apk" % abs(hash(pkg)))
        os.makedirs(os.path.dirname(tmp), exist_ok=True)
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("AndroidManifest.xml", mani)
            if arsc:
                z.writestr("resources.arsc", arsc)

        r = subprocess.run([AAPT, "dump", "badging", tmp],
                           capture_output=True, timeout=60)
        os.remove(tmp)

        txt = r.stdout.decode("utf-8", "replace")
        m = re.search(r"application-label:'([^']*)'", txt)
        if m and m.group(1):
            return m.group(1)
    except Exception:
        return None
    return None


def _label_worker():
    while True:
        pkg = _label_q.get()
        try:
            name = resolve_label(pkg)
            if name:
                with LABEL_LOCK:
                    LABELS[pkg] = name
                _save_labels()
        except Exception:
            pass
        finally:
            _label_q.task_done()


def queue_labels(apps):
    """把还没解析过的包丢进后台队列，不阻塞请求。

    不再依赖 aapt —— 纯 Python 解析器任何时候都能跑。"""
    for a in apps:
        pkg = a["pkg"]
        with LABEL_LOCK:
            if pkg in LABELS or pkg in _label_seen:
                continue
            _label_seen.add(pkg)
        _label_q.put(pkg)


def label_of(pkg):
    with LABEL_LOCK:
        return LABELS.get(pkg)


# ---------------- 后端动作 ----------------
def list_third_party():
    out = core.adb_shell("pm list packages -3 -U")
    apps = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("package:") and " uid:" in line:
            pkg = line[len("package:"):].split()[0]
            try:
                uid = int(line.split("uid:")[1])
            except Exception:
                continue
            apps.append({"pkg": pkg, "uid": uid})
    return sorted(apps, key=lambda a: a["pkg"])


def get_state():
    # 先看电脑上有没有 adb —— 没有的话后面每一步都会失败，早返回早省事
    if not core._adb_available():
        return {"device": False, "apps": [], "rules": [],
                "reverse": False, "localnet": "?",
                "error": "adb_missing", "devices": [],
                "hint": "电脑上没找到 adb。装 Android Platform Tools，"
                        "或把 adb.exe 所在目录加进 PATH；"
                        "也可以在启动前设置环境变量 ADB 指向 adb.exe"}

    devs = core.list_devices()
    ready = [d for d in devs if d["state"] == "device"]

    # 多设备且用户还没选：先把设备列表给他，不往下走
    if len(ready) > 1 and not core.TARGET_SERIAL:
        return {"device": False, "apps": [], "rules": [],
                "reverse": False, "localnet": "?",
                "error": "need_choice", "devices": devs,
                "target": "",
                "hint": "检测到 %d 台设备，请在上面选择要操作哪一台" % len(ready)}

    # 只连了一台又没手动选，自动认它
    if len(ready) == 1 and not core.TARGET_SERIAL:
        core.set_target(ready[0]["serial"])

    with LOCK:
        if not ready:
            bad = [d for d in devs if d["state"] != "device"]
            hint = ("设备已连接但未授权 —— 看手机屏幕点「允许 USB 调试」"
                    if bad else "没有已连接的设备，检查 USB 线并打开 USB 调试")
            return {"device": False, "apps": [], "rules": [],
                    "reverse": False, "localnet": "?",
                    "error": "no_device", "devices": devs, "hint": hint}
        apps = list_third_party()
        rules = core.list_rules()
        rev = core.adb_host("reverse", "--list")
        net = core.root("cat /proc/sys/net/ipv4/conf/all/route_localnet").strip()
    names = {}
    for a in apps:
        names.setdefault(a["uid"], a["pkg"])
    for r in rules:
        r["pkg"] = names.get(r["uid"], "?")

    # 附上已解析的应用名（没解析出来的先留空，后台会补）
    for a in apps:
        a["label"] = label_of(a["pkg"]) or ""
    for r in rules:
        r["label"] = label_of(r["pkg"]) or ""

    queue_labels(apps)

    mode = core.detect_root_mode()
    cert_on = "cacerts" in core.root("grep cacerts /proc/mounts 2>/dev/null")
    return {"device": True, "apps": apps, "rules": rules,
            "reverse": ("tcp:%d" % core.PORT) in rev, "localnet": net,
            "root": mode or "", "cert": cert_on,
            "devices": devs, "target": core.TARGET_SERIAL or ""}


def do_device(serial):
    """切换目标设备。serial 为空表示取消指定（回到自动）。"""
    with LOCK:
        core.set_target(serial or None)
    # 换了设备，应用名缓存要重新按新机器来
    with LABEL_LOCK:
        LABELS.clear()
    _label_seen.clear()
    return {"ok": True, "target": core.TARGET_SERIAL or ""}


def do_add(pkgs, all_ports=True):
    with LOCK:
        core.ensure_localnet()
        core.ensure_reverse()
        n = 0
        for pkg in pkgs:
            uid = core.get_uid(pkg)
            if uid is None:
                continue
            targets = [None] if all_ports else list(core.TCP_PORTS)
            for dport in targets:
                core.add_one(uid, "tcp", dport)
            n += 1
    return {"ok": True, "count": n, "all": all_ports}


def do_del(pkgs):
    with LOCK:
        n = 0
        for pkg in pkgs:
            uid = core.get_uid(pkg)
            if uid is None:
                continue
            # 指定端口和全端口两种形式都清一遍，避免残留
            for dport in list(core.TCP_PORTS) + [None]:
                core.del_one(uid, "tcp", dport)
            n += 1
    return {"ok": True, "count": n}


def do_clear():
    with LOCK:
        core.root("iptables -t nat -F OUTPUT")
    return {"ok": True}


def do_fix():
    with LOCK:
        core.ensure_localnet()
        ok = core.ensure_reverse()
        cert = core.ensure_cert()
    return {"ok": bool(ok), "cert": bool(cert)}


def do_root():
    """普通 root：adb root 或 su 里跑 resetprop，把 adbd 拉成 root"""
    with LOCK:
        mode = core.setup_root(verbose=False)
    return {"ok": bool(mode), "mode": mode or ""}


def do_cert(action):
    """证书挂载 / 卸载 / 状态：直接复用 proxyctl 的 cert 子命令，把它的输出抓回来"""
    class _Args:
        pass

    a = _Args()
    a.action = action
    a.off = False
    a.force = False

    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            with LOCK:
                rc = core.cmd_cert(a)
    except Exception as e:
        return {"ok": False, "msg": "异常: %s" % e, "cert": False, "detail": ""}

    with LOCK:
        cert_on = "cacerts" in core.root("grep cacerts /proc/mounts 2>/dev/null")
        _, src, dst, _ = core._cert_state()
    return {"ok": rc == 0, "msg": buf.getvalue().strip(),
            "cert": bool(cert_on), "src": src, "dst": dst}


# ---------------- HTTP ----------------
class Handler(BaseHTTPRequestHandler):

    def log_message(self, *a):
        pass

    def _send(self, body, ctype="application/json"):
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        # 页面每 5 秒轮询一次 /api/state，任何未预料的异常都会刷一屏堆栈。
        # 统一兜住，转成 JSON 错误让前端显示，控制台保持干净。
        try:
            self._route_get()
        except Exception as e:
            sys.stderr.write("[!] %s 处理失败: %s\n" % (self.path, e))
            try:
                self._send(json.dumps(
                    {"ok": False, "error": "exception", "hint": str(e)}))
            except Exception:
                pass

    def _route_get(self):
        if self.path in ("/", "/index.html"):
            self._send(HTML, "text/html")
        elif self.path == "/api/state":
            self._send(json.dumps(get_state()))
        else:
            self._send(json.dumps({"error": "not found"}))

    def do_POST(self):
        try:
            self._route_post()
        except Exception as e:
            sys.stderr.write("[!] %s 处理失败: %s\n" % (self.path, e))
            try:
                self._send(json.dumps(
                    {"ok": False, "error": "exception", "hint": str(e)}))
            except Exception:
                pass

    def _route_post(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            data = {}

        pkgs = data.get("pkgs") or []
        if self.path == "/api/add":
            self._send(json.dumps(do_add(pkgs, bool(data.get("all", True)))))
        elif self.path == "/api/del":
            self._send(json.dumps(do_del(pkgs)))
        elif self.path == "/api/clear":
            self._send(json.dumps(do_clear()))
        elif self.path == "/api/fix":
            self._send(json.dumps(do_fix()))
        elif self.path == "/api/root":
            self._send(json.dumps(do_root()))
        elif self.path == "/api/device":
            self._send(json.dumps(do_device(data.get("serial") or "")))
        elif self.path == "/api/cert_on":
            self._send(json.dumps(do_cert("on")))
        elif self.path == "/api/cert_off":
            self._send(json.dumps(do_cert("off")))
        elif self.path == "/api/cert_install":
            self._send(json.dumps(do_cert("install")))
        elif self.path == "/api/cert_status":
            self._send(json.dumps(do_cert("status")))
        else:
            self._send(json.dumps({"error": "not found"}))


HTML = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>透明代理控制台</title>
<style>
  :root{
    --bg:#0f1115; --card:#171a21; --line:#262b36;
    --text:#d7dce5; --dim:#8b95a7; --accent:#4c8dff; --ok:#2fa66a; --warn:#d99a2b;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);
       font:14px/1.5 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif}
  header{display:flex;align-items:center;gap:18px;padding:14px 20px;
         border-bottom:1px solid var(--line);background:var(--card)}
  h1{font-size:15px;margin:0;font-weight:600;letter-spacing:.5px}
  .tag{font-size:12px;padding:2px 8px;border-radius:10px;background:#232833;color:var(--dim)}
  .tag.ok{background:rgba(47,166,106,.15);color:var(--ok)}
  .tag.bad{background:rgba(217,154,43,.15);color:var(--warn)}
  main{display:grid;grid-template-columns:1fr 1fr;gap:14px;padding:14px 20px}
  section{background:var(--card);border:1px solid var(--line);border-radius:10px;
          overflow:hidden;display:flex;flex-direction:column;height:calc(100vh - 190px)}
  section h2{font-size:13px;margin:0;padding:10px 14px;border-bottom:1px solid var(--line);
             color:var(--dim);font-weight:500}
  .scroll{overflow:auto;flex:1}
  table{width:100%;border-collapse:collapse}
  th,td{padding:7px 12px;text-align:left;border-bottom:1px solid #1d222b;font-size:13px}
  th{position:sticky;top:0;background:#1b1f28;color:var(--dim);font-weight:500;z-index:1}
  tr:hover td{background:#1b2029}
  td.num{text-align:right;font-variant-numeric:tabular-nums;color:var(--dim)}
  td.hit{color:var(--ok);font-weight:600}
  .on td:first-child{color:var(--ok)}
  td.appname{font-weight:600;color:#e8edf5}
  td.pkg{color:var(--dim);font-size:12px;font-family:Consolas,monospace}
  span.dim{color:var(--dim);font-weight:400}
  input[type=checkbox]{accent-color:var(--accent);width:14px;height:14px}
  .bar{display:flex;gap:8px;padding:10px 14px;border-top:1px solid var(--line);flex-wrap:wrap}
  button{background:#232a36;color:var(--text);border:1px solid var(--line);
         padding:7px 14px;border-radius:7px;cursor:pointer;font-size:13px}
  button:hover{border-color:var(--accent);color:#fff}
  button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
  button.danger{background:transparent;border-color:#63302f;color:#d97b76}
  button.danger:hover{background:rgba(217,123,118,.12)}
  label.chk{display:flex;align-items:center;gap:5px;font-size:13px;
            color:var(--dim);cursor:pointer;padding:0 6px}
  label.chk input{accent-color:var(--accent);width:14px;height:14px}
  #log{height:120px;margin:0 20px 16px;background:#0b0d11;border:1px solid var(--line);
       border-radius:8px;padding:10px;overflow:auto;font:12px/1.6 Consolas,monospace;
       color:var(--dim);white-space:pre-wrap}
  .filter{width:100%;background:#12151b;border:1px solid var(--line);color:var(--text);
          padding:6px 10px;border-radius:6px;margin:8px 12px;width:calc(100% - 24px)}
  .devsel{background:#12151b;border:1px solid var(--line);color:var(--text);
          padding:5px 8px;border-radius:7px;font-size:13px;max-width:260px;
          font-family:Consolas,monospace}
  .devsel:hover{border-color:var(--accent)}
  .banner{margin:0 20px;padding:10px 14px;border-radius:8px;font-size:13px;
          background:rgba(217,154,43,.12);color:#e0b45c;border:1px solid #4a3a1c}
</style></head><body>
<header>
  <h1>透明代理控制台</h1>
  <select id="dev-sel" class="devsel" onchange="pickDevice(this.value)" title="选择要操作的设备"></select>
  <span id="t-dev" class="tag">设备: …</span>
  <span id="t-root" class="tag">root: …</span>
  <span id="t-cert" class="tag">证书: …</span>
  <span id="t-rev" class="tag">reverse: …</span>
  <span id="t-net" class="tag">localnet: …</span>
  <span style="margin-left:auto"></span>
  <button onclick="load()">刷新</button>
  <button onclick="getRoot()">获取 Root</button>
  <button onclick="fixEnv()">修复环境</button>
  <button class="primary" onclick="certInstall()" title="检测不到证书时自动从 Burp 下载，转成 Android 需要的格式并挂载">一键安装证书</button>
  <button onclick="certOff()">卸载证书</button>
</header>
<div id="banner" class="banner" style="display:none"></div>

<main>
  <section>
    <h2>已安装应用</h2>
    <input class="filter" id="q" placeholder="搜索包名…" oninput="renderApps()">
    <div class="scroll"><table id="apps"><thead><tr>
      <th style="width:34px"></th><th style="width:170px">应用名</th><th>包名</th>
      <th style="width:64px">UID</th><th style="width:86px">状态</th>
      </tr></thead><tbody></tbody></table></div>
    <div class="bar">
      <button class="primary" onclick="act('/api/add')">加入代理</button>
      <button onclick="act('/api/del')">移出代理</button>
      <label class="chk" title="默认转发该 App 的所有 TCP 端口（排除回环）；取消勾选则只转 80/443">
        <input type="checkbox" id="allp" checked> 全端口
      </label>
      <button onclick="toggleAll(true)">全选</button>
      <button onclick="toggleAll(false)">全不选</button>
    </div>
  </section>

  <section>
    <h2>当前转发规则（包数 = 真实命中）</h2>
    <div class="scroll"><table id="rules"><thead><tr>
      <th>应用</th><th>包名</th><th style="width:52px">协议</th>
      <th style="width:52px">端口</th>
      <th style="text-align:right;width:64px">包数</th>
      <th style="text-align:right;width:80px">字节</th>
      </tr></thead><tbody></tbody></table></div>
    <div class="bar">
      <button class="danger" onclick="clearAll()">清理全部代理</button>
    </div>
  </section>
</main>
<div id="log"></div>

<script>
let STATE = {apps:[],rules:[]};

function log(s){
  const el = document.getElementById('log');
  el.textContent += (el.textContent ? "\\n" : "") + s;
  el.scrollTop = el.scrollHeight;
}

async function load(){
  const r = await fetch('/api/state');
  STATE = await r.json();
  renderDevices();
  const dev = document.getElementById('t-dev');
  if (STATE.error === 'adb_missing') {
    dev.textContent = "设备: 未装 adb";
    dev.className = "tag bad";
    showBanner(STATE.hint, 'adb_missing');
  } else if (STATE.error === 'need_choice') {
    dev.textContent = "设备: 待选择";
    dev.className = "tag bad";
    showBanner(STATE.hint, 'need_choice');
  } else if (STATE.error === 'no_device') {
    dev.textContent = "设备: 未连接";
    dev.className = "tag bad";
    showBanner(STATE.hint, 'no_device');
  } else {
    dev.textContent = "设备: " + (STATE.device ? "已连接" : "未连接");
    dev.className = "tag " + (STATE.device ? "ok" : "bad");
    showBanner('', '');
  }
  const rev = document.getElementById('t-rev');
  rev.textContent = "reverse: " + (STATE.reverse ? "ok" : "缺失");
  rev.className = "tag " + (STATE.reverse ? "ok" : "bad");
  document.getElementById('t-net').textContent = "localnet: " + STATE.localnet;
  const ce = document.getElementById('t-cert');
  ce.textContent = "证书: " + (STATE.cert ? "已挂载" : "未挂载");
  ce.className = "tag " + (STATE.cert ? "ok" : "bad");
  renderRoot();
  renderApps(); renderRules();
}

// 设备下拉框：只有一台时收起，多余的设备才需要用户动手选
let _devSig = '';
function renderDevices(){
  const sel = document.getElementById('dev-sel');
  if (!sel) return;
  const list = STATE.devices || [];
  const target = STATE.target || '';
  const sig = JSON.stringify(list.map(d => [d.serial, d.state])) + '|' + target;
  if (sig === _devSig) return;
  _devSig = sig;

  sel.innerHTML = '';
  if (!list.length) {
    sel.style.display = 'none';
    return;
  }
  sel.style.display = '';
  list.forEach(d => {
    const o = document.createElement('option');
    o.value = d.serial;
    const tag = d.state === 'device' ? (d.model || d.serial) : (d.serial + '（' + d.state + '）');
    o.textContent = tag;
    if (d.serial === target) o.selected = true;
    sel.appendChild(o);
  });
}

async function pickDevice(serial){
  log("[*] 切换设备: " + serial);
  const r = await post('/api/device', {serial: serial});
  _devSig = '';           // 强制重画下拉框
  log(r.ok ? "[+] 已切换到 " + serial : "[!] 切换失败");
  await load();
}

// 环境有问题时在页面顶部挂一条提示，只在内容变化时更新，避免每 5 秒刷一遍
let _bannerKey = '';
function showBanner(text, key){
  const el = document.getElementById('banner');
  if (!el) return;
  if (!text) {
    el.style.display = 'none';
    _bannerKey = '';
    return;
  }
  if (_bannerKey === key + text) return;
  _bannerKey = key + text;
  el.textContent = text;
  el.style.display = 'block';
}

function renderRoot(){
  const el = document.getElementById('t-root');
  const m = STATE.root;
  el.textContent = "root: " + ({shell: "已 root", cch: ".cch"}[m] || "未取得");
  el.className = "tag " + (m ? "ok" : "bad");
}

async function fixEnv(){
  log("[*] 修复环境：route_localnet / adb reverse / 证书挂载…");
  const r = await post('/api/fix');
  log("[+] reverse=" + (r.ok ? "ok" : "失败") +
      "  证书=" + (r.cert ? "已挂载" : "挂载失败"));
  await load();
}

async function getRoot(){
  log("[*] 尝试提权：先 adb root，再 su + resetprop…");
  const r = await post('/api/root');
  const names = {already: "本来就是 root", adb_root: "adb root",
                 su: "su + resetprop", cch: ".cch 兜底"};
  if (r.ok) log("[+] 提权成功: " + (names[r.mode] || r.mode));
  else log("[!] 提权失败：adb root 不支持、没有 su、.cch 也不可用");
  await load();
}

function certLog(r){
  if (r.msg) r.msg.split("\\n").forEach(l => log("    " + l));
}

async function certInstall(){
  log("[*] 一键安装证书：检测 → 需要时从 Burp 下载 → 转格式 → 挂载");
  log("    （原有的系统证书会整体保留，不会被覆盖）");
  const r = await post('/api/cert_install');
  certLog(r);
  log(r.ok && r.cert
      ? "[+] 证书就绪（系统目录现在 " + r.dst + " 个，含原有证书）"
      : "[!] 安装没完成，看上面的提示；常见原因是 Burp 没开或没开 Proxy 监听");
  await load();
}

async function certOff(){
  log("[*] 卸载系统证书挂载…");
  const r = await post('/api/cert_off');
  certLog(r);
  log(r.cert ? "[!] 还挂着，卸载没成功" : "[-] 已卸载，恢复原始系统证书");
  await load();
}

function proxiedUids(){
  const s = new Set();
  STATE.rules.forEach(r => s.add(r.uid));
  return s;
}

function renderApps(){
  const q = (document.getElementById('q').value || "").toLowerCase();
  const on = proxiedUids();
  const tb = document.querySelector('#apps tbody');
  const keep = new Set([...tb.querySelectorAll('input:checked')].map(i => i.dataset.pkg));
  tb.innerHTML = "";
  STATE.apps.filter(a => {
    if (!q) return true;
    return a.pkg.toLowerCase().includes(q) ||
           (a.label || "").toLowerCase().includes(q);
  }).forEach(a => {
    const tr = document.createElement('tr');
    tr.className = on.has(a.uid) ? "on" : "";
    const nm = a.label ? a.label : '<span class="dim">解析中…</span>';
    tr.innerHTML =
      '<td><input type="checkbox" data-pkg="' + a.pkg + '"' +
        (keep.has(a.pkg) ? ' checked' : '') + '></td>' +
      '<td class="appname">' + nm + '</td>' +
      '<td class="pkg">' + a.pkg + '</td>' +
      '<td class="num">' + a.uid + '</td>' +
      '<td>' + (on.has(a.uid) ? '✓ 代理中' : '—') + '</td>';
    tb.appendChild(tr);
  });
}

function renderRules(){
  const tb = document.querySelector('#rules tbody');
  tb.innerHTML = "";
  STATE.rules.forEach(r => {
    const tr = document.createElement('tr');
    const nm = r.label ? r.label : '<span class="dim">' + r.pkg + '</span>';
    tr.innerHTML =
      '<td class="appname">' + nm + '</td>' +
      '<td class="pkg">' + (r.label ? r.pkg : '') + '</td>' +
      '<td>' + r.proto + '</td>' +
      '<td class="num">' + (r.dport ? r.dport : '<span class="dim">全部</span>') + '</td>' +
      '<td class="num ' + (r.pkts > 0 ? 'hit' : '') + '">' + r.pkts + '</td>' +
      '<td class="num">' + r.bytes + '</td>';
    tb.appendChild(tr);
  });
  const total = STATE.rules.reduce((s, r) => s + r.pkts, 0);
  if (STATE.rules.length && total === 0)
    log("[i] 规则已加但计数为 0 —— App 还没发起新连接，重启一下 App");
}

function selected(){
  return [...document.querySelectorAll('#apps input:checked')].map(i => i.dataset.pkg);
}

function toggleAll(v){
  document.querySelectorAll('#apps input[type=checkbox]').forEach(i => i.checked = v);
}

async function post(url, body){
  const r = await fetch(url, {method:'POST', headers:{'Content-Type':'application/json'},
                              body: JSON.stringify(body || {})});
  return await r.json();
}

async function act(url){
  const pkgs = selected();
  if (!pkgs.length){ log("[!] 先勾选要操作的 App"); return; }
  const isAdd = url.includes('add');
  const all = isAdd && document.getElementById('allp').checked;
  log("[*] " + (isAdd ? "加入代理" : "移出代理") + (all ? "（全端口）" : "（仅 80/443）") +
      ": " + pkgs.join(", "));
  const res = await post(url, {pkgs: pkgs, all: all});
  log("[+] 完成，处理 " + (res.count || 0) + " 个");
  await load();
}

async function clearAll(){
  if (!confirm("清空所有转发规则？所有 App 恢复直连。")) return;
  await post('/api/clear');
  log("[-] 已清空所有代理规则");
  await load();
}

load();
setInterval(() => { if (!document.hidden) load(); }, 5000);
</script>
</body></html>
"""


def main():
    _load_labels()
    t = threading.Thread(target=_label_worker)
    t.daemon = True
    t.start()
    if AAPT:
        print("[+] 应用名解析：内置解析器（另检测到 aapt: %s）" % AAPT)
    else:
        print("[+] 应用名解析：内置解析器（纯 Python，不需要 aapt）")

    port = PORT_WEB
    for _ in range(10):
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
            break
        except OSError:
            port += 1
    else:
        print("[!] 8899-8909 都被占用")
        return 1

    url = "http://127.0.0.1:%d" % port
    print("[+] 控制台已启动: %s" % url)
    print("[i] Ctrl+C 停止")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[-] 已停止")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
