#!/usr/bin/env python3
"""Home proxy panel — LAN only (http://<lan-ip>:8888).
Lets you add proxy links or whole subscriptions, pick which node routes
the traffic, and switch between Auto (least ping), Most-stable and
Manual modes. Stdlib only. Runs as root (systemd) so it can rebuild the
xray config and restart services. Never prints secrets.
Part of the home-proxy-gateway project — see the repo README."""
import base64, copy, json, os, re, socket, subprocess, threading, time
import urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8888
CONF_DIR = "/etc/home-proxy"
BASE_NODES = os.path.join(CONF_DIR, "base-nodes.json")
XRAY_CFG = os.path.join(CONF_DIR, "config.json")
BUILT_CFG = os.path.join(CONF_DIR, "config.json.new")
BUILD_SCRIPT = "/usr/local/bin/build-xray.py"
PANEL_NODES = os.path.join(CONF_DIR, "panel-nodes.json")
PANEL_STATE = os.path.join(CONF_DIR, "panel-state.json")
PANEL_SUBS = os.path.join(CONF_DIR, "panel-subscriptions.json")
XRAY_BIN = "/usr/local/bin/xray"


def lan_ip():
    """This machine's LAN address (used for the panel bind + phone setup)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


BIND = os.environ.get("PANEL_BIND") or lan_ip()


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.chmod(path, 0o600)


def run(cmd, timeout=30, env=None):
    try:
        full_env = dict(os.environ)
        if env:
            full_env.update(env)
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env=full_env)
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    except Exception as e:
        return False, str(e)


def service_state(name):
    ok, out = run(["systemctl", "is-active", name], timeout=10)
    return out.strip() if ok else "unknown"


def current_nodes():
    """All nodes from the live xray config + panel names."""
    cfg = load_json(XRAY_CFG, {})
    entries = load_json(PANEL_NODES, [])
    names = {e["outbound"]["tag"]: e.get("name", "") for e in entries}
    subs = {e["outbound"]["tag"]: e.get("sub") for e in entries if e.get("sub")}
    nodes = []
    for o in cfg.get("outbounds", []):
        if o.get("protocol") not in ("vless", "vmess", "trojan"):
            continue
        vnext = o.get("settings", {}).get("vnext", [{}])[0] or {}
        if o.get("protocol") == "trojan":
            srv = o.get("settings", {}).get("servers", [{}])[0] or {}
            host, port = srv.get("address", ""), srv.get("port", 0)
        else:
            host, port = vnext.get("address", ""), vnext.get("port", 0)
        tag = o.get("tag")
        src = "v2rayN"
        if tag in subs:
            src = "sub"
        elif tag in names:
            src = "panel"
        nodes.append({
            "tag": tag,
            "name": names.get(tag) or tag,
            "protocol": o.get("protocol"),
            "host": host,
            "port": port,
            "source": src,
            "sub": subs.get(tag),
        })
    return nodes


def node_identity(outbound):
    """(protocol, host, port, user-id) — used to deduplicate imports."""
    try:
        p = outbound.get("protocol")
        if p == "trojan":
            s = outbound["settings"]["servers"][0]
            return (p, s["address"], s["port"], s.get("password", ""))
        v = outbound["settings"]["vnext"][0]
        return (p, v["address"], v["port"], v["users"][0].get("id", ""))
    except Exception:
        return None


def measure_latency(nodes):
    """TCP connect latency to each node's server (ms), or None if dead."""
    lat = load_json(PANEL_STATE, {}).get("latency", {})
    for n in nodes:
        best = None
        for _ in range(2):
            try:
                t0 = time.time()
                s = socket.create_connection((n["host"], n["port"]), timeout=3)
                s.close()
                ms = (time.time() - t0) * 1000
                best = ms if best is None else min(best, ms)
            except Exception:
                pass
        lat[n["tag"]] = round(best) if best is not None else None
    # Re-load the state right before saving: the measurement takes
    # seconds, and a mode change in between must not be overwritten
    # by this thread's stale copy.
    state = load_json(PANEL_STATE, {})
    state["latency"] = lat
    state["last_check"] = time.strftime("%Y-%m-%d %H:%M")
    save_json(PANEL_STATE, state)
    return lat


def rebuild_xray():
    """Rebuild config from base + panel nodes/mode, validate, restart.
    build-xray.py already writes /etc/home-proxy/config.json atomically;
    here we only validate it and restart the service."""
    ok, out = run(["python3", BUILD_SCRIPT], timeout=30)
    if not ok:
        return False, "ساخت کانفیگ ناموفق بود: " + out[-200:]
    ok, out = run([XRAY_BIN, "run", "-config", XRAY_CFG, "-test"], timeout=20,
                  env={"XRAY_LOCATION_ASSET": CONF_DIR})
    if not ok:
        return False, "کانفیگ جدید معتبر نیست، اعمال نشد: " + out[-200:]
    ok, out = run(["systemctl", "restart", "xray-lan"], timeout=20)
    if not ok:
        return False, "ری‌استارت xray ناموفق بود: " + out[-200:]
    time.sleep(2)
    return service_state("xray-lan") == "active", "xray: " + service_state("xray-lan")


def egress_ip():
    try:
        proxy = urllib.request.ProxyHandler({"https": "http://127.0.0.1:7890"})
        opener = urllib.request.build_opener(proxy)
        with opener.open("https://api.ipify.org", timeout=15) as r:
            return r.read().decode().strip()
    except Exception:
        return ""


# ---------- link parsing ----------

def _template_stream():
    # Stream settings template from the first VLESS node installed by
    # install.sh (base-nodes.json), so Reality/TLS defaults match the
    # nodes that are known to work.
    for o in load_json(BASE_NODES, []):
        if o.get("protocol") == "vless":
            return copy.deepcopy(o.get("streamSettings", {}))
    for o in load_json(PANEL_NODES, []):
        ob = o.get("outbound", {})
        if ob.get("protocol") == "vless":
            return copy.deepcopy(ob.get("streamSettings", {}))
    return {}


def parse_vless(link):
    u = urllib.parse.urlparse(link)
    if not u.username or not u.hostname or not u.port:
        raise ValueError("لینک VLESS ناقص است (uuid/host/port ندارد)")
    q = urllib.parse.parse_qs(u.query)
    get = lambda k, d="": q.get(k, [d])[0]
    name = urllib.parse.unquote(u.fragment or u.hostname)
    stream = _template_stream()
    stream["network"] = get("type", "tcp")
    stream["security"] = get("security", "none")
    if get("security") == "reality":
        stream["realitySettings"] = {
            "show": False,
            "fingerprint": get("fp", "chrome"),
            "serverName": get("sni", u.hostname),
            "publicKey": get("pbk", ""),
            "shortId": get("sid", ""),
            "spiderX": get("spx", "/"),
        }
        stream.pop("tlsSettings", None)
    elif get("security") == "tls":
        stream["tlsSettings"] = {
            "serverName": get("sni", u.hostname),
            "fingerprint": get("fp", "chrome"),
            "alpn": [a for a in get("alpn", "h2,http/1.1").split(",") if a],
            "allowInsecure": get("allowInsecure", "0") == "1",
        }
        stream.pop("realitySettings", None)
    if get("type") == "ws":
        stream["wsSettings"] = {
            "path": get("path", "/"),
            "headers": {"Host": get("host", u.hostname)},
        }
    elif get("type") == "grpc":
        stream["grpcSettings"] = {"serviceName": get("serviceName", "")}
    flow = get("flow", "")
    user = {"id": u.username, "encryption": "none"}
    if flow:
        user["flow"] = flow
    return name, {
        "protocol": "vless",
        "settings": {"vnext": [{"address": u.hostname, "port": u.port,
                                "users": [user]}]},
        "streamSettings": stream,
    }


def parse_vmess(link):
    raw = link[len("vmess://"):]
    raw += "=" * (-len(raw) % 4)
    d = json.loads(base64.urlsafe_b64decode(raw).decode())
    if not d.get("id") or not d.get("add") or not d.get("port"):
        raise ValueError("لینک VMess ناقص است")
    net = d.get("net", "tcp")
    stream = {"network": net, "security": "tls" if d.get("tls") == "tls" else "none"}
    if d.get("tls") == "tls":
        stream["tlsSettings"] = {
            "serverName": d.get("sni") or d.get("host") or d.get("add"),
            "fingerprint": d.get("fp", "chrome"),
            "alpn": [a for a in (d.get("alpn") or "h2,http/1.1").split(",") if a],
            "allowInsecure": False,
        }
    if net == "ws":
        stream["wsSettings"] = {"path": d.get("path", "/"),
                                "headers": {"Host": d.get("host", "")}}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": d.get("path", "")}
    return d.get("ps") or d.get("add"), {
        "protocol": "vmess",
        "settings": {"vnext": [{"address": d["add"], "port": int(d["port"]),
                                "users": [{"id": d["id"],
                                           "alterId": int(d.get("aid", 0)),
                                           "security": d.get("scy", "auto")}]}]},
        "streamSettings": stream,
    }


def parse_trojan(link):
    u = urllib.parse.urlparse(link)
    if not u.username or not u.hostname or not u.port:
        raise ValueError("لینک Trojan ناقص است")
    q = urllib.parse.parse_qs(u.query)
    get = lambda k, d="": q.get(k, [d])[0]
    name = urllib.parse.unquote(u.fragment or u.hostname)
    stream = _template_stream()
    stream["network"] = get("type", "tcp")
    stream["security"] = "tls"
    stream["tlsSettings"] = {
        "serverName": get("sni", u.hostname),
        "fingerprint": get("fp", "chrome"),
        "alpn": [a for a in get("alpn", "h2,http/1.1").split(",") if a],
        "allowInsecure": get("allowInsecure", "0") == "1",
    }
    stream.pop("realitySettings", None)
    if get("type") == "ws":
        stream["wsSettings"] = {"path": get("path", "/"),
                                "headers": {"Host": get("host", u.hostname)}}
    elif get("type") == "grpc":
        stream["grpcSettings"] = {"serviceName": get("serviceName", "")}
    return name, {
        "protocol": "trojan",
        "settings": {"servers": [{"address": u.hostname, "port": u.port,
                                  "password": urllib.parse.unquote(u.username)}]},
        "streamSettings": stream,
    }


def parse_link(link):
    link = link.strip()
    if link.startswith("vless://"):
        return parse_vless(link)
    if link.startswith("vmess://"):
        return parse_vmess(link)
    if link.startswith("trojan://"):
        return parse_trojan(link)
    raise ValueError("فقط لینک VLESS و VMess و Trojan پشتیبانی می‌شود")


# ---------- subscriptions ----------

def _b64_decode_maybe(text):
    """Decode a base64 subscription body; fall back to the raw text."""
    t = text.strip()
    try:
        padded = t + "=" * (-len(t) % 4)
        dec = base64.urlsafe_b64decode(padded).decode("utf-8", "ignore")
        if any(k in dec for k in ("vless://", "vmess://", "trojan://", "ss://")):
            return dec
    except Exception:
        pass
    return t


def fetch_subscription(url):
    """Download a subscription and return its links (vless/vmess/trojan)."""
    req = urllib.request.Request(url, headers={"User-Agent": "v2rayN/7.0"})
    with urllib.request.urlopen(req, timeout=25) as r:
        if r.status != 200:
            raise ValueError(f"اشتراک جواب {r.status} داد")
        body = r.read().decode("utf-8", "ignore")
    text = _b64_decode_maybe(body)
    links = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(("vless://", "vmess://", "trojan://")):
            links.append(line)
    if not links:
        raise ValueError("در این اشتراک هیچ لینک VLESS/VMess/Trojan پیدا نشد")
    return links


def mask_url(url):
    """Show a subscription URL without its token: host + first path chars."""
    try:
        u = urllib.parse.urlparse(url)
        path = u.path[:14] + ("…" if len(u.path) > 14 else "")
        return f"{u.scheme}://{u.netloc}{path}"
    except Exception:
        return "اشتراک"


def _next_tag(entries, prefix):
    used = {e["outbound"]["tag"] for e in entries}
    n = 1
    while f"{prefix}-{n}" in used:
        n += 1
    return f"{prefix}-{n}"


def import_links(links, sub_id=None, sub_name=None):
    """Parse links and append the new ones to panel nodes. Returns
    (added_count, skipped_count, [failed messages])."""
    entries = load_json(PANEL_NODES, [])
    known = {node_identity(e["outbound"]) for e in entries}
    added, skipped, failed = 0, 0, []
    for link in links:
        try:
            name, outbound = parse_link(link)
        except Exception as e:
            failed.append(str(e))
            continue
        ident = node_identity(outbound)
        if ident in known:
            skipped += 1
            continue
        tag_prefix = f"proxy-sub-{sub_id}" if sub_id else "proxy-panel"
        outbound["tag"] = _next_tag(entries, tag_prefix)
        entry = {"name": name, "outbound": outbound}
        if sub_id:
            entry["sub"] = sub_id
        entries.append(entry)
        known.add(ident)
        added += 1
    save_json(PANEL_NODES, entries)
    return added, skipped, failed


def add_subscription(url, name):
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return {"error": "آدرس اشتراک باید با http:// یا https:// شروع شود"}
    subs = load_json(PANEL_SUBS, [])
    if any(s.get("url") == url for s in subs):
        return {"error": "این اشتراک قبلاً اضافه شده است"}
    try:
        links = fetch_subscription(url)
    except Exception as e:
        return {"error": f"دریافت اشتراک ناموفق بود: {e}"}
    sub_id = f"s{int(time.time())}"
    added, skipped, failed = import_links(links, sub_id=sub_id)
    ok, msg = rebuild_xray()
    if not ok:
        return {"error": msg}
    tags = [e["outbound"]["tag"] for e in load_json(PANEL_NODES, [])
            if e.get("sub") == sub_id]
    subs.append({
        "id": sub_id, "name": (name or "").strip() or mask_url(url),
        "url": url, "node_count": len(tags), "tags": tags,
        "updated": time.strftime("%Y-%m-%d %H:%M"),
    })
    save_json(PANEL_SUBS, subs)
    threading.Thread(target=lambda: measure_latency(current_nodes()),
                     daemon=True).start()
    text = f"اشتراک اضافه شد: {added} نود جدید"
    if skipped:
        text += f" ({skipped} تکراری رد شد)"
    if failed:
        text += f" — {len(failed)} لینک خراب بود"
    return {"message": text + "."}


def refresh_subscription(sub_id):
    subs = load_json(PANEL_SUBS, [])
    sub = next((s for s in subs if s.get("id") == sub_id), None)
    if not sub:
        return {"error": "اشتراک پیدا نشد"}
    try:
        links = fetch_subscription(sub["url"])
    except Exception as e:
        return {"error": f"دریافت اشتراک ناموفق بود: {e}"}
    added, skipped, failed = import_links(links, sub_id=sub_id)
    ok, msg = rebuild_xray()
    if not ok:
        return {"error": msg}
    sub["node_count"] = len([e for e in load_json(PANEL_NODES, [])
                             if e.get("sub") == sub_id])
    sub["updated"] = time.strftime("%Y-%m-%d %H:%M")
    save_json(PANEL_SUBS, subs)
    threading.Thread(target=lambda: measure_latency(current_nodes()),
                     daemon=True).start()
    return {"message": f"اشتراک تازه شد: {added} نود جدید اضافه شد."}


def delete_subscription(sub_id):
    subs = load_json(PANEL_SUBS, [])
    sub = next((s for s in subs if s.get("id") == sub_id), None)
    if not sub:
        return {"error": "اشتراک پیدا نشد"}
    entries = [e for e in load_json(PANEL_NODES, []) if e.get("sub") != sub_id]
    save_json(PANEL_NODES, entries)
    subs = [s for s in subs if s.get("id") != sub_id]
    save_json(PANEL_SUBS, subs)
    state = load_json(PANEL_STATE, {})
    tags = set(sub.get("tags", []))
    if state.get("manual_node") in tags or state.get("stable_node") in tags:
        state["mode"] = "auto"
        state["manual_node"] = None
        state["stable_node"] = None
        save_json(PANEL_STATE, state)
    ok, msg = rebuild_xray()
    return {"message": "اشتراک و نودهایش حذف شدند." if ok else
            "حذف شد ولی ری‌استارت xray مشکل داشت: " + msg}


# ---------- background: latency + stable mode ----------

def background_loop():
    while True:
        try:
            nodes = current_nodes()
            lat = measure_latency(nodes)
            state = load_json(PANEL_STATE, {})
            if state.get("mode") == "stable":
                alive = [(t, ms) for t, ms in lat.items() if ms is not None]
                if alive:
                    best_tag, best_ms = min(alive, key=lambda kv: kv[1])
                    cur = state.get("stable_node")
                    cur_ms = lat.get(cur)
                    if best_tag != cur and (cur_ms is None or best_ms < 0.8 * cur_ms):
                        state["stable_node"] = best_tag
                        save_json(PANEL_STATE, state)
                        ok, msg = rebuild_xray()
                        print(f"[panel] stable switch -> {best_tag}: {ok} {msg}", flush=True)
        except Exception as e:
            print("[panel] background error:", e, flush=True)
        time.sleep(300)


# ---------- HTTP ----------

HTML = """<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>پنل پروکسی خانه</title>
<style>
*{box-sizing:border-box}
body{margin:0;font-family:tahoma,system-ui,sans-serif;background:#e9edf2;color:#1f2937}
header{background:linear-gradient(135deg,#0f172a,#134e4a);color:#fff;padding:22px 18px 26px}
header h1{margin:0;font-size:21px}
header p{margin:6px 0 0;opacity:.85;font-size:13px}
.pill{display:inline-block;margin-top:12px;padding:5px 12px;border-radius:99px;font-size:13px;background:rgba(255,255,255,.16)}
.pill.ok{background:#16a34a}.pill.bad{background:#dc2626}
main{max-width:720px;margin:-14px auto 40px;padding:0 14px}
.card{background:#fff;border-radius:18px;padding:16px;margin:12px 0;box-shadow:0 1px 4px rgba(0,0,0,.08)}
h2{font-size:15px;margin:0 0 10px;color:#0f172a}
.stats{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.stat{background:#f8fafc;border:1px solid #e2e8f0;border-radius:14px;padding:12px}
.stat b{display:block;font-size:16px;margin-top:2px;word-break:break-all}
.stat span{font-size:12px;color:#64748b}
.seg{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px}
.seg button{padding:12px 6px;font-size:14px}
button{font-family:inherit;min-height:48px;border-radius:12px;border:1px solid #cbd5e1;background:#fff;cursor:pointer;font-size:15px;padding:10px 16px}
button.primary{background:#0d9488;border-color:#0d9488;color:#fff;font-weight:bold}
button.on{background:#16a34a;border-color:#16a34a;color:#fff;font-weight:bold}
button.danger{color:#dc2626;border-color:#fca5a5;min-height:40px;font-size:13px;padding:6px 10px}
button.small{min-height:40px;font-size:13px;padding:6px 12px}
input,select,textarea{width:100%;font-family:inherit;font-size:15px;padding:12px;border:1px solid #cbd5e1;border-radius:12px;margin:6px 0}
textarea{min-height:90px;direction:ltr;text-align:left}
.node{border:1px solid #e2e8f0;border-radius:14px;padding:12px;margin:8px 0;display:flex;justify-content:space-between;align-items:center;gap:8px}
.node .nm{font-weight:bold;font-size:15px}
.node .sub{font-size:12px;color:#64748b;margin-top:3px}
.badge{display:inline-block;padding:3px 9px;border-radius:99px;font-size:12px;background:#f1f5f9;margin-inline-start:6px}
.badge.g{background:#dcfce7;color:#166534}.badge.a{background:#fef9c3;color:#854d0e}
.badge.r{background:#fee2e2;color:#991b1b}.badge.b{background:#dbeafe;color:#1e40af}
.badge.v{background:#ede9fe;color:#5b21b6}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.muted{color:#64748b;font-size:13px;line-height:1.9}
#toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#0f172a;color:#fff;padding:12px 20px;border-radius:99px;font-size:14px;max-width:90%;text-align:center;display:none;z-index:10}
details summary{cursor:pointer;font-weight:bold;font-size:15px}
.spin{opacity:.5;pointer-events:none}
</style></head><body>
<header>
<h1>🏠 پنل پروکسی خانه</h1>
<p>گیت‌وی وای‌فای خانه • Imyou • فقط از داخل شبکه خانه</p>
<span class="pill" id="pill">…</span>
</header>
<main>
<div class="card"><div class="stats">
<div class="stat"><span>IP خروجی (VPN)</span><b id="st-ip">—</b></div>
<div class="stat"><span>حالت روتینگ</span><b id="st-mode">—</b></div>
<div class="stat"><span>نود فعال</span><b id="st-node">—</b></div>
<div class="stat"><span>تعداد نودها</span><b id="st-count">—</b></div>
</div></div>

<div class="card"><h2>⚙️ حالت روتینگ</h2>
<div class="seg">
<button id="m-auto" onclick="setMode('auto')">⚡ خودکار<br><small>کمترین پینگ</small></button>
<button id="m-stable" onclick="setMode('stable')">🛡️ پایدارترین<br><small>سنجش هر ۵ دقیقه</small></button>
<button id="m-manual" onclick="setMode('manual')">🎯 دستی<br><small>یک نود ثابت</small></button>
</div>
<div id="manualPick" style="display:none;margin-top:10px">
<select id="manualNode"></select>
<button class="primary" style="width:100%" onclick="setMode('manual',document.getElementById('manualNode').value)">اعمال این نود</button>
</div>
<p class="muted" id="modeDesc"></p></div>

<div class="card"><h2>🌐 نودها</h2><div id="nodes">…</div>
<p class="muted">تاخیر = زمان اتصال به سرور نود؛ هر ۵ دقیقه تازه می‌شود. نود «قطع» یعنی الان جواب نمی‌دهد.</p></div>

<div class="card"><h2>📡 اشتراک‌ها</h2><div id="subs">…</div>
<input id="subUrl" placeholder="آدرس اشتراک (https://…)" dir="ltr">
<input id="subName" placeholder="نام اشتراک (اختیاری)">
<button class="primary" style="width:100%" onclick="addSub()">➕ اضافه کردن اشتراک</button>
<p class="muted">همه نودهای اشتراک یک‌جا اضافه می‌شوند؛ با «تازه‌کردن» نودهای جدید اشتراک هم می‌آیند.</p></div>

<div class="card"><h2>➕ افزودن نود (تکی یا چندتایی)</h2>
<textarea id="newLinks" placeholder="لینک‌های VLESS / VMess / Trojan — هر کدام در یک خط"></textarea>
<button class="primary" style="width:100%" onclick="addNodes()">اضافه کردن نودها</button></div>

<div class="card"><h2>🇮🇷 Split tunnel — سایت‌های بدون VPN</h2>
<p class="muted">همه سایت‌های ایرانی به‌صورت خودکار مستقیم می‌روند (بدون VPN). اگر سایتی جا مانده، دامینش را اینجا اضافه کن:</p>
<div class="row"><input id="newSplit" placeholder="مثلا aparat.com" dir="ltr" style="flex:1"><button class="primary" onclick="addSplit()">➕ اضافه</button></div>
<div id="splits" style="margin-top:8px"></div></div>

<div class="card"><h2>🔧 تعمیر</h2>
<div class="row">
<button onclick="repair()">ری‌استارت سرویس‌ها</button>
<button onclick="refreshLat()">↻ سنجش دوباره تاخیر</button>
</div>
<p class="muted">اگر اینترنت گوشی قطع شد: اول این دکمه، بعد ری‌استارت Imyou، و در آخر وای‌فای گوشی را به DHCP برگردان.</p></div>

<div class="card"><details><summary>📖 آموزش کامل — وصل کردن گوشی به گیت‌وی</summary>
<p><b>ایده کلی:</b> گوشی به‌جای اینکه مستقیم به اینترنت برود، همه ترافیکش را از این دستگاه رد می‌کند؛ دستگاه هم آن را از طریق VPN می‌فرستد. برای همین هیچ اپی روی گوشی لازم نیست — فقط تنظیم وای‌فای عوض می‌شود.</p>
<h3>قدم ۱ — به وای‌فای خانه وصل شو</h3>
<p>روی همان وای‌فای خانه (۲٫۴ یا ۵ گیگاهرتز، فرقی نمی‌کند) وصل شو.</p>
<h3>قدم ۲ — تنظیمات IP را استاتیک کن</h3>
<p><b>اندروید:</b> تنظیمات ← Wi-Fi ← روی شبکه خانه <b>نگه دار</b> (یا چرخ‌دنده) ← <b>Modify network</b> ← <b>Advanced options</b> ← <b>IP settings: Static</b>.<br>
<b>آیفون:</b> تنظیمات ← Wi-Fi ← دکمه ⓘ کنار شبکه ← <b>Configure IP: Manual</b>.</p>
<h3>قدم ۳ — این مقادیر را وارد کن</h3>
<p>• ‏<b>IP address:</b> ‏<b>__PHONE1__</b> (گوشی خودت؛ برای بقیه اعضای خانواده <b>__PHONE2__</b> ، <b>__PHONE3__</b> ، <b>__PHONE4__</b> — هر گوشی یک عدد متفاوت)<br>
• ‏<b>Gateway:</b> ‏<b>__LAN_IP__</b><br>
• ‏<b>DNS:</b> ‏<b>__LAN_IP__</b><br>
• ‏<b>Network prefix / Subnet mask:</b> ‏<b>24</b> (یا 255.255.255.0)<br>
• ‏<b>Proxy:</b> ‏<b>None</b> (پروکسی قدیمی 7890 را حتماً بردار)</p>
<p class="muted">معنی هر کدام: Gateway یعنی «ترافیک را بده به سرور»؛ DNS یعنی «اسم سایت‌ها را از سرور بپرس»؛ IP استاتیک یعنی «گوشی همیشه همین آدرس را داشته باشد تا سرور بشناسدش».</p>
<h3>قدم ۴ — ذخیره و تست</h3>
<p>Save را بزن. بعد مرورگر گوشی را باز کن و یک سایت خارجی و یک سایت ایرانی را باز کن — هر دو باید باز شوند.</p>
<h3>اگر اینترنت گوشی قطع شد</h3>
<p>۱) همین پنل ← دکمه <b>ری‌استارت سرویس‌ها</b> ← چند ثانیه صبر کن.<br>
۲) اگر نشد: سرور را ری‌استارت کن (همه سرویس‌ها خودکار بالا می‌آیند).<br>
۳) اگر هنوز نشد: وای‌فای گوشی را برگردان به <b>DHCP</b> (خودکار) تا اینترنت مستقیم وصل شود، بعد دوباره استاتیک کن.</p>
<h3>این پنل چه کارهایی می‌کند؟</h3>
<p>• ‏<b>اشتراک:</b> آدرس اشتراک جدید را بچسبان تا همه نودهاش یک‌جا اضافه شوند.<br>
• ‏<b>نود:</b> لینک VLESS / VMess / Trojan تکی یا چندتایی اضافه کن.<br>
• ‏<b>حالت روتینگ:</b> خودکار (کمترین پینگ)، پایدارترین (هر ۵ دقیقه بهترین نود)، دستی (یک نود ثابت).<br>
• ‏<b>Split tunnel:</b> همه سایت‌های ایرانی خودکار مستقیم می‌روند؛ اگر سایتی جا ماند دامینش را اضافه کن.<br>
• ‏<b>تعمیر:</b> ری‌استارت همه سرویس‌ها.</p>
<h3>نکته‌ها</h3>
<p class="muted">• تا وقتی سرور خاموش یا در خواب است، گوشی اینترنت ندارد — وای‌فای را به DHCP برگردان.<br>
• تماس صوتی تلگرام (UDP) از گیت‌وی رد نمی‌شود؛ پیام و چت و دانلود کامل کار می‌کنند.<br>
• این پنل فقط از داخل وای‌فای خانه باز می‌شود؛ از اینترنت به آن نمی‌رسند.</p>
</details></div>
</main>
<div id="toast"></div>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const MODE_FA={auto:'خودکار — کمترین پینگ',stable:'پایدارترین نود',manual:'دستی'};
const MODE_DESC={auto:'xray خودش با کمترین پینگ انتخاب می‌کند (پیش‌فرض).',
stable:'پنل هر ۵ دقیقه تاخیر نودها را می‌سنجد و به بهترین نود می‌رود.',
manual:'همیشه همان نودی که انتخاب می‌کنی.'};
let toastTimer=null;
function toast(msg,err){let t=$('toast');t.textContent=msg;t.style.background=err?'#dc2626':'#0f172a';t.style.display='block';clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.style.display='none',4000);}
async function api(p,m,b){let r=await fetch(p,{method:m||'GET',headers:{'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});return r.json();}
function latBadge(n){if(n.latency==null)return '<span class="badge r">❌ قطع</span>';let c=n.latency<220?'g':n.latency<400?'a':'r';return `<span class="badge ${c}">${n.latency} ms</span>`;}
function srcBadge(n){return n.source=='sub'?'<span class="badge v">اشتراک</span>':n.source=='panel'?'<span class="badge b">دستی</span>':'<span class="badge">v2rayN</span>';}
async function load(){let s;try{s=await api('/api/status');}catch(e){$('pill').textContent='⛔ پنل جواب نمی‌دهد';$('pill').className='pill bad';return;}
let st=s.services,allOk=Object.values(st).every(v=>v=='active');
$('pill').textContent=allOk?'✅ همه سرویس‌ها فعال‌اند':'⚠️ یک سرویس مشکل دارد';
$('pill').className='pill '+(allOk?'ok':'bad');
$('st-ip').textContent=s.egress_ip||'نامشخص';
$('st-mode').textContent=MODE_FA[s.mode]||s.mode;
$('st-node').textContent=s.active_node||(s.mode=='auto'?'خودکار':'—');
$('st-count').textContent=s.nodes.length+' نود';
['auto','stable','manual'].forEach(m=>$('m-'+m).className=s.mode==m?'on':'');
$('manualPick').style.display=s.mode=='manual'?'block':'none';
$('modeDesc').textContent=MODE_DESC[s.mode]||'';
$('manualNode').innerHTML=s.nodes.map(n=>`<option value="${esc(n.tag)}" ${n.tag==s.manual_node?'selected':''}>${esc(n.name)}</option>`).join('');
$('nodes').innerHTML=s.nodes.map(n=>`<div class="node"><div><div class="nm">${esc(n.name)} ${n.tag==s.active_node?'<span class="badge g">فعال</span>':''}</div><div class="sub">${esc(n.protocol)} • ${esc(n.host)}:${n.port}</div></div><div style="text-align:left;white-space:nowrap">${latBadge(n)}${srcBadge(n)}${n.source!='v2rayN'?` <button class="danger" onclick="delNode('${esc(n.tag)}')">حذف</button>`:''}</div></div>`).join('')||'<p class="muted">نودی نیست.</p>';
$('subs').innerHTML=(s.subscriptions||[]).map(u=>`<div class="node"><div><div class="nm">${esc(u.name)}</div><div class="sub" dir="ltr">${esc(u.url)}</div><div class="sub">${u.node_count} نود • به‌روز: ${esc(u.updated||'—')}</div></div><div style="white-space:nowrap"><button class="small" onclick="refreshSub('${esc(u.id)}')">↻ تازه‌کردن</button> <button class="danger" onclick="delSub('${esc(u.id)}')">حذف</button></div></div>`).join('')||'<p class="muted">هنوز اشتراکی اضافه نشده.</p>';
$('splits').innerHTML=(s.split_domains||[]).map(d=>`<div class="node"><div><div class="nm" dir="ltr">${esc(d)}</div><div class="sub">مستقیم — بدون VPN</div></div><div><button class="danger" onclick="delSplit('${esc(d)}')">حذف</button></div></div>`).join('')||'<p class="muted">لیست سفارشی خالی است — سایت‌های ایرانی خودکار مستقیم می‌روند.</p>';
}
async function setMode(m,node){let b={mode:m};if(node)b.node=node;let r=await api('/api/set-mode','POST',b);toast(r.message||r.error||'',!!r.error);load();}
async function addNodes(){let t=$('newLinks').value;if(!t.trim()){toast('لینکی وارد نشده',true);return;}let r=await api('/api/add-node','POST',{links:t});toast(r.message||r.error||'',!!r.error);if(!r.error)$('newLinks').value='';load();}
async function addSub(){let u=$('subUrl').value.trim();if(!u){toast('آدرس اشتراک را وارد کن',true);return;}let r=await api('/api/add-subscription','POST',{url:u,name:$('subName').value});toast(r.message||r.error||'',!!r.error);if(!r.error){$('subUrl').value='';$('subName').value='';}load();}
async function refreshSub(id){let r=await api('/api/refresh-subscription','POST',{id:id});toast(r.message||r.error||'',!!r.error);load();}
async function delSub(id){if(!confirm('این اشتراک و همه نودهایش حذف شوند؟'))return;let r=await api('/api/delete-subscription','POST',{id:id});toast(r.message||r.error||'',!!r.error);load();}
async function delNode(tag){if(!confirm('این نود حذف شود؟'))return;let r=await api('/api/delete-node','POST',{tag:tag});toast(r.message||r.error||'',!!r.error);load();}
async function addSplit(){let d=$('newSplit').value.trim();if(!d){toast('دامین را وارد کن',true);return;}let r=await api('/api/add-split','POST',{domain:d});toast(r.message||r.error||'',!!r.error);if(!r.error)$('newSplit').value='';load();}
async function delSplit(d){let r=await api('/api/delete-split','POST',{domain:d});toast(r.message||r.error||'',!!r.error);load();}
async function repair(){toast('در حال ری‌استارت…');let r=await api('/api/repair','POST',{});toast(r.message||r.error||'',!!r.error);load();}
async function refreshLat(){await api('/api/refresh','POST',{});load();}
load();setInterval(load,30000);
</script></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False))

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}

    def do_GET(self):
        if self.path == "/":
            # Fill in this machine's LAN address and suggested phone IPs.
            ip = lan_ip()
            base = ".".join(ip.split(".")[:3])
            page = (HTML.replace("__LAN_IP__", ip)
                    .replace("__PHONE1__", f"{base}.50")
                    .replace("__PHONE2__", f"{base}.51")
                    .replace("__PHONE3__", f"{base}.52")
                    .replace("__PHONE4__", f"{base}.53"))
            self._send(200, page, "text/html")
        elif self.path == "/api/status":
            self._json(status_payload())
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        try:
            body = self._body()
            if self.path == "/api/add-node":
                self._json(add_nodes(body.get("links") or body.get("link", "")))
            elif self.path == "/api/delete-node":
                self._json(delete_node(body.get("tag", "")))
            elif self.path == "/api/add-subscription":
                self._json(add_subscription(body.get("url", ""),
                                            body.get("name", "")))
            elif self.path == "/api/refresh-subscription":
                self._json(refresh_subscription(body.get("id", "")))
            elif self.path == "/api/delete-subscription":
                self._json(delete_subscription(body.get("id", "")))
            elif self.path == "/api/add-split":
                self._json(add_split_domain(body.get("domain", "")))
            elif self.path == "/api/delete-split":
                self._json(delete_split_domain(body.get("domain", "")))
            elif self.path == "/api/set-mode":
                self._json(set_mode(body.get("mode", "auto"), body.get("node")))
            elif self.path == "/api/refresh":
                lat = measure_latency(current_nodes())
                self._json({"message": "تاخیرها تازه شد", "latency": lat})
            elif self.path == "/api/repair":
                self._json(repair_all())
            else:
                self._json({"error": "not found"}, 404)
        except Exception as e:
            self._json({"error": str(e)}, 500)


def status_payload():
    state = load_json(PANEL_STATE, {})
    nodes = current_nodes()
    lat = state.get("latency", {})
    for n in nodes:
        n["latency"] = lat.get(n["tag"])
    mode = state.get("mode", "auto")
    active = None
    if mode == "manual":
        active = state.get("manual_node")
    elif mode == "stable":
        active = state.get("stable_node")
    subs = []
    for s in load_json(PANEL_SUBS, []):
        subs.append({
            "id": s.get("id"), "name": s.get("name"),
            "url": mask_url(s.get("url", "")),
            "node_count": s.get("node_count", 0),
            "updated": s.get("updated"),
        })
    return {
        "mode": mode, "manual_node": state.get("manual_node"),
        "stable_node": state.get("stable_node"), "active_node": active,
        "nodes": nodes, "subscriptions": subs,
        "split_domains": state.get("split_domains", []),
        "egress_ip": egress_ip(),
        "services": {s: service_state(s) for s in
                     ("xray-lan", "doh-forwarder", "pihole-FTL")},
        "last_check": state.get("last_check"),
    }


def _clean_domain(domain):
    d = (domain or "").strip().lower()
    for p in ("https://", "http://"):
        if d.startswith(p):
            d = d[len(p):]
    d = d.split("/")[0].split("?")[0].strip(".")
    if d.startswith("www."):
        d = d[4:]
    import re
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", d):
        return None
    return d


def add_split_domain(domain):
    """Add a domain to the split-tunnel list (goes direct, no VPN)."""
    d = _clean_domain(domain)
    if not d:
        return {"error": "دامین معتبر نیست — مثلا aparat.com"}
    state = load_json(PANEL_STATE, {})
    lst = [x for x in state.get("split_domains", []) if isinstance(x, str)]
    if d in lst:
        return {"error": "این دامین قبلاً در لیست است"}
    lst.append(d)
    state["split_domains"] = lst
    save_json(PANEL_STATE, state)
    ok, msg = rebuild_xray()
    if not ok:
        state["split_domains"] = [x for x in lst if x != d]
        save_json(PANEL_STATE, state)
        rebuild_xray()
        return {"error": msg}
    return {"message": f"{d} از این به بعد مستقیم می‌رود (بدون VPN)."}


def delete_split_domain(domain):
    d = _clean_domain(domain)
    state = load_json(PANEL_STATE, {})
    lst = [x for x in state.get("split_domains", []) if isinstance(x, str)]
    if d not in lst:
        return {"error": "این دامین در لیست نیست"}
    state["split_domains"] = [x for x in lst if x != d]
    save_json(PANEL_STATE, state)
    ok, msg = rebuild_xray()
    return {"message": f"{d} از لیست حذف شد." if ok else
            "حذف شد ولی ری‌استارت xray مشکل داشت: " + msg}


def add_nodes(text):
    """Add one or many links (one per line) as panel nodes."""
    links = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if not links:
        return {"error": "هیچ لینکی وارد نشده است"}
    before = {e["outbound"]["tag"] for e in load_json(PANEL_NODES, [])}
    added, skipped, failed = import_links(links)
    if added == 0 and failed:
        return {"error": "هیچ لینک معتبری نبود: " + "; ".join(failed[:3])}
    ok, msg = rebuild_xray()
    if not ok:
        # Roll back the newly added entries.
        entries = [e for e in load_json(PANEL_NODES, [])
                   if e["outbound"]["tag"] in before]
        save_json(PANEL_NODES, entries)
        rebuild_xray()
        return {"error": msg}
    threading.Thread(target=lambda: measure_latency(current_nodes()),
                     daemon=True).start()
    out = f"{added} نود اضافه شد."
    if skipped:
        out += f" {skipped} تکراری رد شد."
    if failed:
        out += f" {len(failed)} لینک خراب بود."
    return {"message": out}


def delete_node(tag):
    entries = load_json(PANEL_NODES, [])
    kept = [e for e in entries if e["outbound"]["tag"] != tag]
    if len(kept) == len(entries):
        return {"error": "این نود از پنل اضافه نشده یا پیدا نشد"}
    entries = kept
    save_json(PANEL_NODES, entries)
    # Keep subscription tag lists in sync.
    subs = load_json(PANEL_SUBS, [])
    changed = False
    for s in subs:
        if tag in s.get("tags", []):
            s["tags"] = [t for t in s["tags"] if t != tag]
            s["node_count"] = len(s["tags"])
            changed = True
    if changed:
        save_json(PANEL_SUBS, subs)
    state = load_json(PANEL_STATE, {})
    if state.get("manual_node") == tag or state.get("stable_node") == tag:
        state["mode"] = "auto"
        state["manual_node"] = None
        state["stable_node"] = None
        save_json(PANEL_STATE, state)
    ok, msg = rebuild_xray()
    return {"message": "نود حذف شد." if ok else "حذف شد ولی ری‌استارت xray مشکل داشت: " + msg}


def set_mode(mode, node=None):
    if mode not in ("auto", "manual", "stable"):
        return {"error": "حالت نامعتبر است"}
    nodes = current_nodes()
    tags = {n["tag"] for n in nodes}
    state = load_json(PANEL_STATE, {})
    state["mode"] = mode
    if mode == "manual":
        if node not in tags:
            return {"error": "نود انتخاب‌شده پیدا نشد"}
        state["manual_node"] = node
    elif mode == "stable":
        lat = state.get("latency", {})
        alive = [(t, ms) for t, ms in lat.items() if ms is not None and t in tags]
        state["stable_node"] = min(alive, key=lambda kv: kv[1])[0] if alive else (
            nodes[0]["tag"] if nodes else None)
    save_json(PANEL_STATE, state)
    ok, msg = rebuild_xray()
    return {"message": "حالت اعمال شد." if ok else "ثبت شد ولی ری‌استارت xray مشکل داشت: " + msg}


def repair_all():
    results = {}
    for s in ("xray-lan", "doh-forwarder", "pihole-FTL"):
        run(["systemctl", "restart", s], timeout=20)
        results[s] = service_state(s)
    time.sleep(2)
    bad = [s for s, st in results.items() if st != "active"]
    if bad:
        return {"message": "ری‌استارت شد ولی این‌ها فعال نشدند: " + ", ".join(bad)}
    return {"message": "همه سرویس‌ها ری‌استارت شدند و فعال‌اند ✅"}


if __name__ == "__main__":
    if not os.path.exists(PANEL_STATE):
        save_json(PANEL_STATE, {"mode": "auto", "manual_node": None,
                                "stable_node": None, "latency": {}})
    if not os.path.exists(PANEL_NODES):
        save_json(PANEL_NODES, [])
    if not os.path.exists(PANEL_SUBS):
        save_json(PANEL_SUBS, [])
    threading.Thread(target=background_loop, daemon=True).start()
    threading.Thread(target=lambda: (time.sleep(10), measure_latency(current_nodes())),
                     daemon=True).start()
    print(f"panel listening on {BIND}:{PORT}", flush=True)
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
