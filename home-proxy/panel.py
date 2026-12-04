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


def refresh_all_subscriptions(auto=False):
    """Refresh every subscription (manual button + 3h auto thread).
    A failed fetch never wipes nodes; each sub is attempted in turn."""
    subs = load_json(PANEL_SUBS, [])
    if not subs:
        return {"message": "اشتراکی برای بروزرسانی نیست."}
    parts = []
    for sub in subs:
        r = refresh_subscription(sub["id"])
        name = sub.get("name") or "اشتراک"
        if r.get("error"):
            parts.append(f"{name}: {r['error']}")
        else:
            parts.append(f"{name}: {r.get('message', 'تازه شد')}")
    state = load_json(PANEL_STATE, {})
    state["last_sub_refresh"] = time.strftime("%Y-%m-%d %H:%M")
    state["last_sub_refresh_auto"] = bool(auto)
    save_json(PANEL_STATE, state)
    return {"message": " | ".join(parts)}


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


SUB_REFRESH_SECONDS = 3 * 3600


def sub_refresh_loop():
    """Auto-refresh all subscriptions every 3 hours, plus once shortly
    after startup so a restart pulls fresh nodes."""
    time.sleep(60)
    while True:
        try:
            if load_json(PANEL_SUBS, []):
                r = refresh_all_subscriptions(auto=True)
                print("[panel] auto sub refresh:", r.get("message", r), flush=True)
        except Exception as e:
            print("[panel] auto sub refresh error:", e, flush=True)
        time.sleep(SUB_REFRESH_SECONDS)


# ---------- HTTP ----------

HTML = r"""<!DOCTYPE html>
<html lang="fa" dir="rtl"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>پنل گیت‌وی خانه</title>
<style>
  :root{
    --page-bg:#0b0f14;
    --page-bg-elevated:#121821;
    --page-bg-elevated-2:#19222e;
    --page-border:rgba(255,255,255,.08);
    --page-border-strong:rgba(255,255,255,.16);
    --page-text:#eef1f5;
    --page-text-secondary:#9aa6b4;
    --page-text-muted:#60707f;
    --page-accent:#22d3ee;
    --page-accent-strong:#06b6d4;
    --page-accent-bg:rgba(34,211,238,.13);
    --page-accent-text-on:#03242b;
    --page-success:#34d399;
    --page-success-bg:rgba(52,211,153,.13);
    --page-warning:#fbbf24;
    --page-warning-bg:rgba(251,191,36,.13);
    --page-danger:#f87171;
    --page-danger-bg:rgba(248,113,113,.13);
    --page-radius-sm:8px;
    --page-radius-md:14px;
    --page-radius-lg:20px;
    --page-radius-pill:999px;
    --page-font:"Vazirmatn","IRANYekanWeb",-apple-system,BlinkMacSystemFont,"Segoe UI",Tahoma,Arial,sans-serif;
    --page-font-mono:"SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace;
    --page-nav-h:72px;
    --page-safe-b:env(safe-area-inset-bottom,0px);
  }

  *{box-sizing:border-box;}
  html,body{margin:0;padding:0;}
  body{
    background:var(--page-bg);
    color:var(--page-text);
    font-family:var(--page-font);
    line-height:1.55;
    min-height:100vh;
    -webkit-tap-highlight-color:transparent;
  }
  h1,h2,h3{margin:0;font-weight:700;}
  p{margin:0;}
  button{font-family:inherit;}
  input,textarea,select{font-family:inherit;}
  ::selection{background:var(--page-accent-bg);}

  [dir="ltr"]{unicode-bidi:isolate;}
  .num{
    font-family:var(--page-font-mono);
    font-variant-numeric:tabular-nums;
    direction:ltr;
    display:inline-block;
  }

  .icon{width:20px;height:20px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0;}
  .icon-sm{width:16px;height:16px;}

  /* ---------- layout shell ---------- */
  .app{
    max-width:1080px;
    margin:0 auto;
    min-height:100vh;
    display:flex;
    flex-direction:column;
  }

  .topbar{
    position:sticky;
    top:0;
    z-index:20;
    display:flex;
    align-items:center;
    justify-content:space-between;
    gap:12px;
    padding:14px 16px;
    background:rgba(11,15,20,.9);
    backdrop-filter:blur(10px);
    border-bottom:1px solid var(--page-border);
  }
  .topbar-id{display:flex;align-items:center;gap:10px;min-width:0;}
  .topbar-badge{
    width:34px;height:34px;border-radius:var(--page-radius-sm);
    background:var(--page-accent-bg);color:var(--page-accent);
    display:flex;align-items:center;justify-content:center;flex-shrink:0;
  }
  .topbar-title{font-size:15px;font-weight:700;white-space:nowrap;}
  .topbar-sub{font-size:11.5px;color:var(--page-text-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
  .topbar-conn{
    display:flex;align-items:center;gap:7px;
    font-size:12px;color:var(--page-success);
    padding:7px 11px;border-radius:var(--page-radius-pill);
    background:var(--page-success-bg);
    flex-shrink:0;white-space:nowrap;
  }
  .dot{width:7px;height:7px;border-radius:50%;background:currentColor;flex-shrink:0;}
  @media (prefers-reduced-motion:no-preference){
    .dot.live{animation:pulseDot 2s ease-in-out infinite;}
  }
  @keyframes pulseDot{0%,100%{opacity:1;}50%{opacity:.35;}}

  main{
    flex:1;
    width:100%;
    padding:18px 16px calc(var(--page-nav-h) + 28px + var(--page-safe-b));
  }

  .tab-panel{display:none;}
  .tab-panel.active{display:block;}

  .page-title{font-size:21px;margin-bottom:14px;}
  .page-lede{font-size:13px;color:var(--page-text-secondary);margin:-6px 0 16px;}

  .card{
    background:var(--page-bg-elevated);
    border:1px solid var(--page-border);
    border-radius:var(--page-radius-md);
    padding:18px;
    margin-bottom:14px;
  }
  .card h2{font-size:14.5px;margin-bottom:12px;}
  .card + .card{margin-top:14px;}
  .hint{font-size:12.5px;color:var(--page-text-muted);margin-bottom:12px;}

  /* ---------- status hero ---------- */
  .hero{
    background:linear-gradient(180deg,var(--page-bg-elevated-2),var(--page-bg-elevated));
    border:1px solid var(--page-border);
    border-radius:var(--page-radius-lg);
    padding:20px;
    margin-bottom:14px;
  }
  .hero-top{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;}
  .hero-state{display:flex;align-items:center;gap:10px;}
  .hero-state-dot{width:12px;height:12px;border-radius:50%;background:var(--page-success);box-shadow:0 0 0 4px var(--page-success-bg);}
  .hero-state-text{font-size:19px;font-weight:700;}
  .hero-state-text small{display:block;font-size:12px;font-weight:400;color:var(--page-text-muted);margin-top:2px;}
  .hero-refresh{
    display:flex;align-items:center;gap:6px;
    background:transparent;border:1px solid var(--page-border-strong);
    color:var(--page-text-secondary);border-radius:var(--page-radius-pill);
    padding:9px 14px;font-size:12.5px;cursor:pointer;
    transition:background .15s ease,color .15s ease,border-color .15s ease;
  }
  .hero-refresh:hover{color:var(--page-text);border-color:var(--page-accent);}
  .hero-refresh .icon{width:15px;height:15px;}

  .hero-grid{
    display:grid;
    grid-template-columns:repeat(2,1fr);
    gap:10px;
    margin-top:18px;
  }
  .hero-stat{
    background:rgba(255,255,255,.02);
    border:1px solid var(--page-border);
    border-radius:var(--page-radius-sm);
    padding:12px 13px;
  }
  .hero-stat-label{font-size:11px;color:var(--page-text-muted);margin-bottom:6px;}
  .hero-stat-value{font-size:16px;font-weight:600;}
  .hero-stat-value.mono{font-family:var(--page-font-mono);}

  .health-list{display:flex;flex-direction:column;gap:9px;margin-top:14px;}
  .health-row{display:flex;align-items:center;justify-content:space-between;font-size:13px;}
  .health-row-name{display:flex;align-items:center;gap:9px;color:var(--page-text-secondary);}
  .badge{
    display:inline-flex;align-items:center;gap:6px;
    font-size:11.5px;font-weight:600;padding:4px 10px;border-radius:var(--page-radius-pill);
  }
  .badge.ok{background:var(--page-success-bg);color:var(--page-success);}
  .badge.warn{background:var(--page-warning-bg);color:var(--page-warning);}
  .badge.bad{background:var(--page-danger-bg);color:var(--page-danger);}

  /* ---------- segmented control ---------- */
  .segmented{
    position:relative;
    display:grid;
    grid-template-columns:repeat(3,1fr);
    background:rgba(255,255,255,.03);
    border:1px solid var(--page-border);
    border-radius:var(--page-radius-pill);
    padding:4px;
    --active-index:0;
  }
  .segmented-thumb{
    position:absolute;
    top:4px;bottom:4px;
    right:4px;
    width:calc((100% - 8px) / 3);
    background:var(--page-accent);
    border-radius:var(--page-radius-pill);
    transform:translateX(calc(var(--active-index) * -100%));
    transition:transform .25s cubic-bezier(.4,0,.2,1);
    z-index:0;
  }
  .segmented button{
    position:relative;z-index:1;
    background:transparent;border:none;
    padding:11px 6px;
    font-size:12.5px;font-weight:600;
    color:var(--page-text-secondary);
    border-radius:var(--page-radius-pill);
    cursor:pointer;min-height:44px;
    transition:color .2s ease;
  }
  .segmented button[aria-checked="true"]{color:var(--page-accent-text-on);}

  .manual-picker{
    margin-top:14px;
    display:none;
  }
  .manual-picker.visible{display:block;
    @media (prefers-reduced-motion:no-preference){animation:fadeIn .25s ease-out both;}
  }
  label{display:block;font-size:12.5px;color:var(--page-text-secondary);margin-bottom:7px;}
  select, input[type="text"], input[type="url"], textarea{
    width:100%;
    background:var(--page-bg);
    border:1px solid var(--page-border-strong);
    color:var(--page-text);
    border-radius:var(--page-radius-sm);
    padding:13px 14px;
    font-size:14.5px;
    min-height:48px;
    outline:none;
    transition:border-color .15s ease;
  }
  select{appearance:none;background-image:none;}
  textarea{min-height:104px;resize:vertical;font-family:var(--page-font-mono);font-size:13px;}
  select:focus,input:focus,textarea:focus{border-color:var(--page-accent);}
  input::placeholder,textarea::placeholder{color:var(--page-text-muted);}

  .select-wrap{position:relative;}
  .select-wrap .icon{position:absolute;left:14px;top:50%;transform:translateY(-50%);color:var(--page-text-muted);pointer-events:none;}
  .select-wrap select{padding-left:38px;}

  .field{margin-bottom:14px;}
  .field:last-child{margin-bottom:0;}

  /* ---------- buttons ---------- */
  .btn{
    display:inline-flex;align-items:center;justify-content:center;gap:9px;
    min-height:48px;padding:12px 18px;
    border-radius:var(--page-radius-sm);
    font-size:14px;font-weight:600;
    border:1px solid var(--page-border-strong);
    background:var(--page-bg-elevated-2);
    color:var(--page-text);
    cursor:pointer;
    width:100%;
    transition:transform .1s ease,border-color .15s ease,background .15s ease,opacity .15s ease;
  }
  .btn:active{transform:scale(.98);}
  .btn-primary{background:var(--page-accent);border-color:var(--page-accent);color:var(--page-accent-text-on);}
  .btn-primary:hover{background:var(--page-accent-strong);}
  .btn-ghost{background:transparent;}
  .btn-ghost:hover{border-color:var(--page-accent);}
  .btn-danger-outline{background:transparent;border-color:var(--page-danger);color:var(--page-danger);}
  .btn-danger-outline:hover{background:var(--page-danger-bg);}
  .btn[disabled]{opacity:.55;cursor:default;}
  .btn-row{display:flex;flex-direction:column;gap:10px;}
  .btn .icon{width:18px;height:18px;}
  .btn-time{display:block;font-size:11px;color:var(--page-text-muted);margin-top:7px;font-weight:400;}

  .btn-icon{
    width:40px;height:40px;flex-shrink:0;
    display:flex;align-items:center;justify-content:center;
    border-radius:var(--page-radius-sm);
    border:1px solid var(--page-border);
    background:transparent;color:var(--page-text-secondary);
    cursor:pointer;
    transition:border-color .15s ease,color .15s ease,background .15s ease;
  }
  .btn-icon:hover{border-color:var(--page-danger);color:var(--page-danger);background:var(--page-danger-bg);}
  .btn-icon.refresh:hover{border-color:var(--page-accent);color:var(--page-accent);background:var(--page-accent-bg);}

  /* ---------- node list ---------- */
  .node-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:10px;}
  .node-item{
    display:flex;align-items:center;gap:12px;
    background:var(--page-bg-elevated);
    border:1px solid var(--page-border);
    border-radius:var(--page-radius-md);
    padding:13px;
    transition:opacity .2s ease,transform .2s ease;
  }
  .node-item.is-active{border-color:var(--page-accent);background:linear-gradient(0deg,var(--page-accent-bg),transparent 70%),var(--page-bg-elevated);}
  .node-item.removing{opacity:0;transform:translateX(12px);}
  .node-status-dot{width:9px;height:9px;border-radius:50%;background:var(--page-text-muted);flex-shrink:0;}
  .node-status-dot.on{background:var(--page-success);}
  .node-main{display:flex;align-items:center;gap:11px;flex:1;min-width:0;}
  .node-info{min-width:0;}
  .node-name-row{display:flex;align-items:center;gap:8px;}
  .node-name{font-size:14px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
  .chip-active{font-size:10px;font-weight:700;color:var(--page-accent);background:var(--page-accent-bg);padding:2px 7px;border-radius:var(--page-radius-pill);flex-shrink:0;}
  .node-sub{font-size:12px;color:var(--page-text-muted);margin-top:2px;}
  .node-meta{display:flex;align-items:center;gap:10px;flex-shrink:0;}
  .latency-wrap{display:flex;flex-direction:column;align-items:flex-end;gap:5px;min-width:64px;}
  .latency-value{font-size:13px;font-weight:700;}
  .latency-value.good{color:var(--page-success);}
  .latency-value.mid{color:var(--page-warning);}
  .latency-value.bad{color:var(--page-danger);}
  .latency-bar{width:60px;height:4px;border-radius:2px;background:rgba(255,255,255,.08);overflow:hidden;}
  .latency-bar span{display:block;height:100%;border-radius:2px;transition:width .4s ease;}
  .latency-bar span.good{background:var(--page-success);}
  .latency-bar span.mid{background:var(--page-warning);}
  .latency-bar span.bad{background:var(--page-danger);}

  /* ---------- subscriptions ---------- */
  .sub-list,.domain-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:10px;}
  .sub-item{
    display:flex;align-items:center;justify-content:space-between;gap:12px;
    background:var(--page-bg);
    border:1px solid var(--page-border);
    border-radius:var(--page-radius-sm);
    padding:13px;
    transition:opacity .2s ease;
  }
  .sub-item.removing{opacity:0;}
  .sub-main{min-width:0;}
  .sub-name{font-size:13.5px;font-weight:600;}
  .sub-url{font-size:11.5px;color:var(--page-text-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:46vw;display:inline-block;}
  .sub-meta{font-size:11px;color:var(--page-text-muted);margin-top:4px;display:flex;gap:8px;flex-wrap:wrap;}
  .sub-actions{display:flex;gap:7px;flex-shrink:0;}

  .domain-item{
    display:flex;align-items:center;justify-content:space-between;gap:10px;
    background:var(--page-bg);
    border:1px solid var(--page-border);
    border-radius:var(--page-radius-sm);
    padding:11px 13px;
    transition:opacity .2s ease;
  }
  .domain-item.removing{opacity:0;}
  .domain-note{
    display:flex;gap:10px;align-items:flex-start;
    background:var(--page-success-bg);
    border:1px solid var(--page-success-border, rgba(52,211,153,.25));
    border-radius:var(--page-radius-sm);
    padding:12px 13px;margin-bottom:14px;color:var(--page-text-secondary);font-size:12.5px;
  }
  .domain-note .icon{color:var(--page-success);margin-top:1px;}
  .input-row{display:flex;gap:9px;align-items:flex-start;}
  .input-row input{flex:1;}
  .input-row .btn{width:auto;white-space:nowrap;padding:12px 16px;}

  /* ---------- guide ---------- */
  .guide-steps{list-style:none;margin:0;padding:0;counter-reset:step;}
  .guide-step{
    display:flex;gap:14px;padding:14px 0;
    border-bottom:1px solid var(--page-border-light,var(--page-border));
  }
  .guide-step:last-child{border-bottom:none;}
  .guide-step-num{
    counter-increment:step;
    width:30px;height:30px;border-radius:50%;flex-shrink:0;
    background:var(--page-accent-bg);color:var(--page-accent);
    display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;
  }
  .guide-step-num::before{content:counter(step);}
  .guide-step-body h3{font-size:13.5px;margin-bottom:4px;}
  .guide-step-body p{font-size:12.5px;color:var(--page-text-muted);}
  .guide-placeholder{
    border:1.5px dashed var(--page-border-strong);
    background:transparent;
    text-align:center;
    padding:30px 18px;
    color:var(--page-text-muted);
    font-size:12.5px;
  }
  .guide-placeholder strong{display:block;color:var(--page-text-secondary);font-size:13.5px;margin-bottom:6px;}

  /* ---------- toast ---------- */
  .toast{
    position:fixed;
    bottom:calc(var(--page-nav-h) + 16px + var(--page-safe-b));
    left:50%;
    transform:translate(-50%,10px);
    background:var(--page-bg-elevated-2);
    border:1px solid var(--page-border-strong);
    color:var(--page-text);
    padding:12px 18px;
    border-radius:var(--page-radius-pill);
    font-size:13px;
    display:flex;align-items:center;gap:9px;
    box-shadow:0 10px 30px rgba(0,0,0,.4);
    opacity:0;
    pointer-events:none;
    transition:opacity .2s ease,transform .2s ease;
    z-index:50;
    max-width:90vw;
  }
  .toast.show{opacity:1;transform:translate(-50%,0);}
  .toast .dot{background:var(--page-success);}

  /* ---------- bottom nav ---------- */
  .bottom-nav{
    position:fixed;bottom:0;left:0;right:0;
    z-index:30;
    display:grid;
    grid-template-columns:repeat(5,1fr);
    background:rgba(11,15,20,.92);
    backdrop-filter:blur(10px);
    border-top:1px solid var(--page-border);
    padding:8px 6px calc(8px + var(--page-safe-b));
    max-width:1080px;
    margin:0 auto;
  }
  .nav-btn{
    display:flex;flex-direction:column;align-items:center;gap:4px;
    background:transparent;border:none;
    color:var(--page-text-muted);
    padding:7px 2px;
    border-radius:var(--page-radius-sm);
    cursor:pointer;
    font-size:10.5px;
    min-height:48px;
  }
  .nav-btn .icon{width:21px;height:21px;}
  .nav-btn[aria-current="true"]{color:var(--page-accent);}
  .nav-btn:active{opacity:.7;}

  @media (prefers-reduced-motion:no-preference){
    .fade-in{animation:fadeIn .4s ease-out both;}
  }
  @keyframes fadeIn{from{opacity:0;transform:translateY(8px);}to{opacity:1;transform:none;}}

  /* ---------- desktop / wide layout ---------- */
  @media (min-width:860px){
    .app{flex-direction:row-reverse;align-items:flex-start;}
    .topbar{display:none;}
    main{
      padding:28px 32px 40px;
      flex:1;
      min-width:0;
    }
    .bottom-nav{
      position:sticky;
      top:0;
      left:auto;right:auto;
      grid-template-columns:none;
      grid-auto-rows:min-content;
      width:220px;
      flex-shrink:0;
      height:100vh;
      border-top:none;
      border-left:1px solid var(--page-border);
      padding:24px 14px;
      display:flex;
      flex-direction:column;
      gap:4px;
      background:var(--page-bg-elevated);
    }
    .nav-btn{
      flex-direction:row;
      justify-content:flex-start;
      gap:12px;
      font-size:13.5px;
      padding:12px 14px;
    }
    .nav-btn[aria-current="true"]{background:var(--page-accent-bg);}
    .hero-grid{grid-template-columns:repeat(4,1fr);}
    .page-title{font-size:24px;}
  }
  .toast.err .dot{background:var(--page-danger);}
  .topbar-conn.bad{color:var(--page-danger);background:var(--page-danger-bg);}
  .hero-state-dot.bad{background:var(--page-danger);box-shadow:0 0 0 4px var(--page-danger-bg);}
  .chip-muted{font-size:10px;font-weight:700;color:var(--page-text-muted);background:rgba(255,255,255,.06);padding:2px 7px;border-radius:var(--page-radius-pill);flex-shrink:0;}
</style>
</head>
<body>

<svg style="display:none" aria-hidden="true">
  <defs>
    <symbol id="ic-pulse" viewBox="0 0 24 24"><path d="M3 12h4l2 7 4-16 2 9h6"></path></symbol>
    <symbol id="ic-server" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="1.5"></rect><rect x="3" y="14" width="18" height="6" rx="1.5"></rect><circle cx="7" cy="7" r=".6" fill="currentColor" stroke="none"></circle><circle cx="7" cy="17" r=".6" fill="currentColor" stroke="none"></circle></symbol>
    <symbol id="ic-link" viewBox="0 0 24 24"><path d="M9.5 14.5l5-5"></path><path d="M8 16a4 4 0 0 1 0-5.6l2-2a4 4 0 0 1 5.6 5.6"></path><path d="M16 8a4 4 0 0 1 0 5.6l-2 2a4 4 0 0 1-5.6-5.6"></path></symbol>
    <symbol id="ic-route" viewBox="0 0 24 24"><circle cx="6" cy="19" r="2.2"></circle><circle cx="18" cy="5" r="2.2"></circle><path d="M6 16.8V13a4 4 0 0 1 4-4h2a4 4 0 0 0 4-4"></path></symbol>
    <symbol id="ic-book" viewBox="0 0 24 24"><path d="M4 5.5A2 2 0 0 1 6 3.5h6V19H6a2 2 0 0 0-2 2z"></path><path d="M20 5.5A2 2 0 0 0 18 3.5h-6V19h6a2 2 0 0 1 2 2z"></path></symbol>
    <symbol id="ic-trash" viewBox="0 0 24 24"><path d="M4 7h16"></path><path d="M9 7V4.5h6V7"></path><path d="M6 7l1 13h10l1-13"></path></symbol>
    <symbol id="ic-refresh" viewBox="0 0 24 24"><path d="M4 11a8 8 0 0 1 14-5l2 2"></path><path d="M20 13a8 8 0 0 1-14 5l-2-2"></path><path d="M18 4v5h-5"></path><path d="M6 20v-5h5"></path></symbol>
    <symbol id="ic-chevron" viewBox="0 0 24 24"><path d="M6 9l6 6 6-6"></path></symbol>
    <symbol id="ic-power" viewBox="0 0 24 24"><path d="M12 3v8"></path><path d="M6.3 7a8 8 0 1 0 11.4 0"></path></symbol>
    <symbol id="ic-wifi" viewBox="0 0 24 24"><path d="M5 9a11 11 0 0 1 14 0"></path><path d="M8 12.5a6.5 6.5 0 0 1 8 0"></path><circle cx="12" cy="17" r="1" fill="currentColor" stroke="none"></circle></symbol>
    <symbol id="ic-shield" viewBox="0 0 24 24"><path d="M12 3l8 3.2v5.3c0 5-3.4 8.1-8 9.5-4.6-1.4-8-4.5-8-9.5V6.2z"></path></symbol>
  </defs>
</svg>

<div class="app">

  <header class="topbar">
    <div class="topbar-id">
      <div class="topbar-badge"><svg class="icon"><use href="#ic-shield"></use></svg></div>
      <div>
        <div class="topbar-title">گیت‌وی خانه</div>
        <div class="topbar-sub">وای‌فای خانه متصل</div>
      </div>
    </div>
    <div class="topbar-conn">
      <span class="dot live"></span>
      فعال
    </div>
  </header>

  <main>

    <!-- ===================== تب وضعیت ===================== -->
    <section id="tab-status" class="tab-panel active" aria-labelledby="nav-status">
      <h1 class="page-title">وضعیت کلی</h1>

      <div class="hero">
        <div class="hero-top">
          <div class="hero-state">
            <span class="hero-state-dot" id="vpn-state-dot"></span>
            <div class="hero-state-text" id="vpn-state-text">
              VPN فعال و پایدار
              <small>آخرین بررسی: —</small>
            </div>
          </div>
          <button class="hero-refresh" id="btn-refresh-status" type="button">
            <svg class="icon"><use href="#ic-refresh"></use></svg>
            به‌روزرسانی وضعیت
          </button>
        </div>

        <div class="hero-grid">
          <div class="hero-stat">
            <div class="hero-stat-label">آیپی خروجی</div>
            <div class="hero-stat-value mono num" id="stat-outbound-ip">—</div>
          </div>
          <div class="hero-stat">
            <div class="hero-stat-label">نود فعال</div>
            <div class="hero-stat-value" id="stat-active-node">—</div>
          </div>
          <div class="hero-stat">
            <div class="hero-stat-label">تعداد نودها</div>
            <div class="hero-stat-value"><span class="num" id="stat-node-count">۰</span></div>
          </div>
          <div class="hero-stat">
            <div class="hero-stat-label">حالت مسیریابی</div>
            <div class="hero-stat-value" id="stat-routing-mode">خودکار</div>
          </div>
        </div>

        <div class="health-list" id="service-health-list">
        </div>
      </div>

      <div class="card">
        <h2>حالت مسیریابی</h2>
        <div class="segmented" id="routing-mode-group" role="radiogroup" aria-label="حالت مسیریابی">
          <div class="segmented-thumb" aria-hidden="true"></div>
          <button type="button" role="radio" aria-checked="true" data-mode="auto" id="mode-auto">خودکار</button>
          <button type="button" role="radio" aria-checked="false" data-mode="stable" id="mode-stable">پایدارترین نود</button>
          <button type="button" role="radio" aria-checked="false" data-mode="manual" id="mode-manual">دستی</button>
        </div>
        <p class="hint" style="margin-top:12px;margin-bottom:0;" id="routing-mode-desc">
          در حالت خودکار، گیتوی همیشه نودی با کمترین پینگ لحظه‌ای را انتخاب می‌کند.
        </p>

        <div class="manual-picker" id="manual-picker">
          <div class="field">
            <label for="manual-node-select">انتخاب نود ثابت</label>
            <div class="select-wrap">
              <svg class="icon"><use href="#ic-chevron"></use></svg>
              <select id="manual-node-select" name="manual-node-select"></select>
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>تعمیر و نگهداری</h2>
        <div class="btn-row">
          <div>
            <button class="btn btn-ghost" id="btn-restart-services" type="button">
              <svg class="icon"><use href="#ic-power"></use></svg>
              ری‌استارت سرویس‌ها
            </button>
            <span class="btn-time" id="restart-services-time">آخرین ری‌استارت: —</span>
          </div>
          <div>
            <button class="btn btn-ghost" id="btn-remeasure-latency" type="button">
              <svg class="icon"><use href="#ic-pulse"></use></svg>
              سنجش دوباره تاخیر نودها
            </button>
            <span class="btn-time" id="remeasure-latency-time">آخرین سنجش: —</span>
          </div>
        </div>
      </div>
    </section>

    <!-- ===================== تب نودها ===================== -->
    <section id="tab-nodes" class="tab-panel" aria-labelledby="nav-nodes">
      <h1 class="page-title">نودها</h1>
      <p class="page-lede"><span class="num" id="nodes-summary-count">۰</span> نود یافت شد. تاخیر هر نود به‌صورت دوره‌ای سنجیده می‌شود.</p>

      <ul class="node-list" id="node-list">
      </ul>
    </section>

    <!-- ===================== تب اشتراک‌ها ===================== -->
    <section id="tab-subs" class="tab-panel" aria-labelledby="nav-subs">
      <h1 class="page-title">اشتراک‌ها و نودها</h1>

      <div class="card">
        <h2>افزودن اشتراک جدید</h2>
        <form id="form-add-subscription">
          <div class="field">
            <label for="sub-url">آدرس اشتراک (URL)</label>
            <input type="url" id="sub-url" name="sub-url" placeholder="https://example.com/sub/abc123" dir="ltr" required="">
          </div>
          <div class="field">
            <label for="sub-name">نام اختیاری</label>
            <input type="text" id="sub-name" name="sub-name" placeholder="مثلاً: اشتراک اصلی">
          </div>
          <button type="submit" class="btn btn-primary">افزودن اشتراک</button>
        </form>
      </div>

      <div class="card">
        <h2>اشتراک‌های موجود</h2>
        <p class="hint">بروزرسانی خودکار هر ۳ ساعت فعال است.</p>
        <button class="btn btn-primary" id="btn-refresh-all-subs" type="button">بروزرسانی همه اشتراک‌ها</button>
        <span class="btn-time" id="refresh-all-subs-time">آخرین بروزرسانی: —</span>
        <ul class="sub-list" id="subscription-list">
      </ul>
      </div>

      <div class="card">
        <h2>افزودن لینک نود</h2>
        <p class="hint">لینک‌های VLESS، VMess یا Trojan را وارد کنید. برای افزودن چندتایی، هر لینک را در یک خط جدید بنویسید.</p>
        <div class="field">
          <label for="node-links">لینک(های) نود</label>
          <textarea id="node-links" name="node-links" rows="4" placeholder="vless://...
vmess://...
trojan://..." dir="ltr"></textarea>
        </div>
        <button class="btn btn-primary" id="btn-add-node-links" type="button">افزودن نود(ها)</button>
      </div>
    </section>

    <!-- ===================== تب مسیریابی / بای‌پس ===================== -->
    <section id="tab-routing" class="tab-panel" aria-labelledby="nav-routing">
      <h1 class="page-title">سایت‌های مستقیم</h1>
      <p class="page-lede">دامنه‌هایی که می‌خواهید بدون عبور از VPN باز شوند.</p>

      <div class="domain-note">
        <svg class="icon icon-sm"><use href="#ic-wifi"></use></svg>
        <span>همه‌ی سایت‌های ایرانی به‌صورت خودکار و مستقیم (بدون VPN) باز می‌شوند. این لیست فقط برای دامنه‌های غیرایرانی است که می‌خواهید مستقیم بمانند.</span>
      </div>

      <div class="card">
        <h2>افزودن دامنه</h2>
        <form id="form-add-direct-domain">
          <div class="input-row">
            <input type="text" id="direct-domain-input" name="direct-domain-input" placeholder="example.com" dir="ltr">
            <button type="submit" class="btn btn-primary">افزودن</button>
          </div>
        </form>
      </div>

      <div class="card">
        <h2>لیست دامنه‌های مستقیم</h2>
        <ul class="domain-list" id="direct-domain-list">
      </ul>
      </div>
    </section>

    <!-- ===================== تب راهنما ===================== -->
    <section id="tab-guide" class="tab-panel" aria-labelledby="nav-guide">
      <h1 class="page-title">راهنمای اتصال</h1>
      <p class="page-lede">آموزش قدم‌به‌قدم وصل‌کردن گوشی به گیت‌وی خانه.</p>

      <div class="card" id="guide-content">
                <ul class="guide-steps">
          <li class="guide-step">
            <span class="guide-step-num"></span>
            <div class="guide-step-body">
              <h3>ایده کلی</h3>
              <p>گوشی به‌جای اینکه مستقیم به اینترنت برود، همه ترافیکش را از این دستگاه رد می‌کند و دستگاه هم آن را از طریق VPN می‌فرستد. هیچ اپی روی گوشی لازم نیست — فقط تنظیم وای‌فای عوض می‌شود.</p>
            </div>
          </li>
          <li class="guide-step">
            <span class="guide-step-num"></span>
            <div class="guide-step-body">
              <h3>قدم ۱ — به وای‌فای خانه وصل شو</h3>
              <p>وای‌فای خانه را انتخاب کن؛ ۲٫۴ یا ۵ گیگاهرتز فرقی نمی‌کند، هر دو روی یک شبکه‌اند.</p>
            </div>
          </li>
          <li class="guide-step">
            <span class="guide-step-num"></span>
            <div class="guide-step-body">
              <h3>قدم ۲ — تنظیمات IP را استاتیک کن</h3>
              <p>اندروید: تنظیمات ← Wi-Fi ← نگه داشتن روی شبکه ← Modify network ← Advanced options ← IP settings: Static. آیفون: تنظیمات ← Wi-Fi ← دکمه ⓘ کنار شبکه ← Configure IP: Manual.</p>
            </div>
          </li>
          <li class="guide-step">
            <span class="guide-step-num"></span>
            <div class="guide-step-body">
              <h3>قدم ۳ — این مقادیر را وارد کن</h3>
              <p>IP address: <b class="num" dir="ltr">__PHONE1__</b> (گوشی خودت؛ برای بقیه اعضای خانواده __PHONE2__ ، __PHONE3__ ، __PHONE4__ — هر گوشی یک عدد متفاوت)<br>Gateway: <b class="num" dir="ltr">__LAN_IP__</b><br>DNS: <b class="num" dir="ltr">__LAN_IP__</b><br>Network prefix length: ۲۴<br>Proxy: ‏None‏ (پروکسی قدیمی ۷۸۹۰ را حذف کن)</p>
            </div>
          </li>
          <li class="guide-step">
            <span class="guide-step-num"></span>
            <div class="guide-step-body">
              <h3>قدم ۴ — ذخیره و تست</h3>
              <p>ذخیره کن، بعد مرورگر را باز کن و یک سایت خارجی و یک سایت ایرانی را امتحان کن. یوتیوب هم باید بدون بافر طولانی باز شود.</p>
            </div>
          </li>
          <li class="guide-step">
            <span class="guide-step-num"></span>
            <div class="guide-step-body">
              <h3>اگر اینترنت گوشی قطع شد</h3>
              <p>۱) در همین پنل دکمه «ری‌استارت سرویس‌ها» را بزن ۲) دستگاه را ری‌استارت کن ۳) اگر هنوز درست نشد، وای‌فای گوشی را به DHCP برگردان.</p>
            </div>
          </li>
          <li class="guide-step">
            <span class="guide-step-num"></span>
            <div class="guide-step-body">
              <h3>هر بخش پنل چه کار می‌کند؟</h3>
              <p>وضعیت: سلامت سرویس‌ها و حالت روتینگ · نودها: لیست و تاخیر هر نود · اشتراک‌ها: اضافه کردن اشتراک و لینک نود · مسیریابی: سایت‌هایی که مستقیم می‌روند · راهنما: همین آموزش.</p>
            </div>
          </li>
          <li class="guide-step">
            <span class="guide-step-num"></span>
            <div class="guide-step-body">
              <h3>نکته‌ها</h3>
              <p>تا وقتی دستگاه خاموش یا در خواب است، گوشی اینترنت ندارد. تماس صوتی تلگرام (UDP) از گیت‌وی رد نمی‌شود. پنل فقط از داخل وای‌فای خانه باز می‌شود.</p>
            </div>
          </li>
        </ul>
      </div>
    </section>

  </main>

  <nav class="bottom-nav" aria-label="پیمایش اصلی">
    <button class="nav-btn" id="nav-status" data-tab="tab-status" aria-current="true" type="button">
      <svg class="icon"><use href="#ic-pulse"></use></svg>
      وضعیت
    </button>
    <button class="nav-btn" id="nav-nodes" data-tab="tab-nodes" aria-current="false" type="button">
      <svg class="icon"><use href="#ic-server"></use></svg>
      نودها
    </button>
    <button class="nav-btn" id="nav-subs" data-tab="tab-subs" aria-current="false" type="button">
      <svg class="icon"><use href="#ic-link"></use></svg>
      اشتراک‌ها
    </button>
    <button class="nav-btn" id="nav-routing" data-tab="tab-routing" aria-current="false" type="button">
      <svg class="icon"><use href="#ic-route"></use></svg>
      مسیریابی
    </button>
    <button class="nav-btn" id="nav-guide" data-tab="tab-guide" aria-current="false" type="button">
      <svg class="icon"><use href="#ic-book"></use></svg>
      راهنما
    </button>
  </nav>

</div>

<div class="toast" id="toast" role="status" aria-live="polite">
  <span class="dot"></span>
  <span id="toast-text"></span>
</div>

<script>
  // ---------- helpers ----------
  function $(id){ return document.getElementById(id); }
  function esc(s){
    return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){
      return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];
    });
  }
  function toFa(n){
    var fa = ['۰','۱','۲','۳','۴','۵','۶','۷','۸','۹'];
    return String(n).replace(/[0-9]/g, function(d){ return fa[d]; });
  }
  async function api(path, method, body){
    var r = await fetch(path, {
      method: method || 'GET',
      headers: {'Content-Type': 'application/json'},
      body: body ? JSON.stringify(body) : undefined
    });
    return r.json();
  }

  // ---------- toast ----------
  var toastEl = document.getElementById('toast');
  var toastTextEl = document.getElementById('toast-text');
  var toastTimer = null;
  function showToast(msg, isError){
    toastTextEl.textContent = msg;
    toastEl.classList.toggle('err', !!isError);
    toastEl.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function(){ toastEl.classList.remove('show'); }, 2600);
  }

  // ---------- tab navigation ----------
  var navButtons = document.querySelectorAll('.nav-btn');
  var panels = document.querySelectorAll('.tab-panel');
  navButtons.forEach(function(btn){
    btn.addEventListener('click', function(){
      navButtons.forEach(function(b){ b.setAttribute('aria-current','false'); });
      panels.forEach(function(p){ p.classList.remove('active'); });
      btn.setAttribute('aria-current','true');
      document.getElementById(btn.getAttribute('data-tab')).classList.add('active');
      window.scrollTo({top:0, behavior:'instant'});
    });
  });

  // ---------- routing mode ----------
  var modeGroup = document.getElementById('routing-mode-group');
  var modeButtons = modeGroup.querySelectorAll('[role="radio"]');
  var manualPicker = document.getElementById('manual-picker');
  var MODE_FA = {auto:'خودکار', stable:'پایدارترین نود', manual:'دستی'};
  var MODE_DESC = {
    auto:'در حالت خودکار، گیتوی همیشه نودی با کمترین پینگ لحظه‌ای را انتخاب می‌کند.',
    stable:'در این حالت، گیتوی نودی را انتخاب می‌کند که در طول زمان کمترین نوسان و قطعی را داشته باشد.',
    manual:'در حالت دستی، همیشه از نود انتخابی شما استفاده می‌شود، حتی اگر تاخیر بیشتری داشته باشد.'
  };
  var MODE_ORDER = ['auto','stable','manual'];
  function setModeUI(mode){
    var idx = MODE_ORDER.indexOf(mode);
    if(idx < 0) idx = 0;
    modeButtons.forEach(function(b, i){ b.setAttribute('aria-checked', i === idx ? 'true' : 'false'); });
    modeGroup.style.setProperty('--active-index', idx);
    document.getElementById('stat-routing-mode').textContent = MODE_FA[MODE_ORDER[idx]];
    document.getElementById('routing-mode-desc').textContent = MODE_DESC[MODE_ORDER[idx]];
    manualPicker.classList.toggle('visible', MODE_ORDER[idx] === 'manual');
  }
  async function applyMode(mode, node){
    var body = {mode: mode};
    if(node) body.node = node;
    var r = await api('/api/set-mode', 'POST', body);
    if(r.error){ showToast(r.error, true); return; }
    showToast(r.message || 'حالت اعمال شد');
    load();
  }
  modeButtons.forEach(function(btn){
    btn.addEventListener('click', function(){
      var mode = btn.getAttribute('data-mode');
      setModeUI(mode);
      if(mode === 'manual'){
        var sel = document.getElementById('manual-node-select');
        applyMode('manual', sel.value || null);
      } else {
        applyMode(mode);
      }
    });
  });
  document.getElementById('manual-node-select').addEventListener('change', function(e){
    applyMode('manual', e.target.value);
  });

  // ---------- latency ----------
  function latLevel(ms){
    if(ms == null) return 'bad';
    if(ms < 220) return 'good';
    if(ms < 400) return 'mid';
    return 'bad';
  }
  function latHTML(ms){
    if(ms == null){
      return '<span class="latency-value bad">قطع</span>' +
        '<div class="latency-bar"><span class="bad" style="width:0%"></span></div>';
    }
    var lv = latLevel(ms);
    var w = Math.min(100, Math.round(ms / 2.4));
    return '<span class="latency-value ' + lv + '"><span class="num">' + ms + '</span> ms</span>' +
      '<div class="latency-bar"><span class="' + lv + '" style="width:' + w + '%"></span></div>';
  }

  // ---------- renderers ----------
  function nodeName(n){ return n.name || n.tag; }

  function renderNodes(s){
    var list = document.getElementById('node-list');
    list.innerHTML = '';
    s.nodes.forEach(function(n){
      var li = document.createElement('li');
      li.className = 'node-item' + (s.active_node === n.tag ? ' is-active' : '');
      li.setAttribute('data-node-id', n.tag);
      var srcChip = n.source === 'sub' ? '<span class="chip-muted">اشتراک</span>'
        : (n.source === 'panel' ? '<span class="chip-muted">دستی</span>' : '');
      var activeChip = s.active_node === n.tag ? '<span class="chip-active">فعال</span>' : '';
      var dot = n.latency != null ? ' on' : '';
      var delBtn = n.source !== 'v2rayN'
        ? '<button class="btn-icon" data-action="delete-node" aria-label="حذف نود ' + esc(nodeName(n)) + '" type="button">' +
          '<svg class="icon icon-sm"><use href="#ic-trash"></use></svg></button>' : '';
      li.innerHTML =
        '<div class="node-main"><span class="node-status-dot' + dot + '"></span>' +
        '<div class="node-info"><div class="node-name-row"><span class="node-name">' + esc(nodeName(n)) + '</span>' + activeChip + srcChip + '</div>' +
        '<div class="node-sub">' + esc((n.protocol || '').toUpperCase()) + ' • ' + esc(n.host) + ':' + esc(n.port) + '</div></div></div>' +
        '<div class="node-meta"><div class="latency-wrap">' + latHTML(n.latency) + '</div>' + delBtn + '</div>';
      list.appendChild(li);
    });
    document.getElementById('stat-node-count').textContent = toFa(s.nodes.length);
    document.getElementById('nodes-summary-count').textContent = toFa(s.nodes.length);
  }

  function renderSubs(s){
    var list = document.getElementById('subscription-list');
    list.innerHTML = '';
    var lsr = document.getElementById('refresh-all-subs-time');
    if(lsr){
      lsr.textContent = 'آخرین بروزرسانی: ' + (s.last_sub_refresh ? toFa(s.last_sub_refresh) : '—') + (s.last_sub_refresh_auto ? ' (خودکار)' : '');
    }
    s.subscriptions.forEach(function(sub){
      var li = document.createElement('li');
      li.className = 'sub-item';
      li.setAttribute('data-sub-id', sub.id);
      li.innerHTML =
        '<div class="sub-main"><div class="sub-name">' + esc(sub.name) + '</div>' +
        '<span class="sub-url num" dir="ltr">' + esc(sub.url) + '</span>' +
        '<div class="sub-meta"><span>' + toFa(sub.node_count) + ' نود</span><span>·</span><span>به‌روزرسانی: ' + esc(sub.updated || '—') + '</span></div></div>' +
        '<div class="sub-actions">' +
        '<button class="btn-icon refresh" data-action="refresh-sub" aria-label="تازه‌سازی ' + esc(sub.name) + '" type="button"><svg class="icon icon-sm"><use href="#ic-refresh"></use></svg></button>' +
        '<button class="btn-icon" data-action="delete-sub" aria-label="حذف ' + esc(sub.name) + '" type="button"><svg class="icon icon-sm"><use href="#ic-trash"></use></svg></button>' +
        '</div>';
      list.appendChild(li);
    });
  }

  function renderSplits(s){
    var list = document.getElementById('direct-domain-list');
    list.innerHTML = '';
    s.split_domains.forEach(function(d){
      var li = document.createElement('li');
      li.className = 'domain-item';
      li.setAttribute('data-domain', d);
      li.innerHTML = '<span class="num" dir="ltr">' + esc(d) + '</span>' +
        '<button class="btn-icon" data-action="delete-domain" aria-label="حذف ' + esc(d) + '" type="button">' +
        '<svg class="icon icon-sm"><use href="#ic-trash"></use></svg></button>';
      list.appendChild(li);
    });
  }

  var SVC_FA = {
    'xray-lan': 'سرویس هسته پروکسی (xray-lan)',
    'doh-forwarder': 'فورواردر DNS (DoH)',
    'pihole-FTL': 'Pi-hole'
  };
  function renderHealth(s){
    var list = document.getElementById('service-health-list');
    list.innerHTML = '';
    var allOk = true;
    Object.keys(SVC_FA).forEach(function(k){
      var ok = (s.services || {})[k] === 'active';
      if(!ok) allOk = false;
      var row = document.createElement('div');
      row.className = 'health-row';
      row.innerHTML = '<span class="health-row-name">' + esc(SVC_FA[k]) + '</span>' +
        '<span class="badge ' + (ok ? 'ok' : 'bad') + '">' + (ok ? 'سالم' : 'مشکل') + '</span>';
      list.appendChild(row);
    });
    return allOk;
  }

  // ---------- load ----------
  var current = null;
  async function load(){
    try{
      var s = await api('/api/status');
      if(s.error){ showToast(s.error, true); return; }
      current = s;
      var allOk = renderHealth(s);
      document.getElementById('vpn-state-dot').classList.toggle('bad', !allOk);
      var stateText = document.getElementById('vpn-state-text');
      stateText.childNodes[0].textContent = allOk ? 'VPN فعال و پایدار' : 'مشکلی در سرویس‌ها هست';
      stateText.querySelector('small').textContent = 'آخرین بررسی: ' + (s.last_check || '—');
      var conn = document.querySelector('.topbar-conn');
      conn.classList.toggle('bad', !allOk);
      conn.lastChild.textContent = allOk ? ' فعال' : ' مشکل';
      document.getElementById('stat-outbound-ip').textContent = s.egress_ip || '—';
      var activeNode = null;
      s.nodes.forEach(function(n){ if(n.tag === s.active_node) activeNode = n; });
      document.getElementById('stat-active-node').textContent = activeNode ? nodeName(activeNode) : (s.active_node || '—');
      setModeUI(s.mode || 'auto');
      var sel = document.getElementById('manual-node-select');
      sel.innerHTML = '';
      s.nodes.forEach(function(n){
        var o = document.createElement('option');
        o.value = n.tag;
        o.textContent = nodeName(n) + (n.latency != null ? ' (' + n.latency + 'ms)' : '');
        sel.appendChild(o);
      });
      if(s.manual_node) sel.value = s.manual_node;
      renderNodes(s);
      renderSubs(s);
      renderSplits(s);
    }catch(e){
      showToast('خطا در ارتباط با پنل', true);
    }
  }

  // ---------- node delete ----------
  document.getElementById('node-list').addEventListener('click', async function(e){
    var btn = e.target.closest('[data-action="delete-node"]');
    if(!btn) return;
    var li = btn.closest('.node-item');
    var name = li.querySelector('.node-name').textContent;
    var tag = li.getAttribute('data-node-id');
    if(!confirm('نود «' + name + '» حذف شود؟')) return;
    var r = await api('/api/delete-node', 'POST', {tag: tag});
    if(r.error){ showToast(r.error, true); return; }
    showToast(r.message || 'نود حذف شد');
    load();
  });

  // ---------- latency remeasure ----------
  document.getElementById('btn-remeasure-latency').addEventListener('click', async function(){
    var btn = this;
    btn.disabled = true;
    var original = btn.innerHTML;
    btn.innerHTML = '<svg class="icon"><use href="#ic-refresh"></use></svg> در حال سنجش...';
    try{
      var r = await api('/api/refresh', 'POST', {});
      if(r.error){ showToast(r.error, true); }
      else { showToast(r.message || 'تاخیرها تازه شد'); load(); }
    }catch(e){ showToast('خطا در ارتباط با پنل', true); }
    btn.disabled = false;
    btn.innerHTML = original;
    document.getElementById('remeasure-latency-time').textContent = 'آخرین سنجش: همین الان';
  });

  // ---------- restart services ----------
  document.getElementById('btn-restart-services').addEventListener('click', async function(){
    var btn = this;
    btn.disabled = true;
    var original = btn.innerHTML;
    btn.innerHTML = '<svg class="icon"><use href="#ic-power"></use></svg> در حال ری‌استارت...';
    try{
      var r = await api('/api/repair', 'POST', {});
      if(r.error){ showToast(r.error, true); }
      else { showToast(r.message || 'سرویس‌ها ری‌استارت شدند'); load(); }
    }catch(e){ showToast('خطا در ارتباط با پنل', true); }
    btn.disabled = false;
    btn.innerHTML = original;
    document.getElementById('restart-services-time').textContent = 'آخرین ری‌استارت: همین الان';
  });

  // ---------- status refresh ----------
  document.getElementById('btn-refresh-status').addEventListener('click', function(){
    load();
    showToast('وضعیت به‌روزرسانی شد');
  });

  // ---------- add subscription ----------
  document.getElementById('form-add-subscription').addEventListener('submit', async function(e){
    e.preventDefault();
    var url = document.getElementById('sub-url').value.trim();
    var name = document.getElementById('sub-name').value.trim();
    if(!url) return;
    var r = await api('/api/add-subscription', 'POST', {url: url, name: name});
    if(r.error){ showToast(r.error, true); return; }
    this.reset();
    showToast(r.message || 'اشتراک افزوده شد');
    load();
  });

  // ---------- subscription list actions ----------
  document.getElementById('subscription-list').addEventListener('click', async function(e){
    var refreshBtn = e.target.closest('[data-action="refresh-sub"]');
    var deleteBtn = e.target.closest('[data-action="delete-sub"]');
    if(refreshBtn){
      var li = refreshBtn.closest('.sub-item');
      var r = await api('/api/refresh-subscription', 'POST', {id: li.getAttribute('data-sub-id')});
      if(r.error){ showToast(r.error, true); return; }
      showToast(r.message || 'اشتراک تازه‌سازی شد');
      load();
    }
    if(deleteBtn){
      var li2 = deleteBtn.closest('.sub-item');
      var name = li2.querySelector('.sub-name').textContent;
      if(!confirm('اشتراک «' + name + '» و همه نودهایش حذف شود؟')) return;
      var r2 = await api('/api/delete-subscription', 'POST', {id: li2.getAttribute('data-sub-id')});
      if(r2.error){ showToast(r2.error, true); return; }
      showToast(r2.message || 'اشتراک حذف شد');
      load();
    }
  });

  // ---------- refresh all subscriptions ----------
  document.getElementById('btn-refresh-all-subs').addEventListener('click', async function(){
    var btn = this;
    btn.disabled = true;
    var original = btn.innerHTML;
    btn.innerHTML = '<svg class="icon"><use href="#ic-refresh"></use></svg> در حال بروزرسانی...';
    try{
      var r = await api('/api/refresh-all-subscriptions', 'POST', {});
      if(r.error){ showToast(r.error, true); }
      else { showToast(r.message || 'اشتراک‌ها تازه شدند'); load(); }
    }catch(e){ showToast('خطا در ارتباط با پنل', true); }
    btn.disabled = false;
    btn.innerHTML = original;
  });

  // ---------- add node links ----------
  document.getElementById('btn-add-node-links').addEventListener('click', async function(){
    var raw = document.getElementById('node-links').value.trim();
    if(!raw){ showToast('لینکی وارد نشده است', true); return; }
    var r = await api('/api/add-node', 'POST', {links: raw});
    if(r.error){ showToast(r.error, true); return; }
    document.getElementById('node-links').value = '';
    showToast(r.message || 'نودها اضافه شدند');
    load();
  });

  // ---------- add / delete direct domain ----------
  document.getElementById('form-add-direct-domain').addEventListener('submit', async function(e){
    e.preventDefault();
    var input = document.getElementById('direct-domain-input');
    var domain = input.value.trim().toLowerCase();
    if(!domain) return;
    var r = await api('/api/add-split', 'POST', {domain: domain});
    if(r.error){ showToast(r.error, true); return; }
    input.value = '';
    showToast(r.message || 'دامنه افزوده شد');
    load();
  });

  document.getElementById('direct-domain-list').addEventListener('click', async function(e){
    var btn = e.target.closest('[data-action="delete-domain"]');
    if(!btn) return;
    var li = btn.closest('.domain-item');
    var domain = li.getAttribute('data-domain');
    var r = await api('/api/delete-split', 'POST', {domain: domain});
    if(r.error){ showToast(r.error, true); return; }
    showToast(r.message || 'دامنه حذف شد');
    load();
  });

  load();
  setInterval(load, 30000);
</script>


</body></html>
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
            elif self.path == "/api/refresh-all-subscriptions":
                self._json(refresh_all_subscriptions())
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
        "last_sub_refresh": state.get("last_sub_refresh"),
        "last_sub_refresh_auto": state.get("last_sub_refresh_auto"),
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
    threading.Thread(target=sub_refresh_loop, daemon=True).start()
    threading.Thread(target=lambda: (time.sleep(10), measure_latency(current_nodes())),
                     daemon=True).start()
    print(f"panel listening on {BIND}:{PORT}", flush=True)
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
