#!/usr/bin/env python3
"""Build 127.0.0.1:10808 xray config from the panel-built LAN config.

The v2rayN GUI config goes stale when server IPs rotate; the panel
refreshes its subscription and rebuilds xray-lan-config.json, so derive
the local proxy from that instead. Runs as ExecStartPre on every start.
"""
import copy, json, os

SRC = "/home/imyou/proxy-mint-setup/xray-lan-config.json"
DST = "/home/imyou/.config/v2rayn-xray/config.json"

cfg = json.load(open(SRC, encoding="utf-8"))
cfg["inbounds"] = [{
    "tag": "socks",
    "listen": "127.0.0.1",
    "port": 10808,
    "protocol": "mixed",
    "settings": {"auth": "noauth", "udp": True, "allowTransparent": False},
    "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
}]
os.makedirs(os.path.dirname(DST), exist_ok=True)
with open(DST, "w", encoding="utf-8") as f:
    json.dump(cfg, f, ensure_ascii=False)
os.chmod(DST, 0o600)
print("built", DST, "outbounds:", len(cfg.get("outbounds", [])))
