#!/usr/bin/env python3
"""Build /etc/home-proxy/config.json for the home proxy gateway.

Merges the base nodes installed by install.sh (/etc/home-proxy/
base-nodes.json) with nodes added through the panel
(panel-nodes.json) and honours the panel's routing mode
(panel-state.json): auto = leastPing balancer, manual/stable = one
fixed node. Node tags must start with "proxy" so the balancer's
selector and the observatory pick them up.

Prints only node names/tags — never keys or UUIDs.
Usage: python3 build-xray.py   (writes config.json atomically)
"""
import json, copy, os

CONF_DIR = "/etc/home-proxy"
BASE_NODES = os.path.join(CONF_DIR, "base-nodes.json")
PANEL_NODES = os.path.join(CONF_DIR, "panel-nodes.json")
PANEL_STATE = os.path.join(CONF_DIR, "panel-state.json")
NETWORK_CONF = os.path.join(CONF_DIR, "network.conf")
OUT = os.path.join(CONF_DIR, "config.json")


# Split tunnel: Iranian sites go direct (no VPN). There is NO plain
# "geosite:ir" in the standard geosite.dat (verified by parsing the
# file: only CATEGORY-*-IR lists exist), so the Iran list is the union
# of all CATEGORY-*-IR lists plus a regexp catch-all for the .ir TLD.
# geoip:ir (Iranian IPs) works with the standard geoip.dat.
IR_GEOSITES = [
    "geosite:CATEGORY-IR", "geosite:CATEGORY-ADS-IR",
    "geosite:CATEGORY-BANK-IR", "geosite:CATEGORY-BOURSE-IR",
    "geosite:CATEGORY-EDUCATION-IR", "geosite:CATEGORY-FORUMS-IR",
    "geosite:CATEGORY-GOV-IR", "geosite:CATEGORY-INSURANCE-IR",
    "geosite:CATEGORY-MEDIA-IR", "geosite:CATEGORY-NEWS-IR",
    "geosite:CATEGORY-PAYMENT-IR", "geosite:CATEGORY-SCHOLAR-IR",
    "geosite:CATEGORY-SHOPPING-IR", "geosite:CATEGORY-SOCIAL-MEDIA-IR",
    "geosite:CATEGORY-TECH-IR", "geosite:CATEGORY-TRAVEL-IR",
]
IR_DOMAINS = IR_GEOSITES + ["regexp:\\.ir$"]

# Foreign sites that are NOT filtered in Iran go direct too (no VPN) —
# there is no point routing them through the VPN. This is a curated
# starting list; the user can add more domains in the panel's Split
# tunnel section (they go direct as well). Google is the explicit
# exception: it stays on the VPN (see the routing rule below).
FOREIGN_DIRECT = [
    "wikipedia.org", "wikimedia.org",
    "github.com", "githubusercontent.com", "gitlab.com",
    "microsoft.com", "live.com", "office.com", "outlook.com",
    "apple.com", "icloud.com",
    "amazon.com",
    "cloudflare.com",
    "stackoverflow.com", "stackexchange.com",
    "npmjs.com", "npmjs.org", "pypi.org", "pythonhosted.org",
    "docker.com",
    "mozilla.org",
    "ubuntu.com", "debian.org", "kernel.org", "linux.org",
    "arxiv.org", "openstreetmap.org", "archive.org",
    "duckduckgo.com", "bing.com", "yandex.com", "yandex.ru",
]
FOREIGN_DIRECT_DOMAINS = ["domain:" + d for d in FOREIGN_DIRECT]


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def network():
    conf = {}
    try:
        for line in open(NETWORK_CONF, encoding="utf-8"):
            if "=" in line:
                k, v = line.strip().split("=", 1)
                conf[k.strip()] = v.strip()
    except Exception:
        pass
    return conf


def main():
    outbounds = []
    base = load_json(BASE_NODES, [])
    print("base nodes:", [o.get("tag") for o in base])
    outbounds += copy.deepcopy(base)
    entries = load_json(PANEL_NODES, [])
    panel = [e["outbound"] for e in entries if "outbound" in e]
    print("panel nodes:", [o.get("tag") for o in panel])
    outbounds += copy.deepcopy(panel)
    outbounds += [
        {"protocol": "freedom", "tag": "direct"},
        {"protocol": "blackhole", "tag": "block"},
    ]
    node_tags = [o.get("tag") for o in outbounds
                 if o.get("protocol") in ("vless", "vmess", "trojan",
                                          "shadowsocks")]
    if not node_tags:
        raise SystemExit("no proxy nodes found — add a subscription or "
                         "links in the panel first")

    mode = "auto"
    fixed_node = None
    state = load_json(PANEL_STATE, {})
    mode = state.get("mode", "auto")
    if mode == "manual":
        fixed_node = state.get("manual_node")
    elif mode == "stable":
        fixed_node = state.get("stable_node")
    # Split tunnel: domains the user added in the panel — these go
    # direct (no VPN), in addition to all Iranian sites.
    split_domains = [d for d in state.get("split_domains", [])
                     if isinstance(d, str) and d]
    if fixed_node not in node_tags:
        if mode != "auto":
            print("fixed node", fixed_node, "not found, falling back to auto")
        mode, fixed_node = "auto", None
    print("mode:", mode, "fixed node:", fixed_node,
          "split domains:", split_domains)

    net = network()
    router = net.get("ROUTER_IP", "192.168.1.1")

    cfg = {
        "log": {"loglevel": "warning"},
        "dns": {
            # Hosts so the DoH hostnames resolve without the (possibly
            # hijacked) plain DNS of the local network.
            "hosts": {
                "dns.google": ["8.8.8.8", "8.8.4.4"],
                "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
            },
            "servers": [
                {"address": router, "domains": ["geosite:private"],
                 "skipFallback": True},
                {"address": "https://dns.google/dns-query",
                 "domains": ["geosite:google"], "skipFallback": True},
                # Split tunnel: Iranian sites + the user's own split
                # list resolve via the ISP DNS directly (correct
                # Iranian IPs, no VPN round-trip).
                {"address": router,
                 "domains": IR_DOMAINS +
                            ["domain:" + d for d in split_domains] +
                            FOREIGN_DIRECT_DOMAINS,
                 "skipFallback": True},
                {"address": "https://dns.google/dns-query"},
            ],
            "queryStrategy": "UseIPv4",
        },
        "inbounds": [
            {
                "tag": "http-lan", "port": 7890, "listen": "0.0.0.0",
                "protocol": "http",
                "sniffing": {"enabled": True,
                             "destOverride": ["http", "tls"]},
                "settings": {"allowTransparent": False},
            },
            {
                "tag": "socks-lan", "port": 7891, "listen": "0.0.0.0",
                "protocol": "socks",
                "sniffing": {"enabled": True,
                             "destOverride": ["http", "tls"]},
                "settings": {"auth": "noauth", "udp": True,
                             "allowTransparent": False},
            },
            # Transparent gateway for phones: iptables REDIRECT (TCP
            # only) sends the phone's traffic here; followRedirect
            # recovers the original destination, so apps need no proxy
            # setting at all. UDP redirect is intentionally NOT used:
            # dokodemo-door cannot recover the original destination
            # for UDP (it loops to itself).
            {
                "tag": "transparent", "port": 12345, "listen": "0.0.0.0",
                "protocol": "dokodemo-door",
                "sniffing": {"enabled": True,
                             "destOverride": ["http", "tls"]},
                "settings": {"network": "tcp", "followRedirect": True},
            },
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "port": "443", "network": "udp",
                 "outboundTag": "block"},
                {"type": "field", "outboundTag": "direct",
                 "ip": ["geoip:private"]},
                {"type": "field", "outboundTag": "direct",
                 "domain": ["geosite:private"]},
                # Google stays on the VPN — explicit exception, and
                # routing is first-match-wins, so this must come
                # before the direct rules below. In manual/stable
                # mode Google goes to the fixed node like everything
                # else; in auto mode it goes to the balancer.
                # (geosite:google also covers YouTube, which is
                # filtered and must stay on the VPN anyway.)
                {"type": "field", "domain": ["geosite:google"],
                 **({"outboundTag": fixed_node} if fixed_node else
                    {"balancerTag": "proxy-balancer"})},
                # Split tunnel: ALL Iranian sites (CATEGORY-*-IR lists +
                # every .ir domain) and all Iranian IPs (geoip:ir) go
                # direct — no VPN. The user's own split list from the
                # panel goes direct too.
                {"type": "field", "outboundTag": "direct",
                 "domain": IR_DOMAINS},
                {"type": "field", "outboundTag": "direct",
                 "ip": ["geoip:ir"]},
                # Foreign sites that are not filtered in Iran go
                # direct too.
                {"type": "field", "outboundTag": "direct",
                 "domain": FOREIGN_DIRECT_DOMAINS},
                *([{"type": "field", "outboundTag": "direct",
                    "domain": ["domain:" + d for d in split_domains]}]
                  if split_domains else []),
                {"type": "field", "inboundTag": ["dns-module"],
                 "balancerTag": "proxy-balancer"},
                # Final rule: auto -> leastPing balancer;
                # manual/stable -> one fixed node.
                ({"type": "field", "network": "tcp,udp",
                  "outboundTag": fixed_node} if fixed_node else
                 {"type": "field", "network": "tcp,udp",
                  "balancerTag": "proxy-balancer"}),
            ],
            "balancers": [
                {"selector": ["proxy"],
                 "strategy": {"type": "leastPing"},
                 "tag": "proxy-balancer"},
            ],
        },
        "observatory": {
            "subjectSelector": ["proxy"],
            "probeUrl": "https://www.google.com/generate_204",
            "probeInterval": "3m",
            "enableConcurrency": True,
        },
    }
    tmp = OUT + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=1)
    os.replace(tmp, OUT)
    os.chmod(OUT, 0o600)
    print("config written:", OUT)


if __name__ == "__main__":
    main()
