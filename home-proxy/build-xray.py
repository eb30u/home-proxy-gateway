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


# Split tunnel: Iranian sites go direct (no VPN). The STOCK v2fly
# geosite.dat has NO "geosite:ir" — verified 2026-12-09: `xray -test`
# fails with "failed to check code IR from geosite.dat" — it only has
# small curated CATEGORY-*-IR lists, so Iranian services on non-.ir
# domains (not in those lists) leaked through the VPN. Install the
# Chocolate4U/Iran-v2ray-rules geo files (geosite.dat + geoip.dat;
# install.sh downloads them), which add a real "geosite:ir" (~112k
# domains, incl. non-.ir Iranian sites, built on
# bootmortis/iran-hosted-domains) and a "geoip:ir" that also covers
# Iranian messenger IPs (Rubika/eitaa) + Iranian CDNs
# (Arvan/Derak/IranServer/ParsPack). The geo files MUST be the
# Chocolate4U ones — with stock files this config fails `xray -test`.
# Rubika's real backend is iranlms.ir (messenger/media/bot APIs), not
# just rubika.ir — both are listed explicitly (the .ir regexp covers
# them too, this is belt-and-braces).
IR_DOMAINS = [
    "geosite:ir",
    "regexp:\\.ir$",
    "domain:rubika.ir",
    "domain:iranlms.ir",
]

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

# Iranian banks + payment gateways go direct too (no VPN). Banks block
# foreign IPs, so even a bank/payment domain that is NOT .ir must bypass
# the VPN (the .ir regexp above already covers the .ir ones; this list
# makes the intent explicit and catches the non-.ir ones). A bare domain
# also covers its subdomains (ebank, api, mobile, ...).
BANKS_DIRECT = [
    # Central bank + payment networks
    "cbi.ir", "shaparak.ir", "shetab.ir",
    # Banks
    "bankmelli.ir", "bmi.ir",
    "bankmellat.ir",
    "bsi.ir",
    "tejaratbank.ir",
    "banksepah.ir",
    "pasargadbank.ir", "bpi.ir",
    "parsian-bank.ir",
    "samanbank.ir",
    "sinabank.ir", "sb24.ir",
    "shahr-bank.ir", "shahrbank.ir",
    "daybank.ir",
    "enbank.ir",
    "ansarbank.ir",
    "refah-bank.ir", "rb24.ir",
    "agribank.ir",
    "bank-maskan.ir",
    "bim.ir",
    "edbi.ir",
    "postbank.ir",
    "tourismbank.ir",
    "middleeastbank.ir",
    "izbank.ir",
    "ayandehbank.ir", "ba24.ir",
    "sbank.ir",
    "karafarinbank.ir",
    "mellalbank.ir",
    "mbri.ir", "rqbank.ir",
    # Mehr Iran Bank's other domains: internet bank, new site + virtual
    # counter, and the Qubank neobank (subdomains included via "domain:").
    "qmb.ir", "qmehr724.com", "qbank24.ir",
    "ttb.ir",
    # Payment gateways (PSPs) — several are NOT .ir
    "pec.ir", "sep.ir", "sadad.ir", "behpardakht.com",
    "asanpardakht.ir", "payping.ir", "idpay.ir", "zibal.ir",
    "zarinpal.com", "pay.ir", "nextpay.ir", "sizpay.ir",
    "aqayepardakht.ir", "irankish.com", "pardakhtnovin.ir",
]
BANK_DOMAINS = ["domain:" + d for d in BANKS_DIRECT]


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
                # Split tunnel DNS: Iranian names resolve via the ISP
                # DNS directly (correct Iranian IPs, no VPN
                # round-trip). The expectedIPs guard rejects a
                # non-Iranian answer (e.g. the ISP's 10.10.34.x block
                # page for a filtered domain, or a foreign-hosted .ir
                # site) so it falls back to the DoH server below and
                # gets the real IP instead. NO skipFallback here on
                # purpose: a rejected answer must be allowed to fall
                # through, otherwise the lookup fails.
                {"address": router,
                 "domains": IR_DOMAINS +
                            ["domain:" + d for d in split_domains],
                 "expectedIPs": ["geoip:ir"]},
                # Unfiltered foreign sites + banks resolve via the ISP
                # DNS too (they go direct by the routing rules below
                # regardless of the IP, so no expectedIPs guard here).
                {"address": router,
                 "domains": FOREIGN_DIRECT_DOMAINS + BANK_DOMAINS,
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
            # for UDP (it loops to itself). UDP from the phones (e.g.
            # Rubika video calls) is forwarded DIRECTLY by the
            # firewall instead — see the ACCEPT rule for UDP from the
            # LAN in ufw-quic.py (ufw-before-forward), placed after
            # the UDP/443 (QUIC) REJECT so QUIC still falls back to
            # TCP while other UDP goes direct.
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
            # IPIfNonMatch (not AsIs): if a domain matches NO domain
            # rule, xray resolves it and re-checks the IP against the
            # IP rules — this is what lets geoip:ir catch an Iranian
            # service on a non-.ir domain that is in no list, provided
            # DNS returned the Iranian IP (see the split DNS above).
            # With AsIs, geoip:ir could only match IP-literal
            # connections.
            "domainStrategy": "IPIfNonMatch",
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
                # Split tunnel: ALL Iranian sites (geosite:ir + every
                # .ir domain + Rubika + its iranlms.ir backend) and
                # all Iranian IPs (geoip:ir) go direct — no VPN. The
                # user's own split list from the panel goes direct too.
                {"type": "field", "outboundTag": "direct",
                 "domain": IR_DOMAINS},
                {"type": "field", "outboundTag": "direct",
                 "ip": ["geoip:ir"]},
                # Foreign sites that are not filtered in Iran go
                # direct too.
                {"type": "field", "outboundTag": "direct",
                 "domain": FOREIGN_DIRECT_DOMAINS},
                # Iranian banks + payment gateways go direct too
                # (they block foreign IPs, so the VPN would break
                # them).
                {"type": "field", "outboundTag": "direct",
                 "domain": BANK_DOMAINS},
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
