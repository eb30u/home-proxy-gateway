#!/usr/bin/env bash
# Home Proxy Gateway — installer for Linux (Debian/Ubuntu/Mint/Fedora/Arch).
#
# Turns this machine into a Wi-Fi-level VPN gateway for your phones:
#   * xray (VLESS/VMess/Trojan) with a least-ping balancer
#   * HTTP 7890 + SOCKS5 7891 on the LAN
#   * transparent gateway: phones use this machine as their Wi-Fi
#     gateway, so EVERY app goes through the VPN (no app needed)
#   * DNS through the VPN (DoH forwarder; Pi-hole aware)
#   * web panel on http://<lan-ip>:8888 to add subscriptions/links,
#     pick the routing mode, and repair the services
#
# Usage:  sudo bash install.sh [--subscription URL] [--links file]
#         (without flags it asks interactively)
# Nothing in this script contains your nodes or credentials — you supply
# them at install time, and they stay on this machine only.
set -euo pipefail
SRC_DIR="$(cd "$(dirname "$0")/home-proxy" && pwd)"
CONF_DIR=/etc/home-proxy
BIN=/usr/local/bin

[ "$(id -u)" = 0 ] || { echo "run as root (sudo bash install.sh)"; exit 1; }

SUB_FLAG=""; LINKS_FLAG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --subscription) SUB_FLAG="$2"; shift 2;;
    --links) LINKS_FLAG="$2"; shift 2;;
    *) echo "unknown option: $1"; exit 1;;
  esac
done

# ---------- detect the LAN ----------
IFACE=$(ip route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
[ -n "$IFACE" ] || { echo "could not detect the LAN interface"; exit 1; }
LAN_IP=$(ip -o -f inet addr show dev "$IFACE" | awk '{print $4}' | cut -d/ -f1 | head -1)
PREFIX=$(ip -o -f inet addr show dev "$IFACE" | awk '{print $4}' | cut -d/ -f2 | head -1)
SUBNET="${LAN_IP%.*}.0/$PREFIX"
ROUTER_IP=$(ip route | awk '/^default/ {print $3}' | head -1)
echo "LAN: $IFACE $LAN_IP/$PREFIX (subnet $SUBNET, router $ROUTER_IP)"

# ---------- packages ----------
if command -v apt-get >/dev/null; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl python3 ufw iptables iproute2 dnsutils
elif command -v dnf >/dev/null; then
  dnf install -y -q curl python3 ufw iptables iproute bind-utils
elif command -v pacman >/dev/null; then
  pacman -Sy --noconfirm curl python ufw iptables iproute2 bind
else
  echo "no supported package manager found (need apt/dnf/pacman)"; exit 1
fi

# ---------- xray ----------
mkdir -p "$CONF_DIR"
if [ ! -x "$BIN/xray" ]; then
  echo "installing xray..."
  TAG=$(curl -fsSL --max-time 30 https://api.github.com/repos/XTLS/Xray-core/releases/latest | python3 -c "import sys,json; print(json.load(sys.stdin)['tag_name'])")
  cd /tmp
  curl -fsSL --max-time 120 -o xray.zip "https://github.com/XTLS/Xray-core/releases/download/$TAG/Xray-linux-64.zip"
  python3 -c "import zipfile; zipfile.ZipFile('/tmp/xray.zip').extract('xray', '/usr/local/bin')"
  chmod +x "$BIN/xray"
  echo "xray $TAG installed"
fi
# ---------- geo files: Chocolate4U (real geosite:ir + geoip:ir) ----------
# The split-tunnel rules need a real "geosite:ir" (~112k Iranian domains)
# and a "geoip:ir" covering messenger/CDN IPs. Stock v2fly files have
# NEITHER (verified: xray -test fails with "failed to check code IR").
# Chocolate4U/Iran-v2ray-rules (built on bootmortis/iran-hosted-domains)
# is the file to use. Re-download when missing or when the marker shows
# a different source (so an existing stock install gets upgraded).
GEO_SRC="chocolate4u"
if [ ! -f "$CONF_DIR/geosite.dat" ] || [ ! -f "$CONF_DIR/geoip.dat" ] || [ "$(cat "$CONF_DIR/geo-source" 2>/dev/null)" != "$GEO_SRC" ]; then
  echo "downloading geo files (Chocolate4U Iran-v2ray-rules)..."
  for f in geoip.dat geosite.dat; do
    [ -f "$CONF_DIR/$f" ] && cp "$CONF_DIR/$f" "$CONF_DIR/$f.bak-v2fly"
    curl -fsSL --max-time 120 -o "$CONF_DIR/$f" "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/$f"
  done
  echo "$GEO_SRC" > "$CONF_DIR/geo-source"
fi
"$BIN/xray" version | head -1

# ---------- nodes ----------
mkdir -p "$CONF_DIR"
if [ -n "$SUB_FLAG" ]; then
  python3 "$SRC_DIR/links-to-nodes.py" --subscription "$SUB_FLAG" --out "$CONF_DIR/base-nodes.json"
elif [ -n "$LINKS_FLAG" ]; then
  python3 "$SRC_DIR/links-to-nodes.py" --links "$LINKS_FLAG" --out "$CONF_DIR/base-nodes.json"
elif [ -f "$HOME/.local/share/v2rayN/binConfigs/config.json" ]; then
  echo "found a v2rayN config — importing its nodes"
  python3 "$SRC_DIR/links-to-nodes.py" --v2rayn "$HOME/.local/share/v2rayN/binConfigs/config.json" --out "$CONF_DIR/base-nodes.json"
else
  echo
  echo "How do you want to add proxy nodes?"
  echo "  1) subscription URL"
  echo "  2) paste links (one per line, empty line to finish)"
  echo "  3) skip for now (add them later in the web panel)"
  read -r -p "choice [1/2/3]: " CHOICE
  case "$CHOICE" in
    1) read -r -p "subscription URL: " U
       python3 "$SRC_DIR/links-to-nodes.py" --subscription "$U" --out "$CONF_DIR/base-nodes.json";;
    2) echo "paste links, then an empty line:"
       : > /tmp/home-proxy-links.txt
       while IFS= read -r L; do [ -z "$L" ] && break; echo "$L" >> /tmp/home-proxy-links.txt; done
       python3 "$SRC_DIR/links-to-nodes.py" --links /tmp/home-proxy-links.txt --out "$CONF_DIR/base-nodes.json"
       rm -f /tmp/home-proxy-links.txt;;
    *) echo "[] " > "$CONF_DIR/base-nodes.json"; echo "skipped — add nodes in the panel later";;
  esac
fi
chmod 600 "$CONF_DIR/base-nodes.json" 2>/dev/null || true

# ---------- network + state ----------
cat > "$CONF_DIR/network.conf" <<EOF
IFACE=$IFACE
LAN_IP=$LAN_IP
SUBNET=$SUBNET
ROUTER_IP=$ROUTER_IP
EOF
[ -f "$CONF_DIR/panel-nodes.json" ] || echo "[]" > "$CONF_DIR/panel-nodes.json"
[ -f "$CONF_DIR/panel-state.json" ] || echo '{"mode":"auto","manual_node":null,"stable_node":null,"latency":{}}' > "$CONF_DIR/panel-state.json"
[ -f "$CONF_DIR/panel-subscriptions.json" ] || echo "[]" > "$CONF_DIR/panel-subscriptions.json"
chmod 600 "$CONF_DIR"/panel-*.json "$CONF_DIR"/base-nodes.json 2>/dev/null || true

# ---------- install scripts + services ----------
for f in build-xray.py panel.py doh-forwarder.py links-to-nodes.py ufw-nat.py ufw-quic.py pihole.py; do
  cp "$SRC_DIR/$f" "$BIN/$f"
done
chmod 644 "$BIN"/build-xray.py "$BIN"/panel.py "$BIN"/doh-forwarder.py "$BIN"/links-to-nodes.py
cp "$SRC_DIR/repair.sh" "$BIN/home-proxy-repair"
chmod +x "$BIN/home-proxy-repair" "$SRC_DIR/test-gateway.sh"
cp "$SRC_DIR/systemd/xray-lan.service" "$SRC_DIR/systemd/doh-forwarder.service" "$SRC_DIR/systemd/panel.service" /etc/systemd/system/
systemctl daemon-reload
python3 "$BIN/build-xray.py"
"$BIN/xray" run -config "$CONF_DIR/config.json" -test || { echo "xray config test failed"; exit 1; }
systemctl enable --now xray-lan doh-forwarder panel

# ---------- firewall: LAN-only proxy + panel, transparent redirect, QUIC fix ----------
ufw allow from "$SUBNET" to any port 22 comment 'ssh lan' 2>/dev/null || true
ufw allow from "$SUBNET" to any port 7890 comment 'home-proxy http' 2>/dev/null || true
ufw allow from "$SUBNET" to any port 7891 comment 'home-proxy socks' 2>/dev/null || true
ufw allow from "$SUBNET" to any port 8888 comment 'home-proxy panel' 2>/dev/null || true
python3 "$BIN/ufw-nat.py"
python3 "$BIN/ufw-quic.py"
if ! ufw status 2>/dev/null | grep -q "Status: active"; then
  echo "enabling UFW (SSH from the LAN is allowed first)..."
  ufw --force enable
else
  ufw reload
fi
sysctl -w net.ipv4.ip_forward=1 >/dev/null
grep -q "net.ipv4.ip_forward=1" /etc/sysctl.d/99-home-proxy.conf 2>/dev/null || echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-home-proxy.conf

# ---------- BBR (better throughput on high-latency paths) ----------
if modprobe tcp_bbr 2>/dev/null; then
  printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' > /etc/sysctl.d/99-home-proxy-bbr.conf
  sysctl -p /etc/sysctl.d/99-home-proxy-bbr.conf >/dev/null 2>&1 || true
  echo "BBR enabled"
else
  echo "BBR not available on this kernel — skipped"
fi

# ---------- DNS: Pi-hole if present, else the DoH forwarder on port 53 ----------
if systemctl is-active --quiet pihole-FTL 2>/dev/null; then
  echo "Pi-hole found — pointing its upstream at the DoH forwarder"
  python3 "$BIN/pihole.py"
  systemctl restart pihole-FTL
  DNS_IP="$LAN_IP"
else
  echo "no Pi-hole — running the DoH forwarder directly on port 53"
  sed "s/__LAN_IP__/$LAN_IP/" "$SRC_DIR/systemd/doh-forwarder-lan.service.template" > /etc/systemd/system/doh-forwarder-lan.service
  systemctl daemon-reload
  systemctl enable --now doh-forwarder-lan
  DNS_IP="$LAN_IP"
fi

sleep 2
echo
echo "== status =="
systemctl is-active xray-lan doh-forwarder panel
echo "== proxy test (egress IP should be a VPN IP) =="
curl -s --max-time 20 --proxy "http://127.0.0.1:7890" https://api.ipify.org || echo "(proxy test failed)"
echo
echo "== DNS test =="
timeout 10 dig +short +time=5 @127.0.0.1 -p 15353 telegram.org | head -1 || true
echo
echo "==================== DONE ===================="
echo "Panel:        http://$LAN_IP:8888   (LAN only)"
echo "HTTP proxy:   $LAN_IP:7890"
echo "SOCKS5:       $LAN_IP:7891"
echo
echo "On each phone (same home Wi-Fi):"
echo "  Wi-Fi > Modify > Advanced > IP settings: Static"
echo "  IP address: ${LAN_IP%.*}.50  (use .51, .52, ... for other phones)"
echo "  Gateway:    $LAN_IP"
echo "  DNS:        $DNS_IP"
echo "  Prefix:     24"
echo "  Proxy:      None"
echo
echo "If this machine is off, phones lose internet until Wi-Fi is set back to DHCP."
echo "Repair anytime: sudo home-proxy-repair  (or the Repair button in the panel)"
