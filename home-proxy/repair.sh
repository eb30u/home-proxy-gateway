#!/usr/bin/env bash
# Self-repair for the home proxy gateway — run on the server as root.
# Rebuilds the xray config, restarts all services, prints a plain status.
# No secrets are printed.
set -u
cd /usr/local/bin 2>/dev/null || true
echo "== rebuilding xray config =="
python3 /usr/local/bin/build-xray.py
echo "== restarting services =="
systemctl restart xray-lan doh-forwarder panel 2>/dev/null || true
systemctl restart pihole-FTL 2>/dev/null || true
sleep 3
for s in xray-lan doh-forwarder panel pihole-FTL; do
  printf "%-14s %s\n" "$s" "$(systemctl is-active $s 2>/dev/null || echo missing)"
done
echo "== proxy check =="
curl -s --max-time 20 --proxy http://127.0.0.1:7890 https://api.ipify.org || echo "PROXY DOWN"
echo
echo "done — if the services above are active and an IP printed, the gateway works."
echo "If a phone still has no internet, set its Wi-Fi back to DHCP."
