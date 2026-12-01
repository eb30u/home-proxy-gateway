#!/usr/bin/env bash
# End-to-end test of the transparent gateway, using a network namespace
# as a fake phone. Run on the server as root.
# The fake phone uses this server as its gateway and DNS, like a real
# phone with a static IP. Cleans up after itself.
set -u
NET=/etc/home-proxy/network.conf
LAN_IP=$(grep '^LAN_IP=' "$NET" 2>/dev/null | cut -d= -f2)
[ -n "$LAN_IP" ] || { echo "network.conf not found — run install.sh first"; exit 1; }
SUBNET=$(grep '^SUBNET=' "$NET" | cut -d= -f2)
cleanup() {
  iptables -t nat -D PREROUTING -i veth-h -s "$SUBNET" ! -d "$SUBNET" -p tcp -j REDIRECT --to-ports 12345 2>/dev/null || true
  ip netns del phonetest 2>/dev/null || true
  rm -rf /etc/netns/phonetest 2>/dev/null || true
}
cleanup
ip netns add phonetest
ip link add veth-p type veth peer name veth-h
ip link set veth-p netns phonetest
ip addr add "${LAN_IP%.*}.254/24" dev veth-h
ip link set veth-h up
ip netns exec phonetest ip addr add "${LAN_IP%.*}.99/24" dev veth-p
ip netns exec phonetest ip link set veth-p up
ip netns exec phonetest ip link set lo up
ip netns exec phonetest ip route add default via "${LAN_IP%.*}.254" dev veth-p
mkdir -p /etc/netns/phonetest
echo "nameserver $LAN_IP" > /etc/netns/phonetest/resolv.conf
iptables -t nat -A PREROUTING -i veth-h -s "$SUBNET" ! -d "$SUBNET" -p tcp -j REDIRECT --to-ports 12345
echo "phone-sim DNS telegram.org (a real IP is expected):"
ip netns exec phonetest timeout 15 getent hosts telegram.org; echo " [exit $?]"
echo "phone-sim HTTPS egress IP (a VPN IP is expected):"
ip netns exec phonetest curl -s --max-time 25 https://api.ipify.org; echo " [exit $?]"
echo "phone-sim google 204:"
ip netns exec phonetest curl -s -o /dev/null -w '%{http_code}\n' --max-time 25 https://www.google.com/generate_204
echo "phone-sim youtube 204:"
ip netns exec phonetest curl -s -o /dev/null -w '%{http_code}\n' --max-time 25 https://www.youtube.com/generate_204
cleanup
echo TEST_DONE
