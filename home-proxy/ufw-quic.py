"""Block QUIC (UDP 443) from the LAN so phone apps fall back to TCP fast.
Runs as root. Idempotent. Reads interface/subnet from
/etc/home-proxy/network.conf (IFACE, SUBNET).
Why: the transparent gateway only redirects TCP. UDP 443 from a phone
hits UFW's FORWARD DROP and is silently blackholed, so YouTube/Instagram
wait seconds for QUIC to time out before falling back to TCP (which goes
through the VPN). A REJECT with icmp-port-unreachable makes QUIC fail
immediately, so the app switches to TCP at once.
The rule goes in ufw-before-forward, after its last ICMP rule
(UFW appends its own jump to ufw-user-forward when loading)."""
CONF = "/etc/home-proxy/network.conf"
net = {}
try:
    for line in open(CONF, encoding="utf-8"):
        if "=" in line:
            k, v = line.strip().split("=", 1)
            net[k.strip()] = v.strip()
except Exception:
    pass
iface = net.get("IFACE", "eth0")
subnet = net.get("SUBNET", "192.168.1.0/24")

path = "/etc/ufw/before.rules"
s = open(path, encoding="utf-8").read()
rule = (f"-A ufw-before-forward -i {iface} -s {subnet} -p udp "
        f"--dport 443 -j REJECT --reject-with icmp-port-unreachable")
if rule in s:
    print("quic reject rule already present")
else:
    anchor = "-A ufw-before-forward -p icmp --icmp-type echo-request -j ACCEPT"
    assert anchor in s, "ufw-before-forward icmp rule not found in before.rules"
    s = s.replace(anchor, anchor + "\n" + rule, 1)
    open(path, "w", encoding="utf-8").write(s)
    print("quic reject rule added")
