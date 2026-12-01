"""Keep /etc/ufw/before.rules NAT for the transparent gateway correct.
Runs as root. Idempotent. Reads interface/subnet from
/etc/home-proxy/network.conf (IFACE, SUBNET).
- TCP REDIRECT to dokodemo-door 12345: present.
- UDP REDIRECT: REMOVED - xray cannot recover the original destination
  for UDP (it loops to itself), so UDP must not be redirected."""
import os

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
tcp_rule = (f"-A PREROUTING -i {iface} -s {subnet} ! -d {subnet} "
            f"-p tcp -j REDIRECT --to-ports 12345")
udp_rule = (f"-A PREROUTING -i {iface} -s {subnet} ! -d {subnet} "
            f"-p udp -j REDIRECT --to-ports 12345")
s = "\n".join(ln for ln in s.splitlines() if ln.strip() != udp_rule) + "\n"
if tcp_rule not in s:
    if "*nat" in s:
        idx = s.find("COMMIT", s.find("*nat"))
        s = s[:idx] + tcp_rule + "\n" + s[idx:]
    else:
        idx = s.find("*filter")
        assert idx >= 0, "no *filter in before.rules"
        block = ("*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n"
                 "# home-proxy transparent gateway: phone TCP -> dokodemo 12345\n"
                 + tcp_rule + "\nCOMMIT\n\n")
        s = s[:idx] + block + s[idx:]
    print("tcp nat rule added")
else:
    print("tcp nat rule already present")
open(path, "w", encoding="utf-8").write(s)
print("before.rules updated, udp redirect removed")
