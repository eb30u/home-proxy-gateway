"""Point Pi-hole's upstream DNS at the DoH forwarder (127.0.0.1#15353).
Runs as root. Backs up pihole.toml first. Pi-hole keeps serving port 53
for the LAN; only its upstream changes, so blocked domains resolve
through the VPN instead of the ISP's (possibly hijacked) answers.
Only run this when Pi-hole is installed."""
import re, shutil, os

path = "/etc/pihole/pihole.toml"
bak = "/etc/pihole/pihole.toml.bak-homeproxy"
if not os.path.exists(bak):
    shutil.copyfile(path, bak)
    print("backup:", bak)
s = open(path, encoding="utf-8").read()
new, n = re.subn(
    r'upstreams = \[[^\]]*\]',
    'upstreams = [\n    "127.0.0.1#15353"\n  ]',
    s, count=1)
if n == 0 and "127.0.0.1#15353" in s:
    print("upstream already set to DoH forwarder")
elif n == 0:
    raise SystemExit("upstreams block not found, aborting (backup kept)")
else:
    open(path, "w", encoding="utf-8").write(new)
    print("upstream set to 127.0.0.1#15353")
