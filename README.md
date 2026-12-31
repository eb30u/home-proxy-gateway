# Home Proxy Gateway

Route TCP traffic and DNS for selected phones through a Linux or Windows PC on your home Wi-Fi. Manage VLESS, VMess and Trojan connections from a local web panel.

[Linux setup](#quick-start-linux) · [Windows and WSL2](windows/README.md) · [Phone settings](#phone-setup) · [Security notes](#security-notes) · [راهنمای فارسی](README-FA.md)

<img src="docs/images/gateway-status.png" width="100%" alt="Persian dashboard showing service health and automatic routing with example data">

*The Persian dashboard shows the active node, outbound address and service status. Both screenshots use sample nodes and simulated measurements.*

## Set up your home network

1. Install the gateway on an always-on computer. Follow the [Linux quick start](#quick-start-linux) or the [Windows and WSL2 guide](windows/README.md).
2. Set the gateway and DNS addresses on [each phone](#phone-setup) that should use the connection.
3. Open the [web panel](#the-panel) on your home network to manage nodes and check their status.

## Quick start (Linux)

Debian / Ubuntu / Linux Mint / Fedora / Arch, run as root:

```bash
git clone https://github.com/eb30u/home-proxy-gateway.git
cd home-proxy-gateway
sudo bash install.sh
```

The installer asks how to add your nodes (subscription URL, pasted
links, or an existing v2rayN config), then installs xray, the services,
the firewall rules and the panel, and prints the phone settings.

Non-interactive:

```bash
sudo bash install.sh --subscription "https://example.com/sub"
```

## Phone setup

On each phone, on the same home Wi-Fi (Wi-Fi → Modify → Advanced):

| Setting | Value |
|---|---|
| IP settings | **Static** |
| IP address | `<lan-ip-prefix>.50` (`.51`, `.52`, … for other phones) |
| Gateway | `<lan-ip>` (this machine) |
| DNS | `<lan-ip>` |
| Network prefix | `24` |
| Proxy | **None** |

Works on both 2.4 GHz and 5 GHz — they are the same LAN. If this
machine is off or asleep, phones have no internet until Wi-Fi is set
back to DHCP.

## Windows

See [windows/README.md](windows/README.md): the gateway runs inside
WSL2 Ubuntu with mirrored networking, and the same `install.sh` runs
there. Run `windows\Install-HomeProxy.ps1` as Administrator.

## The panel

<img src="docs/images/node-list.png" width="100%" alt="Example nodes with individual latency readings and the active connection">

`http://<lan-ip>:8888` (LAN only, not reachable from the internet).

- **Subscriptions** — paste a subscription URL; all its VLESS / VMess /
  Trojan nodes are imported at once (duplicates skipped, URL masked).
  Refresh or delete a subscription together with its nodes.
- **Links** — add one link, or paste many at once.
- **Routing modes** — *Auto* (least-ping balancer, the default),
  *Most stable* (the panel measures latency every 5 minutes and moves to
  the best node), *Manual* (one fixed node).
- **Status** — per-node latency, egress IP, service states.
- **Repair** — restarts all services. Without the panel, run
  `sudo home-proxy-repair` on the server.

## Routing behavior

- **Transparent gateway** — phones use this machine as their Wi-Fi
  gateway, and iptables redirects their TCP connections into xray.
- **DNS through the VPN** — a small DoH forwarder (or Pi-hole pointed at
  it) resolves names over the VPN, so blocked domains return real IPs.
- **QUIC fix** — UDP 443 is rejected immediately so apps fall back to TCP
  through the VPN in milliseconds instead of waiting for a QUIC timeout
  (the classic "video buffers forever" problem).
- **Web panel** — `http://<lan-ip>:8888` to add subscriptions or links,
  see per-node latency, switch routing modes, and repair the services.
- **Split tunnel** — all Iranian sites and apps go direct (no VPN) by
  default: the full `geosite:ir` list (~112k domains, incl. non-`.ir`
  Iranian sites, from
  [Chocolate4U/Iran-v2ray-rules](https://github.com/Chocolate4U/Iran-v2ray-rules)),
  every `.ir` domain, all Iranian IPs (`geoip:ir`, incl. Rubika/eitaa
  messenger IPs and Iranian CDNs), and Rubika's backend `iranlms.ir`
  explicitly. Popular foreign sites that are not blocked in Iran
  (Wikipedia, GitHub, Microsoft, Apple, Amazon, Stack Overflow, … —
  see `FOREIGN_DIRECT` in `home-proxy/build-xray.py`) go direct too.
  Google is the explicit exception: `geosite:google` always stays on
  the VPN. Add any other domain in the panel's *Split tunnel* section
  and it goes direct too.
- **Phone UDP goes direct** — the gateway only redirects TCP, so UDP
  from the phones (e.g. Rubika voice/video calls) is forwarded directly
  instead of being dropped; QUIC (UDP 443) is still rejected so video
  apps fall back to TCP through the VPN.
- **DNS fallback for Iranian names** — if foreign DoH returns NXDOMAIN
  for an Iranian domain (e.g. varzesh3.com), the DoH forwarder retries
  via the ISP DNS, which serves Iranian domains correctly.
- **BBR** enabled when the kernel supports it, for better throughput on
  high-latency paths.

## How it works

```
phone (static IP, gateway = server)
  │  TCP ──iptables REDIRECT──▶ xray dokodemo-door :12345
  │  DNS ──▶ Pi-hole :53 (or DoH forwarder :53)
  │           └─▶ DoH forwarder 127.0.0.1:15353 ──▶ DoH via VPN
  │               (NXDOMAIN for an Iranian name ──▶ retry via ISP DNS)
  │  UDP 443 (QUIC) ──▶ REJECT (icmp-port-unreachable) ──▶ app falls back to TCP
  │  other UDP ──▶ forwarded direct (Rubika calls, etc.)
  └─▶ xray outbounds ──▶ least-ping balancer ──▶ your VLESS/VMess/Trojan nodes
```

- xray core with a `leastPing` balancer + observatory over all nodes.
- HTTP proxy `:7890` and SOCKS5 `:7891` on the LAN as a fallback.
- Only TCP is redirected: xray's dokodemo-door cannot recover the
  original destination for UDP (it loops to itself). The phones' other
  UDP is forwarded directly by the firewall instead (see above).
- Firewall: UFW allows the proxy/panel ports from the LAN subnet only;
  nothing is opened to the public internet.

## Files

```
install.sh                  Linux installer
home-proxy/
  build-xray.py             builds /etc/home-proxy/config.json
  links-to-nodes.py         subscription / links / v2rayN → base nodes
  panel.py                  web panel (stdlib only, port 8888)
  panel-ui.html             panel UI source (embedded in panel.py)
  doh-forwarder.py          DNS-over-HTTPS forwarder (stdlib only)
  ufw-nat.py                transparent-gateway NAT rules
  ufw-quic.py               QUIC reject + phone-UDP-direct rules
  pihole.py                 point Pi-hole upstream at the DoH forwarder
  repair.sh                 self-repair script
  test-gateway.sh           end-to-end test with a fake phone (netns)
  systemd/                  xray-lan, doh-forwarder, panel units
windows/
  Install-HomeProxy.ps1     Windows installer (WSL2, mirrored networking)
```

## Troubleshooting

- **Phone has no internet** — is the server on? In the panel, press
  *Repair*. Otherwise set the phone's Wi-Fi back to DHCP.
- **Video buffers** — check the QUIC rule is live:
  `sudo iptables -L ufw-before-forward -n -v | grep REJECT`.
- **A node is dead** — the panel shows its latency as failed; the
  balancer skips unhealthy nodes automatically.
- **DNS returns wrong IPs** — the DoH forwarder must be up:
  `systemctl status doh-forwarder` and
  `dig @127.0.0.1 -p 15353 telegram.org` should return real IPs.
- **Panel won't open** — only devices on the home Wi-Fi can reach it;
  check `systemctl status panel`.

## Security notes

- Your subscription URL, node UUIDs and keys live **only** on your
  server (`/etc/home-proxy/`, mode 600). Never commit them — see
  `.gitignore`.
- The panel has no password: it is reachable only from your LAN. Do not
  expose port 8888 (or 7890/7891) to the internet.
- This project routes traffic, it does not hide that you run a proxy.

## License

MIT — see [LICENSE](LICENSE).
