#!/usr/bin/env python3
"""Tiny DNS-over-HTTPS forwarder for the LAN.
Listens on 127.0.0.1:15353 (UDP + TCP). Pi-hole uses it as upstream.
Every query is sent as DoH (TLS) to a public resolver, so the ISP cannot
hijack answers the way it does for plain UDP DNS to 8.8.8.8.
The DoH endpoint is reached by hard-coded IP with SNI, so no DNS lookup
is needed to bootstrap it. Stdlib only.
"""
import base64, http.client, os, socket, socketserver, ssl, threading

# (resolver IP, SNI hostname, DoH path)
ENDPOINTS = [
    ("8.8.8.8", "dns.google", "/dns-query"),
    ("8.8.4.4", "dns.google", "/dns-query"),
    ("1.1.1.1", "cloudflare-dns.com", "/dns-query"),
]

# Bind address, e.g. 127.0.0.1:15353 (behind Pi-hole) or <lan-ip>:53
# (when no Pi-hole is installed). Set with env DOH_BIND.
BIND_HOST, BIND_PORT = (os.environ.get("DOH_BIND", "127.0.0.1:15353")
                        .rsplit(":", 1))
BIND_PORT = int(BIND_PORT)


def _isp_dns():
    """Router (ISP) DNS, for the NXDOMAIN fallback below. Read from
    /etc/home-proxy/network.conf (ROUTER_IP), overridable with env
    DOH_ISP_DNS; defaults to 192.168.100.1."""
    if os.environ.get("DOH_ISP_DNS"):
        return os.environ["DOH_ISP_DNS"]
    try:
        for line in open("/etc/home-proxy/network.conf", encoding="utf-8"):
            if line.startswith("ROUTER_IP="):
                return line.strip().split("=", 1)[1]
    except Exception:
        pass
    return "192.168.100.1"


ISP_DNS = _isp_dns()


class DoHConn(http.client.HTTPSConnection):
    def __init__(self, hostname, ip, timeout=5):
        super().__init__(hostname, 443, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, 443), timeout=self.timeout)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


def _doh_via_proxy(query: bytes) -> bytes | None:
    """DoH through the local xray HTTP proxy (127.0.0.1:7890) so the
    query itself travels inside the VPN tunnel."""
    payload = base64.urlsafe_b64encode(query).rstrip(b"=").decode()
    for host, path in (("dns.google", "/dns-query"),
                       ("cloudflare-dns.com", "/dns-query")):
        try:
            conn = http.client.HTTPSConnection("127.0.0.1", 7890, timeout=5)
            conn.set_tunnel(host, 443)
            conn.request("GET", f"{path}?dns={payload}",
                         headers={"Accept": "application/dns-message"})
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            if resp.status == 200 and len(body) >= 12:
                return body
        except Exception:
            continue
    return None


def _rcode_and_ancount(body: bytes):
    """(RCODE, ANCOUNT) of a DNS message. RCODE 3 = NXDOMAIN."""
    if len(body) < 12:
        return None, 0
    return body[3] & 0x0F, int.from_bytes(body[6:8], "big")


def _dns_via_isp(query: bytes, timeout=4) -> bytes | None:
    """Plain UDP DNS to the ISP router. Used ONLY when foreign DoH has
    no answer (NXDOMAIN / no records) — typically an Iranian domain
    the foreign resolver does not serve (e.g. varzesh3.com ->
    NXDOMAIN from 1.1.1.1/8.8.8.8, while the ISP returns its real
    Iranian IPs). The ISP answers those correctly."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(query, (ISP_DNS, 53))
        resp, _ = sock.recvfrom(4096)
        sock.close()
        if len(resp) >= 12:
            return resp
    except Exception:
        pass
    return None


def _with_isp_fallback(query: bytes, ans: bytes) -> bytes:
    """If a DoH answer is NXDOMAIN or has no records, retry the query
    via the ISP DNS and use its answer when it has one. Otherwise
    return the original DoH answer unchanged."""
    rcode, ancount = _rcode_and_ancount(ans)
    if rcode == 3 or ancount == 0:
        isp_ans = _dns_via_isp(query)
        if isp_ans:
            return isp_ans
    return ans


def doh_query(query: bytes) -> bytes | None:
    ans = _doh_via_proxy(query)
    if ans:
        return _with_isp_fallback(query, ans)
    # Fallback: direct DoH to a hard-coded resolver IP (no DNS bootstrap).
    payload = base64.urlsafe_b64encode(query).rstrip(b"=").decode()
    for ip, host, path in ENDPOINTS:
        try:
            conn = DoHConn(host, ip, timeout=5)
            conn.request("GET", f"{path}?dns={payload}",
                         headers={"Accept": "application/dns-message"})
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            if resp.status == 200 and len(body) >= 12:
                return _with_isp_fallback(query, body)
        except Exception:
            continue
    # Last resort: ISP DNS (DoH unreachable entirely).
    return _dns_via_isp(query)


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if len(data) < 12:
            return
        ans = doh_query(data)
        if ans:
            sock.sendto(ans, self.client_address)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            hdr = self.request.recv(2)
            if len(hdr) < 2:
                return
            n = int.from_bytes(hdr, "big")
            data = b""
            while len(data) < n:
                chunk = self.request.recv(n - len(data))
                if not chunk:
                    return
                data += chunk
            ans = doh_query(data)
            if ans:
                self.request.sendall(len(ans).to_bytes(2, "big") + ans)
        except Exception:
            return


class ThreadUDP(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


class ThreadTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    threading.Thread(target=ThreadUDP((BIND_HOST, BIND_PORT), UDPHandler).serve_forever,
                     daemon=True).start()
    print(f"doh-forwarder listening on {BIND_HOST}:{BIND_PORT} (UDP+TCP)",
          flush=True)
    ThreadTCP((BIND_HOST, BIND_PORT), TCPHandler).serve_forever()
