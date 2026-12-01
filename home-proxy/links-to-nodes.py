#!/usr/bin/env python3
"""Turn proxy links (or a whole subscription, or a v2rayN config) into
the base-nodes.json list that build-xray.py consumes.

Usage:
  python3 links-to-nodes.py --links links.txt --out /etc/home-proxy/base-nodes.json
  python3 links-to-nodes.py --subscription https://example.com/sub --out out.json
  python3 links-to-nodes.py --v2rayn ~/.local/share/v2rayN/binConfigs/config.json --out out.json
  (links.txt: one VLESS/VMess/Trojan link per line)

Node tags are proxy-1, proxy-2, ... so the xray balancer picks them up.
Prints only names/tags — never keys or UUIDs.
"""
import argparse, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from panel import parse_link, fetch_subscription  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--links")
    ap.add_argument("--subscription")
    ap.add_argument("--v2rayn")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    links = []
    if args.subscription:
        links = fetch_subscription(args.subscription)
    elif args.links:
        with open(args.links, encoding="utf-8") as f:
            links = [ln.strip() for ln in f if ln.strip().startswith(
                ("vless://", "vmess://", "trojan://"))]
    elif args.v2rayn:
        cfg = json.load(open(args.v2rayn, encoding="utf-8"))
        outbounds = [o for o in cfg.get("outbounds", [])
                     if o.get("protocol") in ("vless", "vmess", "trojan")]
        for i, o in enumerate(outbounds, 1):
            o["tag"] = f"proxy-{i}"
        json.dump(outbounds, open(args.out, "w", encoding="utf-8"),
                  ensure_ascii=False, indent=1)
        print("imported", len(outbounds), "nodes from v2rayN")
        return
    else:
        ap.error("give --links, --subscription or --v2rayn")

    nodes, failed = [], 0
    for i, link in enumerate(links, 1):
        try:
            name, outbound = parse_link(link)
            outbound["tag"] = f"proxy-{i}"
            nodes.append(outbound)
            print(f"  + {name}")
        except Exception as e:
            failed += 1
            print(f"  ! skipped a link: {e}")
    if not nodes:
        raise SystemExit("no usable links found")
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(nodes, f, ensure_ascii=False, indent=1)
    os.chmod(args.out, 0o600)
    print(f"wrote {len(nodes)} nodes to {args.out}"
          + (f" ({failed} failed)" if failed else ""))


if __name__ == "__main__":
    main()
