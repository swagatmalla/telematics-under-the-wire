"""Two DNS servers in one process.

fleet resolver (10.64.0.53)   - answers the fleet's legitimate hostnames
rogue server  (203.0.113.66)  - attacker's authoritative server for
                                sync-cdn-telemetry.example; every query name
                                *is* the stolen data (DNS exfiltration)

Usage: python -m eld_hunt.dns_server [--rogue]
"""

import argparse
import selectors
import socket

from . import config, dnswire


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rogue", action="store_true", help="also run the rogue exfil server")
    args = ap.parse_args()

    sel = selectors.DefaultSelector()

    def bind(ip, port, role):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ip, port))
        sel.register(s, selectors.EVENT_READ, role)
        print(f"[dns] {role} listening on {ip}:{port}", flush=True)

    bind(config.FLEET_RESOLVER_IP, config.FLEET_DNS_PORT, "fleet")
    if args.rogue:
        bind(config.ROGUE_DNS_IP, config.ROGUE_DNS_PORT, "rogue")

    while True:
        for key, _ in sel.select():
            sock, role = key.fileobj, key.data
            pkt, addr = sock.recvfrom(4096)
            try:
                _, _, name, _, _ = dnswire.parse_query(pkt)
            except Exception:
                continue
            if role == "fleet":
                ip = config.FLEET_DNS_ZONE.get(name.lower())
            else:
                # Rogue server "acknowledges" every exfil chunk with its own IP.
                ip = config.ROGUE_DNS_IP if name.lower().endswith(config.EXFIL_DOMAIN) else None
            sock.sendto(dnswire.build_response(pkt, ip, ttl=60 if role == "rogue" else 300), addr)
            print(f"[dns] {role} {addr[0]} {name} -> {ip or 'NXDOMAIN'}", flush=True)


if __name__ == "__main__":
    main()
