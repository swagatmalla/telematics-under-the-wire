"""Replays a scenario timeline as real network traffic.

Each actor sends from its own source IP (truck gateways, accomplice laptop),
so in Wireshark every host is distinct. Simulated time is compressed by
--accel (default 600x: 5 simulated minutes = 0.5 s of capture time). The
authoritative event time is the `occurred_at` field in each payload, as with
real ELDs, which batch and delay uploads.

Usage: python -m eld_hunt.device_client {baseline|hunt} [--accel 600] [--keylog FILE]
"""

import argparse
import http.client
import json
import random
import socket
import ssl
import time

from . import config, dnswire, scenario
from .fleet import TRUCKS

ELD_UA = "TrailMark-ELD/4.2.1 (unit {vid}; fw 4.2.1-r7; vin {vin})"
TABLET_UA = "okhttp/4.9.3"
ACCOMPLICE_UA = "python-requests/2.31.0"

rng = random.Random(565)


def actor_ip(actor):
    if actor == "ACCOMPLICE":
        return config.ACCOMPLICE_IP
    return config.TRUCK_IPS[actor.replace("-TABLET", "")]


# ------------------------------------------------------------------ DNS
def dns_query(src_ip, server_ip, server_port, name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src_ip, 0))
    s.settimeout(2)
    try:
        s.sendto(dnswire.build_query(rng.randrange(1, 0xFFFF), name), (server_ip, server_port))
        return dnswire.parse_response_ip(s.recv(4096))
    except socket.timeout:
        return None
    finally:
        s.close()


# ----------------------------------------------------------------- HTTP
class HttpClients:
    """One keep-alive connection per actor, like a long-lived device session."""

    def __init__(self):
        self.conns = {}

    def request(self, actor, method, path, headers, body=None):
        for attempt in range(2):
            conn = self.conns.get(actor)
            if conn is None:
                conn = http.client.HTTPConnection(
                    config.TSP_API_IP, config.HTTP_PORT, timeout=5,
                    source_address=(actor_ip(actor), 0))
                self.conns[actor] = conn
            try:
                conn.request(method, path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                return resp.status, data
            except (http.client.HTTPException, OSError):
                conn.close()
                self.conns.pop(actor, None)
                if attempt:
                    raise

    def close(self):
        for c in self.conns.values():
            c.close()


def eld_headers(vid):
    return {
        "Host": config.TSP_API_HOST,
        "User-Agent": ELD_UA.format(vid=vid, vin=TRUCKS[vid].vin),
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-API-Key": config.FLEET_API_KEY,
    }


# ------------------------------------------------------------------ TLS
def tls_checkin(src_ip, body, ctx):
    ip = dns_query(src_ip, config.FLEET_RESOLVER_IP, config.FLEET_DNS_PORT, config.FENCE_HOST)
    raw = socket.create_connection((config.FENCE_IP, config.TLS_PORT), timeout=5,
                                   source_address=(src_ip, 0))
    with ctx.wrap_socket(raw, server_hostname=config.FENCE_HOST) as s:
        payload = json.dumps(body).encode()
        req = (f"POST /api/v2/checkin HTTP/1.1\r\nHost: {config.FENCE_HOST}\r\n"
               f"User-Agent: {TABLET_UA}\r\nContent-Type: application/json\r\n"
               f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n").encode() + payload
        s.sendall(req)
        resp = b""
        while chunk := s.recv(4096):
            resp += chunk
    return ip, resp.split(b"\r\n", 1)[0].decode()


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["baseline", "hunt"])
    ap.add_argument("--accel", type=float, default=600.0)
    ap.add_argument("--keylog", default="output/sslkeys.log")
    args = ap.parse_args()

    events = scenario.build(args.mode)
    http_clients = HttpClients()
    tls_ctx = ssl.create_default_context()
    tls_ctx.check_hostname = False
    tls_ctx.verify_mode = ssl.CERT_NONE   # crew's self-signed cert
    tls_ctx.keylog_filename = args.keylog

    print(f"[client] replaying {len(events)} events ({args.mode}) at {args.accel:.0f}x", flush=True)
    prev_t = events[0].t
    for e in events:
        time.sleep(max(0.01, (e.t - prev_t).total_seconds() / args.accel))
        prev_t = e.t
        src = actor_ip(e.actor)

        if e.kind == "dns_lookup":
            ip = dns_query(src, config.FLEET_RESOLVER_IP, config.FLEET_DNS_PORT, e.data["name"])
            info = f"{e.data['name']} -> {ip}"
        elif e.kind == "post":
            status, _ = http_clients.request(e.actor, "POST", e.data["path"], eld_headers(e.actor),
                                             json.dumps(e.data["body"]))
            info = f"{e.data['path']} {status}"
        elif e.kind == "accomplice_get":
            headers = {"Host": config.TSP_API_HOST, "User-Agent": ACCOMPLICE_UA,
                       "Accept": "*/*", "X-API-Key": config.FLEET_API_KEY}
            status, data = http_clients.request(e.actor, "GET", e.data["path"], headers)
            info = f"{e.data['path']} {status} {data[:80]!r}"
        elif e.kind == "exfil":
            for q in e.data["qnames"]:
                dns_query(src, config.ROGUE_DNS_IP, config.ROGUE_DNS_PORT, q)
                time.sleep(0.02)
            info = f"{len(e.data['qnames'])} queries"
        elif e.kind == "tls_checkin":
            ip, status_line = tls_checkin(src, e.data["body"], tls_ctx)
            info = f"{config.FENCE_HOST}={ip} {status_line}"
        else:
            raise ValueError(e.kind)

        print(f"[client] {e.t.astimezone(scenario.CST):%m-%d %H:%M} {e.actor:13} {e.kind:15} {info}",
              flush=True)
    http_clients.close()
    print("[client] done", flush=True)


if __name__ == "__main__":
    main()
