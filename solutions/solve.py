#!/usr/bin/env python3
"""Automated solver: answers every hunt question straight from the pcap.

It uses only what an investigator would have (the pcap + the key log) and
the same display filters as the answer key, so a clean run proves the
answer key matches the generated capture.

Usage: python3 solutions/solve.py [output/hunt.pcap] [output/sslkeys.log]
"""

import json
import math
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from decode_exfil import decode, names_from_pcap  # noqa: E402

PCAP = sys.argv[1] if len(sys.argv) > 1 else "output/hunt.pcap"
KEYLOG = sys.argv[2] if len(sys.argv) > 2 else "output/sslkeys.log"


def tshark(display_filter, *fields, keylog=False):
    cmd = ["tshark", "-r", PCAP, "-Y", display_filter, "-T", "fields", "-E", "separator=\t"]
    if keylog:
        cmd += ["-o", f"tls.keylog_file:{KEYLOG}"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return [line.split("\t") for line in out.splitlines() if line.strip()]


def body(raw):
    """http.file_data may come back as text or hex depending on tshark version."""
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return json.loads(bytes.fromhex(raw.replace(":", "")).decode())


def posts(uri):
    rows = tshark(f'http.request.method == "POST" && http.request.uri == "{uri}"',
                  "ip.src", "http.file_data")
    return [(src, body(data)) for src, data in rows]


def ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def haversine_mi(a, b):
    lat1, lon1, lat2, lon2 = map(math.radians, (*a, *b))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 2 * 3958.8 * math.asin(math.sqrt(h))


def section(n, title):
    print(f"\nQ{n}. {title}")


# Q1 ------------------------------------------------------------------
section(1, "Fleet hosts and the TSP API")
for name, ans in tshark("dns.flags.response == 1 && dns.a", "dns.qry.name", "dns.a")[:1]:
    print(f"  API hostname: {name} -> {ans}")
srcs = Counter(r[0] for r in tshark('http.request.method == "POST"', "ip.src"))
print(f"  ELD gateways POSTing telemetry: {dict(srcs)}")

# Q2 ------------------------------------------------------------------
section(2, "Plaintext credential")
lines = {r[0] for r in tshark('http.request.line contains "X-API-Key"', "http.request.line")}
for ln in sorted(lines):
    for part in ln.split(","):
        if part.lower().startswith("x-api-key"):
            print(f"  {part.strip()}")

# Q3 ------------------------------------------------------------------
section(3, "Who else used the key?")
for src, uri, ua in sorted(set(map(tuple, tshark(
        'http.request && !(ip.src == 10.64.0.0/24)', "ip.src", "http.request.uri", "http.user_agent")))):
    print(f"  {src}  UA={ua}  {uri}")

# Q4 ------------------------------------------------------------------
section(4, "T-103 driver duty status timeline")
hos = [b for _, b in posts("/v1/hos_events") if b["source_vehicle_id"] == "T-103"]
for b in hos:
    print(f"  {b['occurred_at']}  {b['duty_status_code']:9} {b['location_name']}  "
          f"odo={b['odometer_mi']}  {b.get('annotation', '')}")
off_duty_at = ts(next(b["occurred_at"] for b in reversed(hos) if b["duty_status_code"] == "OFF_DUTY"))

# Q5 ------------------------------------------------------------------
section(5, "Engine/odometer while driver was OFF_DUTY")
locs = sorted((b for _, b in posts("/v1/vehicle_locations") if b["source_vehicle_id"] == "T-103"),
              key=lambda b: b["occurred_at"])
during = [b for b in locs if ts(b["occurred_at"]) > off_duty_at]
eng = [b for _, b in posts("/v1/engine_statuses") if b["source_vehicle_id"] == "T-103"
       and ts(b["occurred_at"]) > off_duty_at]
print(f"  engine events after OFF_DUTY: {[(b['occurred_at'], b['engine_status']) for b in eng]}")
print(f"  max reported speed: {max(b['speed_mph'] for b in during)} mph")
print(f"  odometer {during[0]['odometer_mi']} -> {during[-1]['odometer_mi']} "
      f"= {during[-1]['odometer_mi'] - during[0]['odometer_mi']:.1f} mi driven while 'off duty'")

# Q6 ------------------------------------------------------------------
section(6, "GPS spoofing jump")
worst = max(zip(locs, locs[1:]), key=lambda p: haversine_mi(
    tuple(p[0]["location"].values()), tuple(p[1]["location"].values())))
a, b = worst
d = haversine_mi(tuple(a["location"].values()), tuple(b["location"].values()))
hrs = (ts(b["occurred_at"]) - ts(a["occurred_at"])).total_seconds() / 3600
print(f"  {a['occurred_at']} {a['location']}  ->  {b['occurred_at']} {b['location']}")
print(f"  {d:.1f} mi in {hrs * 60:.1f} min = {d / hrs:,.0f} mph implied")
frozen = [x for x in locs if abs(x["location"]["latitude"] - a["location"]["latitude"]) < 0.001
          and x["speed_mph"] > 0]
print(f"  fixes 'at the truck stop' while moving: {len(frozen)}")

# Q7 ------------------------------------------------------------------
section(7, "DNS exfiltration")
rogue = {(r[0], r[1]) for r in tshark('dns.flags.response == 0 && !(ip.dst == 10.64.0.53)', "ip.src", "ip.dst")}
print(f"  non-fleet resolver traffic: {rogue}")
msgs = list(decode(names_from_pcap(PCAP)))
print(f"  {len(msgs)} messages decoded")
print(f"  msg 1: {msgs[0][1]}")
print(f"  last:  {msgs[-1][1]}")

# Q8 ------------------------------------------------------------------
section(8, "Decrypted TLS check-ins")
print(f"  SNI: {set(r[0] for r in tshark('tls.handshake.extensions_server_name', 'tls.handshake.extensions_server_name'))}")
for row in tshark("http.file_data && ip.addr == 203.0.113.77", "ip.src", "http.file_data", keylog=True):
    print(f"  {row[0]:>14}: {json.dumps(body(row[1]))}")
