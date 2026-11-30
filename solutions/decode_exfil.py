#!/usr/bin/env python3
"""Decode the DNS exfiltration in the hunt pcap (instructor / answer-key tool).

Query names look like:  <base32 chunk>.<msg>-<seq>-<total>.x.sync-cdn-telemetry.example
Group chunks by message id, order by seq, join, base32-decode -> JSON.

Usage:
  python3 solutions/decode_exfil.py output/hunt.pcap         # extracts names with tshark
  tshark ... -T fields -e dns.qry.name | python3 solutions/decode_exfil.py -
"""

import base64
import json
import subprocess
import sys
from collections import defaultdict

DOMAIN = ".x.sync-cdn-telemetry.example"


def names_from_pcap(path):
    out = subprocess.run(
        ["tshark", "-r", path, "-Y", f'dns.flags.response == 0 && dns.qry.name contains "{DOMAIN[1:]}"',
         "-T", "fields", "-e", "dns.qry.name"],
        capture_output=True, text=True, check=True).stdout
    return out.split()


def decode(names):
    msgs = defaultdict(dict)
    for name in names:
        if not name.endswith(DOMAIN):
            continue
        chunk, meta = name[: -len(DOMAIN)].split(".")
        msg, seq, total = (int(x) for x in meta.split("-"))
        msgs[msg][seq] = chunk
    for msg in sorted(msgs):
        b32 = "".join(msgs[msg][i] for i in sorted(msgs[msg])).upper()
        b32 += "=" * (-len(b32) % 8)
        yield msg, json.loads(base64.b32decode(b32))


if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else "-"
    names = sys.stdin.read().split() if src == "-" else names_from_pcap(src)
    for msg, payload in decode(names):
        print(f"msg {msg:03d}: {json.dumps(payload)}")
