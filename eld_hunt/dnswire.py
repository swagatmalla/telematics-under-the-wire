"""Minimal DNS wire format (RFC 1035) - just enough for A-record queries.

Hand-rolled with the standard library so the packets on the wire are fully
under our control and Wireshark dissects them as ordinary DNS.
"""

import struct

QTYPE_A = 1
QCLASS_IN = 1


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode()
        if not 0 < len(raw) <= 63:
            raise ValueError(f"bad label length in {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def decode_name(buf, off):
    labels = []
    while True:
        n = buf[off]
        if n == 0:
            return ".".join(labels), off + 1
        if n & 0xC0 == 0xC0:  # compression pointer
            ptr = struct.unpack("!H", buf[off:off + 2])[0] & 0x3FFF
            name, _ = decode_name(buf, ptr)
            labels.append(name)
            return ".".join(labels), off + 2
        labels.append(buf[off + 1:off + 1 + n].decode())
        off += 1 + n


def build_query(txid, name, qtype=QTYPE_A):
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD=1
    return header + encode_name(name) + struct.pack("!HH", qtype, QCLASS_IN)


def parse_query(pkt):
    txid, flags, qd, _, _, _ = struct.unpack("!HHHHHH", pkt[:12])
    name, off = decode_name(pkt, 12)
    qtype, qclass = struct.unpack("!HH", pkt[off:off + 4])
    return txid, flags, name, qtype, pkt[12:off + 4]


def build_response(query_pkt, answer_ip=None, ttl=300):
    """Answer with an A record, or NXDOMAIN when answer_ip is None."""
    txid, flags, _name, qtype, question = parse_query(query_pkt)
    rd = flags & 0x0100
    if answer_ip is None or qtype != QTYPE_A:
        rcode = 3 if answer_ip is None else 0
        header = struct.pack("!HHHHHH", txid, 0x8080 | rd | rcode, 1, 0, 0, 0)
        return header + question
    header = struct.pack("!HHHHHH", txid, 0x8080 | rd, 1, 1, 0, 0)  # QR, RA
    rdata = bytes(int(o) for o in answer_ip.split("."))
    answer = struct.pack("!HHHIH", 0xC00C, QTYPE_A, QCLASS_IN, ttl, 4) + rdata
    return header + question + answer


def parse_response_ip(pkt):
    """Return the first A record in a response, or None."""
    _, flags, qd, an, _, _ = struct.unpack("!HHHHHH", pkt[:12])
    if flags & 0x000F or an == 0:
        return None
    _, off = decode_name(pkt, 12)
    off += 4
    _, off = decode_name(pkt, off)
    rtype, _, _, rdlen = struct.unpack("!HHIH", pkt[off:off + 10])
    off += 10
    if rtype != QTYPE_A:
        return None
    return ".".join(str(b) for b in pkt[off:off + rdlen])
