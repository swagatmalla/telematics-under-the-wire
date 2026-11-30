"""Network layout, hostnames and secrets for the simulated environment.

Every host gets its own IP. During a real capture, scripts/capture.sh adds
these IPs as aliases on the macOS loopback interface (lo0), so every packet
is genuine traffic between real sockets, just never leaving the machine.

Addresses come from private (10/8) and IETF documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), so they can never collide
with real Internet hosts. Hostnames use the reserved `.example` TLD.

Set ELD_HUNT_TESTMODE=1 to collapse everything onto 127.0.0.1 with
unprivileged ports. That lets the pipeline be tested without sudo; the
traffic is just not captured.
"""

import os

TESTMODE = os.environ.get("ELD_HUNT_TESTMODE") == "1"

# ---------------------------------------------------------------- hosts
# Truck cellular gateways (ELD head unit + driver tablet share this IP via NAT)
TRUCK_IPS = {
    "T-101": "10.64.0.101",
    "T-102": "10.64.0.102",
    "T-103": "10.64.0.103",
}
FLEET_RESOLVER_IP = "10.64.0.53"     # carrier-provided DNS resolver
TSP_API_IP = "198.51.100.20"         # TrailMark Telematics cloud API
ROGUE_DNS_IP = "203.0.113.66"        # attacker-controlled DNS server (exfil sink)
FENCE_IP = "203.0.113.77"            # accomplice "dispatch" server (TLS)
ACCOMPLICE_IP = "192.0.2.88"         # accomplice laptop that reuses the leaked key

ALL_IPS = [
    *TRUCK_IPS.values(), FLEET_RESOLVER_IP, TSP_API_IP,
    ROGUE_DNS_IP, FENCE_IP, ACCOMPLICE_IP,
]

HTTP_PORT = 80
TLS_PORT = 443
DNS_PORT = 53

if TESTMODE:
    TRUCK_IPS = {k: "127.0.0.1" for k in TRUCK_IPS}
    FLEET_RESOLVER_IP = TSP_API_IP = ROGUE_DNS_IP = FENCE_IP = ACCOMPLICE_IP = "127.0.0.1"
    HTTP_PORT, TLS_PORT = 18080, 18443
    FLEET_DNS_PORT, ROGUE_DNS_PORT = 10053, 10054
else:
    FLEET_DNS_PORT = ROGUE_DNS_PORT = DNS_PORT

# ------------------------------------------------------------ hostnames
TSP_API_HOST = "api.trailmark.example"
FENCE_HOST = "dispatch.quarryline.example"
EXFIL_DOMAIN = "sync-cdn-telemetry.example"

# What the legitimate fleet resolver answers.
FLEET_DNS_ZONE = {
    TSP_API_HOST: "198.51.100.20",
    FENCE_HOST: "203.0.113.77",
}

# ------------------------------------------------------------- secrets
# Shared fleet API key. Every ELD sends it in plaintext over HTTP, which is
# the core vulnerability (artifact 1).
FLEET_API_KEY = "tmk_live_7Hq2RidgeLn9vX4cF3s8KpW1"

FLAG = "CS565{f0ll0w_th3_0d0m3t3r_n0t_th3_gps}"
