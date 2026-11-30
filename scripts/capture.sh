#!/usr/bin/env bash
# Generate the scavenger hunt pcaps from live traffic on macOS.
#
#   sudo ./scripts/capture.sh          # real capture -> output/baseline.pcap, output/hunt.pcap
#   ./scripts/capture.sh --test        # dry run on 127.0.0.1, no sudo, no capture
#
# Real mode: adds the scenario IPs as aliases on lo0, starts the mock servers
# bound to those IPs, records lo0 with tcpdump while the device client replays
# the timeline, then removes the aliases. Needs root for tcpdump, the lo0
# aliases and ports 53/80/443.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="$ROOT/.venv/bin/python"
OUT="$ROOT/output"
LOGS="$OUT/logs"
ACCEL="${ACCEL:-600}"
TEST=0
[[ "${1:-}" == "--test" ]] && TEST=1

cd "$ROOT"
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$OUT" "$LOGS"

if [[ $TEST == 1 ]]; then
  export ELD_HUNT_TESTMODE=1
else
  [[ $EUID -eq 0 ]] || { echo "Run with sudo (or use --test)"; exit 1; }
fi

# Read addresses/ports from the single source of truth.
cfg() { "$PY" -c "from eld_hunt import config as c; print($1)"; }
IPS=$(cfg "' '.join(c.ALL_IPS)")
API_IP=$(cfg c.TSP_API_IP);   HTTP_PORT=$(cfg c.HTTP_PORT)
FENCE_IP=$(cfg c.FENCE_IP);   TLS_PORT=$(cfg c.TLS_PORT)
FENCE_HOST=$(cfg c.FENCE_HOST)

PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ $TEST == 0 ]]; then
    for ip in $IPS; do ifconfig lo0 -alias "$ip" 2>/dev/null || true; done
    [[ -n "${SUDO_USER:-}" ]] && chown -R "$SUDO_USER" "$OUT"
  fi
}
trap cleanup EXIT

if [[ $TEST == 0 ]]; then
  for ip in $IPS; do ifconfig lo0 alias "$ip" 255.255.255.255; done
fi

# Self-signed cert for the accomplice's TLS server.
if [[ ! -f "$OUT/fence.key" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout "$OUT/fence.key" -out "$OUT/fence.crt" \
    -subj "/O=QL Dispatch/CN=$FENCE_HOST" \
    -addext "subjectAltName=DNS:$FENCE_HOST" 2>/dev/null
fi

wait_port() {  # wait until a TCP port accepts connections
  for _ in $(seq 50); do
    "$PY" -c "import socket,sys; socket.create_connection(('$1',$2),0.2)" 2>/dev/null && return 0
    sleep 0.2
  done
  echo "server on $1:$2 did not start"; exit 1
}

run_mode() {
  local mode=$1
  echo "=== $mode ==="
  PIDS=()
  local rogue=""; [[ $mode == hunt ]] && rogue="--rogue"

  "$PY" -m uvicorn eld_hunt.mock_api:app --host "$API_IP" --port "$HTTP_PORT" \
      --timeout-keep-alive 120 > "$LOGS/$mode-api.log" 2>&1 &
  PIDS+=($!)
  "$PY" -m eld_hunt.dns_server $rogue > "$LOGS/$mode-dns.log" 2>&1 &
  PIDS+=($!)
  if [[ $mode == hunt ]]; then
    "$PY" -m uvicorn eld_hunt.fence_api:app --host "$FENCE_IP" --port "$TLS_PORT" \
        --ssl-keyfile "$OUT/fence.key" --ssl-certfile "$OUT/fence.crt" \
        > "$LOGS/$mode-fence.log" 2>&1 &
    PIDS+=($!)
    wait_port "$FENCE_IP" "$TLS_PORT"
  fi
  wait_port "$API_IP" "$HTTP_PORT"

  local keylog="$OUT/sslkeys.log"
  [[ $mode == hunt ]] && rm -f "$keylog"

  local tcpdump_pid=""
  if [[ $TEST == 0 ]]; then
    tcpdump -i lo0 -s 0 -U -w "$OUT/$mode.pcap" \
      "net 10.64.0.0/24 or net 198.51.100.0/24 or net 203.0.113.0/24 or net 192.0.2.0/24" \
      2> "$LOGS/$mode-tcpdump.log" &
    tcpdump_pid=$!
    sleep 1
  fi

  "$PY" -m eld_hunt.device_client "$mode" --accel "$ACCEL" --keylog "$keylog" \
      | tee "$LOGS/$mode-client.log"

  if [[ -n "$tcpdump_pid" ]]; then
    sleep 1; kill -INT "$tcpdump_pid"; wait "$tcpdump_pid" || true
    echo "wrote $OUT/$mode.pcap"
  fi
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  PIDS=()
}

MODES="${MODES:-baseline hunt}"
for m in $MODES; do run_mode "$m"; done
echo "done. key log: $OUT/sslkeys.log"
