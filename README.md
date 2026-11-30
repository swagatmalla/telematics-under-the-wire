# Telematics Under the Wire

A Wireshark scavenger hunt for commercial vehicle IoT forensics, built for the CS565 final project.

A Python ELD simulator generates a night of telematics traffic for a three-truck fleet. The traffic is sent over real sockets to mock servers and captured with `tcpdump`. Hidden in the capture is a cargo theft: one driver claims he was off duty while his truck was driven 310 miles under a spoofed GPS. All data is synthetic.

## Layout

```
eld_hunt/
  config.py         network map, hostnames, API key, flag (single source of truth)
  fleet.py          fictional trucks/drivers/places + geo helpers
  scenario.py       deterministic timeline of every event (the storyline)
  device_client.py  replays the timeline as real traffic from each host's own IP
  mock_api.py       TrailMark TSP API (FastAPI, plain HTTP, X-API-Key auth)
  fence_api.py      accomplice dispatch server (FastAPI over TLS)
  dns_server.py     fleet resolver + rogue exfil DNS server
  dnswire.py        minimal DNS packet encode/decode
scripts/capture.sh  generates output/baseline.pcap, output/hunt.pcap, output/sslkeys.log
docs/scenario.md    storyline, network map, timeline, artifact list   (instructor)
docs/questions.md   case brief + 8 questions                           (participant handout)
solutions/          answer_key.md, solve.py (auto-solver), decode_exfil.py
```

## Regenerating the pcaps (macOS)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
sudo ./scripts/capture.sh            # ~2.5 minutes, writes output/*.pcap + output/sslkeys.log
```

The capture needs root for three things:
- `tcpdump` on `lo0`
- temporary `lo0` IP aliases (removed on exit)
- ports 53, 80 and 443

Options:
- `ACCEL=600` (default) compresses 5 simulated minutes into 0.5 s of capture.
- `MODES=hunt` regenerates only the hunt capture.
- `./scripts/capture.sh --test` runs the whole pipeline on 127.0.0.1 without sudo or capture. Use it to test changes.

The timeline is seeded, so payload contents are identical on every run. Only packet timestamps, TCP ports, DNS transaction IDs and TLS keys change.

## Checking the answer key

```bash
brew install wireshark               # provides tshark
python3 solutions/solve.py output/hunt.pcap output/sslkeys.log
python3 -m eld_hunt.scenario hunt    # print the event timeline without sending anything
```

## Artifacts

| # | Artifact | How it is found |
|---|---|---|
| 1 | Plaintext API key in `X-API-Key` + reuse by an outside host | `http.request.line contains "X-API-Key"` |
| 2 | GPS spoofing: frozen fixes, then a 285 mi / 5 min jump | haversine on consecutive `vehicle_locations` |
| 3 | HOS OFF_DUTY vs. engine ON + 310.7 mi odometer growth | compare `hos_events` vs `engine_statuses` / odometer |
| 4 | DNS exfiltration of driver/load data and the true route | base32 labels to 203.0.113.66 |
| 5 | TLS check-ins decrypted with `sslkeys.log` | TLS prefs → key log file; contains the flag |

## Distributing the hunt

Give participants `output/hunt.pcap`, `output/sslkeys.log`, `output/baseline.pcap` (optional) and `docs/questions.md`. Keep `docs/scenario.md` and `solutions/` private.
