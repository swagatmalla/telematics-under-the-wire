# Answer Key

All filters are Wireshark display filters for `hunt.pcap`. `solutions/solve.py` runs the same filters through `tshark` and prints every answer below, so use it to re-check the key after regenerating the pcaps.

Tip: add a custom column for `http.file_data` to see request bodies inline. Alternatively, use *File → Export Objects → HTTP*, or right-click a packet and choose *Follow → HTTP Stream*.

---

### Q1 - Recon
**Filter:** `dns.flags.response == 1`, then *Statistics → Conversations → IPv4*

**Answer:** `api.trailmark.example` → **198.51.100.20**, port 80 (plain HTTP). There are **3 gateways**: 10.64.0.101, .102 and .103. They resolve through the fleet resolver at 10.64.0.53.

### Q2 - Credentials in the clear
**Filter:** `http.request.line contains "X-API-Key"`

**Steps:** Open any POST and expand *Hypertext Transfer Protocol*.

**Answer:** Header **`X-API-Key`**, value **`tmk_live_7Hq2RidgeLn9vX4cF3s8KpW1`**. It is one fleet-wide key, shared by every truck and sent unencrypted.

### Q3 - Someone else is watching
**Filter:** `http.request && !(ip.src == 10.64.0.0/24)`

**Answer:** **192.0.2.88**, User-Agent **`python-requests/2.31.0`**. It sends `GET /v1/vehicle_locations_latest?source_vehicle_id=T-103` **3 times**: 22:25, 00:40 and 02:20 CST. Each 200 response shows T-103 "at" the travel plaza, so the accomplice is confirming the spoofed cover story is holding.

### Q4 - The driver's story
**Filter:** `http.request.uri == "/v1/hos_events" && ip.src == 10.64.0.103`

**Answer:**

| occurred_at (UTC) | CST | duty_status_code | location |
|---|---|---|---|
| 2026-11-12T23:30:29Z | 17:30 | ON_DUTY | Ridgeline Yard, Chicago |
| 2026-11-12T23:45:07Z | 17:45 | DRIVING | En route |
| 2026-11-13T03:18:40Z | **21:18** | **OFF_DUTY** | **Prairie Star Travel Plaza, Litchfield, IL** ("Off duty - staying at motel") |

There are **no further HOS events**. The log claims he was off duty for the rest of the night.

### Q5 - The engine tells the truth
**Filters:**
- `http.request.uri == "/v1/engine_statuses" && ip.src == 10.64.0.103`
- `http.request.uri == "/v1/vehicle_locations" && ip.src == 10.64.0.103` (add columns for `occurred_at`, `speed_mph` and `odometer_mi`)

**Answer:**
- Engine **OFF at 21:17**. Then **ON at 22:10** (04:10:17Z), and **OFF at 03:10** (09:10:20Z).
- Odometer goes from **412,868.5 to 413,179.2 = 310.7 mi** while the driver was OFF_DUTY. Engine hours rise 15,026.32 → 15,031.32 (**+5.0 h**).
- Speeds are 52–68 mph, max **68 mph**.
- An ELD must auto-switch to DRIVING above 5 mph, so this record shows log tampering or an unidentified driver. Either way the truck moved and the driver's account is false.

### Q6 - Impossible travel
**Filter:** same `vehicle_locations` filter as Q5.

**Answer:** From 22:10 on, T-103 reports the **same coordinates (39.189, -89.638)**, the travel plaza, give or take 0.00003°. Yet the same records show 52–68 mph and a rising odometer. That's **57 "parked" fixes while moving**.

The biggest jump is between these two fixes:
- 2026-11-13T08:46:16Z (02:46 CST) at (39.18899, -89.63798), Litchfield IL
- 2026-11-13T08:51:39Z (02:51 CST) at (37.09896, -94.16752), about 20 mi east of Joplin MO

That's **≈285 mi in 5.4 min ≈ 3,180 mph**. The GPS was spoofed or replayed to hold the truck at the plaza, and the true position reappeared when the spoofer turned off. The odometer (310.7 mi) agrees with the real route Litchfield → St. Louis → I-44 → Joplin.

Haversine check: `d = 2R·asin(√(sin²(Δφ/2) + cosφ1·cosφ2·sin²(Δλ/2)))`, with R = 3958.8 mi.

### Q7 - Data leaving by the side door
**Filters:**
- `dns && ip.src == 10.64.0.103 && !(ip.dst == 10.64.0.53)`
- `dns.qry.name contains "sync-cdn-telemetry"`

**Answer:** Server **203.0.113.66**. Domain **`sync-cdn-telemetry.example`**. There are 34 queries, of the form `<base32>.<msg>-<seq>-<total>.x.sync-cdn-telemetry.example`.

**Decode:** group by message number, sort by sequence number, concatenate the first labels, uppercase, pad with `=` to a multiple of 8, then base32-decode. CyberChef recipe: *To Upper case → From Base32*. Or run `python3 solutions/decode_exfil.py output/hunt.pcap`.

- **msg 1 (22:12):** `{"type":"drv","unit":"T-103","driver":"Dale Whitaker","cdl":"IL W360-1185-2263","load":"BOL 88213 - consumer electronics (OLED TVs), 26 pallets, est. value $1.4M","seal":"RF-55120"}`
- **msgs 2–10:** the real position every 30 min. It moves from St. Louis (38.81, -90.02) along I-44 through Rolla and Springfield MO.
- **02:42 CST (msg 10):** **lat 37.1186, lon -94.0109**, 59 mph, on I-44 about 25 mi east of Joplin MO. At that moment the API still showed the truck at Litchfield.

### Q8 - Follow the money
**Filter:** `tls.handshake.extensions_server_name`

**SNI:** **`dispatch.quarryline.example`** (203.0.113.77:443, TLS 1.3, self-signed cert). There are two sessions, at 22:07 and 03:13.

**Decrypt:** *Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename* = `sslkeys.log`. Then filter `http && ip.addr == 203.0.113.77`.

**Session 1 (22:07):**
- Tablet: `"Seal RF-55120 intact. Tracker cover going live. Rolling at 22:10."`
- Server: `route: "I-55 S -> I-270 W -> I-44 W. Do not stop. Keep the cover running until Springfield."`, gate code 4471

**Session 2 (03:13):**
- Tablet: `"At the gate. 26 pallets, seal intact. Unit going dark now."`
- Server: `drop_site: "Quarry Line Logistics, 2900 Quarry Line Rd, Joplin, MO 64801"`, `dock: "Bay 4"`, `buyer_ref: "QL-7741"`

**Flag:** `CS565{f0ll0w_th3_0d0m3t3r_n0t_th3_gps}`

### Bonus - sample summary
T-103's ELD shows the driver logged OFF_DUTY at 21:18. The engine restarted at 22:10 and the truck drove 310.7 mi over 5 hours, while its GPS was spoofed to stay at the Litchfield plaza. An outside host used the fleet's leaked API key to monitor that false position. Meanwhile an implant on T-103 sent the driver's identity, the load details and the truck's real location to a rogue DNS server. TLS check-ins from the driver's own tablet, decrypted with keys from that tablet, show him coordinating departure and delivery with a receiver at 2900 Quarry Line Rd, Joplin MO. That places the driver in the truck during the theft.
