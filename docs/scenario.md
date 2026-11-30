# Scenario Outline - "The Night T-103 Went Missing"

*Instructor document: contains spoilers.*

## Storyline

**Ridgeline Freight Co.** runs three trucks. Each has an electronic logging device (ELD) that reports GPS, engine status and Hours-of-Service (HOS) duty status to its telematics provider, **TrailMark Telematics**, over HTTP.

On the evening of **Thursday, Nov 12, 2026**, truck **T-103**, driven by **Dale Whitaker**, leaves Chicago for St. Louis with **26 pallets of OLED TVs (BOL 88213, about $1.4M)**. At 21:18 CST, Whitaker parks at the Prairie Star Travel Plaza in Litchfield, IL and logs **OFF_DUTY** ("staying at motel").

At 06:10 the next morning, Whitaker reports the truck stolen from the plaza. His claim: he was off duty all night, the truck never moved while he slept, and the dispatcher's map showed it parked at the plaza until it vanished.

The fleet's network traffic tells a different story. Whitaker was working with a cargo theft crew:

1. The crew sniffed the fleet's **API key** off the unencrypted ELD traffic and uses it from their own laptop to watch what the dispatcher sees.
2. At 22:10 a **GPS spoofer** freezes T-103's reported position at the plaza. The ELD's engine-bus data (speed, odometer, engine hours) keeps telling the truth.
3. Whitaker never logs DRIVING, so his **HOS log says OFF_DUTY** while the engine reports the truck moving at highway speed for 5 hours.
4. An implant on the ELD gateway **exfiltrates** driver, load and seal details, then the truck's *real* position every 30 minutes, to the crew's DNS server. The data is hidden in DNS query names.
5. Whitaker's tablet checks in with the crew's **dispatch server over TLS** before leaving and on arrival at the drop site.
6. About 25 miles from Joplin, MO the spoofer shuts off, and the GPS **jumps ~285 miles in ~5 minutes**.
7. At 03:10 the engine shuts off at the drop site and the ELD is unplugged.

The investigator receives `hunt.pcap` plus a TLS key log recovered from Whitaker's seized tablet. Their job is to reconstruct the night and find where the cargo went.

## Network map

| Host | IP | Role |
|---|---|---|
| T-101 gateway | 10.64.0.101 | Normal truck (Chicago → Indianapolis) |
| T-102 gateway | 10.64.0.102 | Normal truck (Chicago → Detroit) |
| T-103 gateway | 10.64.0.103 | Stolen truck. The ELD and the driver's tablet share this IP |
| Fleet resolver | 10.64.0.53 | Legitimate DNS |
| api.trailmark.example | 198.51.100.20 | TSP API, plain HTTP :80 |
| Rogue DNS | 203.0.113.66 | Exfil sink for `*.sync-cdn-telemetry.example` |
| dispatch.quarryline.example | 203.0.113.77 | Crew's dispatch server, TLS :443 |
| Accomplice laptop | 192.0.2.88 | Reuses the stolen API key |

All IPs come from private or IETF documentation ranges. All names, people, companies, VINs and CDL numbers are fictional.

## Timeline (CST)

| Time | Event |
|---|---|
| 16:00 / 16:30 | T-101, T-102 go on duty (normal baseline behavior throughout) |
| 17:30 | T-103 ON_DUTY at the Chicago yard. 17:45 DRIVING south on I-55 |
| 21:17–21:18 | T-103 engine OFF, driver **OFF_DUTY** at the Litchfield travel plaza, odometer 412,868.5 |
| 22:07 | Tablet TLS check-in #1: "ready" (decrypted response contains the route) |
| 22:10 | **Engine ON**. GPS frozen at the plaza, no DRIVING event |
| 22:12 | DNS exfil msg 1: driver name, CDL number, load, seal number |
| 22:25, 00:40, 02:20 | Accomplice laptop GETs `vehicle_locations_latest` for T-103 using the fleet key |
| 22:42 → 02:42 | DNS exfil msgs 2–10: real position every 30 min (I-55 → I-44 through Missouri) |
| 02:46 → 02:51 | **GPS jump**: plaza (39.189, -89.638) → (37.099, -94.168), 285 mi in 5.4 min |
| 03:10 | Engine OFF at the drop site. Odometer 413,179.2 (**+310.7 mi** while "off duty") |
| 03:13 | Tablet TLS check-in #2: "arrived". Response contains drop site, buyer ref and the **flag** |
| — | ELD unplugged. No further T-103 traffic. T-101/T-102 keep sending parked pings until 03:30 |

## Planted artifacts

| # | Artifact | Where it lives | Milestone |
|---|---|---|---|
| 1 | Plaintext API key leak | `X-API-Key` header on every HTTP request to the TSP | Mid-project |
| 1b | Key reuse by an outside host | HTTP GETs from 192.0.2.88 with `python-requests` UA | Mid-project |
| 2 | GPS spoofing jump | 57 frozen fixes with speed > 0, then an impossible-speed jump | Mid-project |
| 3 | HOS/engine contradiction | OFF_DUTY HOS event, then engine ON with 310.7 mi odometer growth | Mid-project |
| 4 | DNS exfiltration | Base32 labels in queries to 203.0.113.66 (10 messages) | Final |
| 5 | TLS stream decrypted with a key log | Two TLS 1.3 sessions to 203.0.113.77, keys in `sslkeys.log` | Final |

## Baseline capture

`baseline.pcap` is the same evening with no theft. T-103 parks at Litchfield, goes OFF_DUTY, then switches to SLEEPER and sends parked pings (engine OFF, speed 0) all night. It shows what normal looks like: three gateways, one resolver, one API host, no TLS and no outside hosts.
