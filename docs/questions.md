# Telematics Under the Wire - Scavenger Hunt

## Case brief

You are a forensic examiner for the insurer of **Ridgeline Freight Co.** On the morning of Nov 13, 2026, driver **Dale Whitaker** reported that his truck, **T-103**, was stolen overnight from the Prairie Star Travel Plaza in Litchfield, IL, along with 26 pallets of electronics. He says he went off duty at the plaza around 21:20 CST, stayed at a motel, and found the truck gone at 06:10.

The fleet's cellular gateway recorded all telematics traffic for the night. Whitaker's tablet was seized, and a TLS key log file was recovered from it.

**Evidence provided**
- `hunt.pcap`: network capture of the fleet's telematics traffic
- `sslkeys.log`: TLS key log file recovered from the driver's tablet
- `baseline.pcap` (optional): a normal night's traffic, for comparison

**Notes**
- ELD devices batch their uploads, so use each record's `occurred_at` field for event times, not the packet timestamp. Times in the payloads are UTC. Local time is CST (UTC−6).
- Wireshark's JSON dissector shows each request body under *JavaScript Object Notation* in the packet details pane.

## Questions

**Q1 - Recon.** What hostname and IP address does the fleet's telematics provider API use? How many trucks (gateway IPs) are sending telemetry?

**Q2 - Credentials in the clear.** ELDs authenticate to the API with every request. What header carries the credential, and what is its value?

**Q3 - Someone else is watching.** One host that is *not* a fleet gateway uses that same credential. What is its IP address, what tool or library does it appear to use, which endpoint does it query, and how many times?

**Q4 - The driver's story.** Using T-103's HOS (duty status) events, at what local time did the driver go OFF_DUTY, and at what location? Did T-103 log any later duty status change?

**Q5 - The engine tells the truth.** After the driver went OFF_DUTY, what did T-103's engine status reports say, and when (local time)? How many miles did the odometer advance while the driver was "off duty"? What was the highest speed reported during that time?

**Q6 - Impossible travel.** T-103's reported GPS position looks suspicious after 22:10. Describe what is wrong with the fixes. Find the pair of consecutive fixes with the largest jump, and calculate the speed implied by that jump. What does this tell you?

**Q7 - Data leaving by the side door.** T-103's gateway sends DNS queries to a server that is not the fleet resolver. What is that server's IP, and what domain are the queries for? Decode the hidden data. What driver and load details were leaked, and where was the truck *actually* at 02:42 CST?

**Q8 - Follow the money.** T-103's gateway opens encrypted connections to an outside server. What hostname does the client request (SNI)? Decrypt the sessions with `sslkeys.log`. What route was the driver given, where was the cargo delivered, and what is the flag?

**Bonus.** Write a short (3–5 sentence) incident summary suitable for the insurer that ties Whitaker to the theft using only network evidence.
