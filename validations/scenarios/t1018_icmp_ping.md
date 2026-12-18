# T1018 - Remote System Discovery

## Objective
Detect ICMP echo requests (ping) sent to internal hosts, which adversaries use to find live systems before further reconnaissance or lateral movement.

## Telemetry
- Suricata
- Protocol: ICMP
- Host: SENSOR-NSM

## Detection Logic
See `t1018_icmp_ping.rules`

```
alert icmp any any -> $HOME_NET any (msg:"T1018 ICMP Echo Request to Internal Host"; itype:8; threshold:type limit, track by_src, count 1, seconds 60; classtype:misc-activity; sid:1000006; rev:1;)
```

- `itype:8`: ICMP Echo Request
- `-> $HOME_NET`: only pings of internal hosts are in scope
- `threshold: type limit, track by_src, count 1, seconds 60`: at most one alert per source per minute, so a ping sweep of a /24 produces one alert instead of hundreds

**Mapping change.** This rule was previously mapped to T1046 Network Service Discovery. Pinging a host tells you whether it is up, not which services it runs, so it is host discovery: T1018 Remote System Discovery. Because the rule changed meaning, it was given a new SID (1000006). The old SID, 1000002, is retired and will not be reused.

## Why It Matters
Adversaries may attempt to get a listing of other systems by IP address, hostname, or other logical identifier on a network that may be used for Lateral Movement from the current system. Utilities such as `ping` are commonly used, and ICMP sweeps are one of the simplest ways to map which hosts are alive.

## Expected Artifacts
- ICMP traffic
- Type: 8 (Echo Request)
- Source IP: Attacker
- Destination IP: Target host in `$HOME_NET`
- At most one alert per source per 60 seconds

## Validation
1. Run `ping 10.10.10.20`
2. Run `ping -c 5 10.10.10.20` (Linux) or `ping -n 5 10.10.10.20` (Windows), and confirm only one alert is raised for the burst
3. Verify the alert appears in Security Onion Suricata alerts view

## Result

| Check | Result | Date | Evidence |
|-------|--------|------|----------|
| Live lab validation | Pass (author-observed) | 2026-03-22 | Not retained (lab decommissioned) |
| PCAP replay, current logic | Pass, Suricata 7.0.15 | 2026-12-17 | Alert count in `tests/suricata/t1018_icmp_ping/test_config.json` (`last_verified`) |
| Automated regression | Rule load test on every CI run; PCAP replay skipped because the PCAP is withheld | Every CI run | `tests/suricata/t1018_icmp_ping/` |

The rule logic changed on 2026-12-17 (new SID, `$HOME_NET` scoping, rate limit). The live validation above applied to the previous logic (SID 1000002, every echo request from any source to any destination). The current logic was validated by replaying the captured lab PCAP on 2026-12-17, before the PCAPs were withheld from the repository.

## Tuning Notes
- Ping is common and usually benign: monitoring systems, load balancers and troubleshooting all generate it. This rule is low fidelity (matrix score 2) and is most useful for correlation, for example a ping from a host that shortly afterwards triggers the Nmap or lateral movement rules.
- Suppress known monitoring sources by IP in the Security Onion threshold configuration.
- A sweep-specific variant would track by source and alert on echo requests to many distinct destinations, which Suricata thresholds cannot express directly; that is better done in the SIEM.
