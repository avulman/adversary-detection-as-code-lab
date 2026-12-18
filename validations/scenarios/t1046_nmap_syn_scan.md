# T1046 - Network Service Discovery

## Objective
Detect Nmap-style TCP SYN scanning of internal hosts by matching the shape of Nmap's raw SYN probes and the rate at which they are sent.

## Telemetry
- Suricata NIDS alert
- Host: SENSOR-NSM (Security Onion)
- Data Source: Network traffic

## Detection Logic
See `t1046_nmap_syn_scan.rules`

```
alert tcp any any -> $HOME_NET any (msg:"T1046 Nmap SYN Scan (raw SYN, window 1024)"; flow:stateless; flags:S,12; window:1024; dsize:0; ack:0; threshold:type both, track by_src, count 20, seconds 10; classtype:attempted-recon; sid:1000001; rev:2;)
```

- `flags:S,12`: SYN only (the CWR/ECE bits are ignored)
- `window:1024`, `dsize:0`, `ack:0`: the raw SYN probe Nmap crafts for `-sS` scans
- `threshold: type both, track by_src, count 20, seconds 10`: alert once per source per 10 seconds, and only after that source has sent 20 matching probes in the window
- `-> $HOME_NET`: only scans of internal hosts are in scope

The previous version matched any 20 SYNs in 10 seconds from any source to any destination, which is ordinary behaviour for a busy client and had nothing specific to Nmap.

**Why window 1024.** In the lab capture of the scan, all 131,228 SYN probes from ATTACKER (`10.10.10.50`) had a TCP window of 1024 and a 24-byte TCP header, meaning the only TCP option was MSS. That is Nmap's raw-SYN fingerprint. SYNs from a normal operating system TCP stack carry SACK, window scale and timestamp options and advertise a much larger window, so they do not match.

## Why It Matters
Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire this information include port and/or vulnerability scans using tools that are brought onto a system.

## Expected Artifacts
- Suricata alert, SID 1000001
- Source IP = ATTACKER (`10.10.10.50`)
- Destination IP = lab subnet target(s)
- TCP SYN packets with window 1024 and no payload

## Validation
1. From the attacker VM, run `nmap -sS 10.10.10.20`
2. Run `nmap -sS -T4 -p- 10.10.10.20`
3. Verify the alert appears in Security Onion
4. Confirm the source and destination IPs match the scan activity

## Result

| Check | Result | Date | Evidence |
|-------|--------|------|----------|
| Live lab validation | Pass (author-observed) | 2026-03-22 | Not retained (lab decommissioned) |
| PCAP replay, current logic | Pass, Suricata 7.0.15 | 2026-12-17 | Alert count in `tests/suricata/t1046_nmap_syn_scan/test_config.json` (`last_verified`) |
| Automated regression | Rule load test on every CI run; PCAP replay skipped because the PCAP is withheld | Every CI run | `tests/suricata/t1046_nmap_syn_scan/` |

The rule logic changed on 2026-12-17 (rev 2). The live validation above applied to the previous logic. The current logic was validated by replaying the captured lab PCAP on 2026-12-17, before the PCAPs were withheld from the repository.

## Tuning Notes
- Misses connect scans (`nmap -sT`, which use the OS TCP stack), scans run with a custom window or other packet-crafting options, and slow scans (`-T0`/`-T1`) that stay below 20 probes in 10 seconds. A slower companion rule (for example 100 probes in 300 seconds) would cover the latter.
- Approved vulnerability scanners will alert. Suppress them by source IP in the Security Onion threshold configuration rather than editing the rule.
- `$HOME_NET` must be set correctly on the sensor for the destination scoping to work.
