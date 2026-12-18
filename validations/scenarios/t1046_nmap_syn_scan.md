# T1046 - Network Service Discovery

## Objective
Detect Nmap SYN scans of internal hosts by matching the shape and rate of Nmap's raw SYN probes.

## Telemetry
- Suricata on SENSOR-NSM (Security Onion), TCP

## Detection Logic
See `t1046_nmap_syn_scan.rules`.

```
alert tcp any any -> $HOME_NET any (msg:"T1046 Nmap SYN Scan (raw SYN, window 1024)"; flow:stateless; flags:S,12; window:1024; dsize:0; ack:0; threshold:type both, track by_src, count 20, seconds 10; classtype:attempted-recon; sid:1000001; rev:2;)
```

- `flags:S,12`: SYN only (CWR/ECE ignored)
- `window:1024`, `dsize:0`, `ack:0`: the raw probe Nmap crafts for `-sS`
- `threshold: type both`: one alert per source per 10 seconds, after 20 matching probes

**Fingerprint evidence.** In the lab capture, all 131,228 probes from ATTACKER (`10.10.10.50`) had a 1024-byte window and a 24-byte TCP header (MSS option only). Normal OS SYNs carry SACK, window-scale and timestamp options with a larger window, and do not match.

## Why It Matters
Port scans enumerate exposed services, including those vulnerable to remote exploitation.

## Expected Artifacts
- SID 1000001 from `10.10.10.50` to lab hosts
- SYN packets with window 1024 and no payload

## Validation
1. `nmap -sS 10.10.10.20`
2. `nmap -sS -T4 -p- 10.10.10.20`
3. Confirm the alert and IPs in Security Onion

## Result

| Check | Result | Evidence |
|-------|--------|----------|
| Lab validation (March 2026, initial revision) | Pass | Observed in the lab; artifacts not retained |
| PCAP replay (Suricata 7.0.15) | Pass, 10 alerts | `last_verified` in `tests/suricata/t1046_nmap_syn_scan/test_config.json` |

## Tuning Notes
- Misses connect scans (`-sT`), custom windows and slow scans (`-T0`/`-T1`); a companion rule such as 100 probes in 300 seconds covers the latter.
- Suppress approved vulnerability scanners by source IP in the threshold configuration.
- Requires `$HOME_NET` to be set correctly on the sensor.
