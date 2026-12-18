# T1018 - Remote System Discovery

## Objective
Detect ICMP echo requests to internal hosts, used to find live systems before further reconnaissance.

## Telemetry
- Suricata on SENSOR-NSM (Security Onion), ICMP

## Detection Logic
See `t1018_icmp_ping.rules`.

```
alert icmp any any -> $HOME_NET any (msg:"T1018 ICMP Echo Request to Internal Host"; itype:8; threshold:type limit, track by_src, count 1, seconds 60; classtype:misc-activity; sid:1000006; rev:1;)
```

- `itype:8`: echo request; `-> $HOME_NET`: internal targets only
- `threshold: type limit`: at most one alert per source per minute, so a sweep produces one alert, not hundreds

Mapped to T1018 rather than T1046: a ping shows whether a host is up, not which services it runs.

## Why It Matters
Ping sweeps are the simplest way to map live hosts ahead of lateral movement.

## Expected Artifacts
- ICMP type 8 from the attacker to a host in `$HOME_NET`
- At most one alert per source per 60 seconds

## Validation
1. `ping -n 5 10.10.10.20` (Windows) or `ping -c 5 10.10.10.20` (Linux)
2. Confirm a single alert for the burst in Security Onion

## Result

| Check | Result | Evidence |
|-------|--------|----------|
| Lab validation (March 2026, initial revision) | Pass | Observed in the lab; artifacts not retained |
| PCAP replay (Suricata 7.0.15) | Pass, 9 alerts | `last_verified` in `tests/suricata/t1018_icmp_ping/test_config.json` |

## Tuning Notes
- Ping is usually benign (monitoring, troubleshooting). Score 2: best used for correlation, for example a ping followed by the Nmap or lateral movement rules.
- Suppress monitoring sources in the Security Onion threshold configuration.
- Counting distinct destinations per source (true sweep detection) is better done in the SIEM.
