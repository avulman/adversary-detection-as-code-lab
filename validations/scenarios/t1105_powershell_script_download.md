# T1105 - Ingress Tool Transfer

## Objective
Detect an internal host downloading a PowerShell script (`.ps1`) over HTTP, a common way to stage tooling.

## Telemetry
- Suricata on SENSOR-NSM (Security Onion), HTTP

## Detection Logic
See `t1105_powershell_script_download.rules`.

```
alert http $HOME_NET any -> any any (msg:"T1105 PowerShell Script (.ps1) Download over HTTP"; flow:established,to_server; http.method; content:"GET"; http.uri; content:".ps1"; nocase; pcre:"/\.ps1(?:\?|$)/i"; classtype:trojan-activity; sid:1000007; rev:1;)
```

- `$HOME_NET any -> any any`: requests from internal hosts
- `http.method; content:"GET"`: downloads only
- `pcre:"/\.ps1(?:\?|$)/i"`: the URI path ends in `.ps1`, optionally followed by a query string

Mapped to T1105 rather than T1059.001: the sensor sees a script being fetched. Execution is only visible on the host and is covered by `t1059.001_powershell_execution.spl`.

## Why It Matters
Attackers pull tools onto compromised hosts over ordinary protocols. PowerShell scripts are a frequent payload because built-in tooling can fetch and run them.

## Expected Artifacts
- HTTP GET from an internal host with a URI ending in `.ps1`
- In the lab capture: `GET /test.ps1` from WIN-ENDPOINT-01 (`10.10.10.20`), User-Agent `WindowsPowerShell/5.1.26100.7920`

## Validation
1. On the attacker: `echo "Write-Host 'test'" > test.ps1` and `python3 -m http.server 8080`
2. On the endpoint: `powershell -Command "Invoke-WebRequest -Uri http://10.10.10.50:8080/test.ps1 -OutFile C:\Temp\test.ps1"`
3. Confirm the alert in Security Onion with the endpoint as source

## Result

| Check | Result | Evidence |
|-------|--------|----------|
| Lab validation (March 2026, initial revision) | Pass | Observed in the lab; artifacts not retained |
| PCAP replay (Suricata 7.0.15) | Pass, 1 alert | `last_verified` in `tests/suricata/t1105_powershell_script_download/test_config.json` |

## Tuning Notes
- Software deployment tooling may fetch `.ps1` files; exclude known internal repositories by destination.
- Blind to HTTPS; proxy logs, TLS inspection or host telemetry are needed there.
- Scripts served under another extension are missed; a companion rule on the `WindowsPowerShell/` User-Agent would broaden coverage.
