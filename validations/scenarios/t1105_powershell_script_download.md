# T1105 - Ingress Tool Transfer

## Objective
Detect an internal host downloading a PowerShell script (`.ps1`) over HTTP, which may indicate an attacker staging tooling on the host.

## Telemetry
- Suricata
- Protocol: HTTP
- Host: SENSOR-NSM

## Detection Logic
See `t1105_powershell_script_download.rules`

```
alert http $HOME_NET any -> any any (msg:"T1105 PowerShell Script (.ps1) Download over HTTP"; flow:established,to_server; http.method; content:"GET"; http.uri; content:".ps1"; nocase; pcre:"/\.ps1(?:\?|$)/i"; classtype:trojan-activity; sid:1000007; rev:1;)
```

- `$HOME_NET any -> any any`: requests from internal hosts, to any server
- `http.method; content:"GET"`: download requests only
- `http.uri; content:".ps1"; pcre:"/\.ps1(?:\?|$)/i"`: the URI path ends in `.ps1`, optionally followed by a query string. This avoids matching URIs that merely contain `.ps1` somewhere in the middle (for example `/docs/.ps1-guide.html`).

**Mapping change.** This rule was previously mapped to T1059.001 PowerShell. What the network sensor sees is a script file being fetched onto a host, which is T1105 Ingress Tool Transfer. Whether the script is then executed (T1059.001) is only visible on the host, for example through the Splunk PowerShell rule (`t1059.001_powershell_execution.spl`). Because the rule changed meaning, it was given a new SID (1000007). The old SID, 1000005, is retired and will not be reused.

## Why It Matters
Adversaries may transfer tools or other files from an external system into a compromised environment. Tools or files may be copied from an external adversary-controlled system to the victim network through the command and control channel or through alternate protocols such as HTTP. PowerShell scripts are a common payload for this, because they can be fetched and run with built-in tooling.

## Expected Artifacts
- HTTP GET request from an internal host
- URI path ending in `.ps1`
- In the lab capture: `GET /test.ps1` from WIN-ENDPOINT-01 (`10.10.10.20`) with a User-Agent containing `WindowsPowerShell/5.1.26100.7920`

## Validation
1. On the attacker machine, host a simple HTTP server serving a test PowerShell file:
   `python3 -m http.server 8080`
2. Create a dummy `.ps1` file in the same directory:
   `echo "Write-Host 'test'" > test.ps1`
3. From the Windows endpoint, trigger an HTTP download:
   `powershell -Command "Invoke-WebRequest -Uri http://10.10.10.50:8080/test.ps1 -OutFile C:\Temp\test.ps1"`
4. Verify the alert fires in Security Onion under Suricata alerts
5. Confirm the source IP matches the endpoint and the URI ends in `.ps1`

## Result

| Check | Result | Date | Evidence |
|-------|--------|------|----------|
| Live lab validation | Pass (author-observed) | 2026-03-18 | Not retained (lab decommissioned) |
| PCAP replay, current logic | Pass, Suricata 7.0.15 | 2026-12-17 | Alert count in `tests/suricata/t1105_powershell_script_download/test_config.json` (`last_verified`) |
| Automated regression | Rule load test on every CI run; PCAP replay skipped because the PCAP is withheld | Every CI run | `tests/suricata/t1105_powershell_script_download/` |

The rule logic changed on 2026-12-17 (new SID and mapping, `$HOME_NET` source scoping, end-of-path URI match). The live validation above applied to the previous logic (SID 1000005, any GET whose URI contained `.ps1`). The current logic was validated by replaying the captured lab PCAP on 2026-12-17, before the PCAPs were withheld from the repository.

## Tuning Notes
- Software deployment and management tooling can legitimately fetch `.ps1` files. Exclude known internal repositories by destination.
- Blind to HTTPS, which is how most real script downloads happen. TLS inspection, proxy logs or host telemetry are needed for that.
- Scripts served under another extension (`.txt`, no extension) are missed. Matching the PowerShell User-Agent (`WindowsPowerShell/`) on any download would be a broader companion rule.
