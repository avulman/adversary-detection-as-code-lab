# Detection Coverage Matrix

Implemented detections mapped to MITRE ATT&CK, with telemetry, alert logic, fidelity score and known gaps. Each row corresponds to one file in `detections/`.

| Rule File | Technique | Tactic | Detection | Data Source | Platform | Alert Logic | Score | Coverage Area | Gaps / Notes |
|-----------|-----------|--------|-----------|-------------|----------|-------------|-------|---------------|--------------|
| `t1003.001_lsass_access` | T1003.001 | Credential Access | LSASS Access | Sysmon (Event ID 10) | Splunk | Scheduled search, every 5 min | 4 | LSASS memory access | 11 read/full-access masks; full-path caller allowlist. Misses dumping without a new LSASS handle (handle duplication, kernel drivers). |
| `t1012_query_registry` | T1012 | Discovery | Registry Query via reg.exe | Sysmon (Event ID 1) | Splunk | Scheduled search, every 5 min | 2 | `reg query` enumeration | reg.exe only (`Image` or `OriginalFileName`). PowerShell, WMI and API reads not covered. Routine in admin scripts; hunting-grade. |
| `t1059.001_powershell_execution` | T1059.001 | Execution | Suspicious PowerShell Command Line | Sysmon (Event ID 1) | Splunk | Scheduled search, every 5 min | 4 | Encoded, hidden, bypass and download-cradle PowerShell | `powershell.exe` and `pwsh.exe`, including renamed binaries. Command-line only; obfuscation and in-script behavior need Event ID 4104. |
| `t1021.001_rdp_connection_zeek_conn` | T1021.001 | Lateral Movement | East-West RDP Connection | Zeek conn | Security Onion (Sigma) | Sigma rule | 3 | Internal-to-internal TCP 3389 | Port-based; misses RDP on other ports or tunnelled. Admin RDP alerts until admin hosts are filtered. |
| `t1021.002_smb_connection_zeek_conn` | T1021.002 | Lateral Movement | East-West SMB Connection to Non-DC Host | Zeek conn | Security Onion (Sigma) | Sigma rule | 3 | Internal-to-internal TCP 445, DC excluded | SMB to the DC is filtered out and not covered. Connection-level only; cannot distinguish admin shares from file shares. |
| `t1021.004_ssh_connection_zeek_conn` | T1021.004 | Lateral Movement | East-West SSH Connection | Zeek conn | Security Onion (Sigma) | Sigma rule | 3 | Internal-to-internal TCP 22 | Port-based. Automation and admin hosts need a filter. |
| `t1018_icmp_ping` | T1018 | Discovery | ICMP Echo Request to Internal Host | Suricata | Security Onion | Signature, 1 alert per source per 60 s | 2 | Host discovery by ping | Mostly benign on its own; intended for correlation. |
| `t1046_nmap_syn_scan` | T1046 | Discovery | Nmap SYN Scan (raw SYN, window 1024) | Suricata | Security Onion | Threshold signature, 20 SYNs per source in 10 s | 4 | Port scanning | Keys on Nmap's raw-SYN fingerprint. Misses connect scans, custom windows and slow scans. |
| `t1105_powershell_script_download` | T1105 | Command and Control | PowerShell Script (.ps1) Download over HTTP | Suricata | Security Onion | Signature | 3 | Script retrieval over HTTP | URI ending in `.ps1` from an internal host. Blind to HTTPS and other extensions. |
| `t1071.001_http_user_agent_python_requests` | T1071.001 | Command and Control | Suspicious HTTP User-Agent Python Requests | Suricata | Security Onion | Signature | 3 | Scripted HTTP / custom tooling | Inbound to `$HOME_NET` only. Evaded by changing the User-Agent; blind to HTTPS. |

## Scoring

**Score** is expected alert fidelity in this environment (1 to 5):

| Score | Meaning | Sigma `level` |
|-------|---------|---------------|
| 1 | Mostly benign; hunting or correlation only | `low` |
| 2 | Often benign; low priority alone | `low` |
| 3 | Worth triage, frequently benign | `medium` |
| 4 | Usually malicious or unauthorized | `high` |
| 5 | Should essentially never be benign | `critical` |

Scores are analyst judgement based on rule scoping and lab observation, not measured false-positive rates.

## Gaps
- No persistence, identity or cloud coverage
- Credential access limited to LSASS
- Lateral movement is connection-level (no authentication or share context)
- No endpoint and network correlation
- Port- and string-based rules need environment-specific allowlists before production use
