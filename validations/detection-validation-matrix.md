# Detection Coverage Matrix

This matrix tracks implemented detections across the lab environment, mapped to MITRE ATT&CK techniques, telemetry sources, validation methods, and current coverage gaps. It is intended to show defensive coverage maturity, identify blind spots, and guide future detection engineering efforts.

There is one row per detection file in `detections/`. `scripts/validate_repo.py` checks this in both directions: every detection must have a row, and every row must point to a detection that exists.

| Rule File | Technique | Tactic | Detection | Data Source | Platform | Alert Logic | Score | Coverage Area | Gaps / Notes |
|-----------|-----------|--------|-----------|-------------|----------|-------------|-------|---------------|--------------|
| `t1003.001_lsass_access` | T1003.001 | Credential Access | LSASS Access | Sysmon (Event ID 10) | Splunk | Scheduled search, every 5 min | 4 | Credential dumping / LSASS memory access | Matches 11 read/full-access masks and excludes five known system callers by full path. Misses dumping that avoids opening a handle to LSASS (e.g. via an already-open handle or a kernel driver), and any access mask not on the list. |
| `t1012_query_registry` | T1012 | Discovery | Registry Query via reg.exe | Sysmon (Event ID 1) | Splunk | Scheduled search, every 5 min | 2 | Registry enumeration with `reg query` | reg.exe only, matched on `Image` or `OriginalFileName` so a renamed copy is still caught. Does not cover PowerShell (`Get-ItemProperty`), WMI or direct API queries. Admin scripts and installers run `reg query` routinely, so this is a hunting-grade signal. |
| `t1059.001_powershell_execution` | T1059.001 | Execution | Suspicious PowerShell Command Line | Sysmon (Event ID 1) | Splunk | Scheduled search, every 5 min | 4 | Encoded, hidden, policy-bypass and download-cradle PowerShell | Covers `powershell.exe` and `pwsh.exe`, including renamed binaries via `OriginalFileName`. Command-line only: misses obfuscation that avoids the listed strings and anything visible only in script block logging (Event ID 4104). |
| `t1021.001_rdp_connection_zeek_conn` | T1021.001 | Lateral Movement | East-West RDP Connection | Zeek conn | Security Onion (Sigma) | Sigma rule, Security Onion alerting | 3 | Internal-to-internal TCP 3389 | Scoped to 10.10.10.0/24 on both ends. Port-based: misses RDP on a non-standard port and RDP tunnelled over another protocol. Legitimate admin RDP will alert until approved admin hosts are added as a filter. |
| `t1021.002_smb_connection_zeek_conn` | T1021.002 | Lateral Movement | East-West SMB Connection to Non-DC Host | Zeek conn | Security Onion (Sigma) | Sigma rule, Security Onion alerting | 3 | Internal-to-internal TCP 445, excluding the DC | Client-to-DC SMB (SYSVOL, NETLOGON, Group Policy) is filtered out, so SMB lateral movement that targets the DC itself is not covered. Connection-level only: cannot tell an admin share (`C$`, `ADMIN$`) from a normal file share. Zeek `smb_mapping` / `smb_files` would add that context. |
| `t1021.004_ssh_connection_zeek_conn` | T1021.004 | Lateral Movement | East-West SSH Connection | Zeek conn | Security Onion (Sigma) | Sigma rule, Security Onion alerting | 3 | Internal-to-internal TCP 22 | Scoped to 10.10.10.0/24 on both ends. Port-based, so SSH on another port is missed. Automation and admin hosts should be added as a filter once known. |
| `t1018_icmp_ping` | T1018 | Discovery | ICMP Echo Request to Internal Host | Suricata | Security Onion | Real-time signature, limited to 1 alert per source per 60 s | 2 | Host discovery by ping | Ping is common and mostly benign (monitoring, troubleshooting). The rate limit stops one sweep producing hundreds of alerts, but the signal is low-fidelity on its own and is best used for correlation. |
| `t1046_nmap_syn_scan` | T1046 | Discovery | Nmap SYN Scan (raw SYN, window 1024) | Suricata | Security Onion | Threshold signature, 20 matching SYNs per source in 10 s | 4 | Port scanning / service discovery | Keys on Nmap's raw-SYN probe: TCP window 1024, no payload, ACK number 0, scoped to `$HOME_NET`. Misses connect scans (`-sT`), scans with a spoofed or tuned window, and slow scans under the threshold. |
| `t1105_powershell_script_download` | T1105 | Command and Control | PowerShell Script (.ps1) Download over HTTP | Suricata | Security Onion | Real-time signature | 3 | Script retrieval over cleartext HTTP | Matches an HTTP GET whose URI ends in `.ps1` (optionally followed by a query string), from an internal host. Blind to HTTPS and to scripts served under another extension. Software deployment tooling can also fetch `.ps1` files. |
| `t1071.001_http_user_agent_python_requests` | T1071.001 | Command and Control | Suspicious HTTP User-Agent Python Requests | Suricata | Security Onion | Real-time signature | 3 | Scripted HTTP traffic / custom tooling | Only covers traffic to `$HOME_NET`, not outbound C2. Trivially evaded by setting a different User-Agent, and blind to HTTPS. Legitimate Python automation will alert and needs allowlisting by source. |

## Scoring

**Score** is the expected alert fidelity of the detection in this lab, on a 1 to 5 scale:

- **1**: mostly benign noise; useful only for hunting or correlation
- **2**: often benign; low priority on its own
- **3**: worth triage, but frequently benign
- **4**: usually malicious or unauthorized in this environment
- **5**: should essentially never be benign

The score is a judgement based on how the logic is scoped and on what was observed in the lab, not a measured false-positive rate.

Sigma `level` is derived from the score, so the two stay consistent: 1-2 = `low`, 3 = `medium`, 4 = `high`, 5 = `critical`.

### Primary Telemetry Sources
- Sysmon -> Splunk
- Zeek -> Security Onion (Sigma rules)
- Suricata -> Security Onion

### Detection Strengths
- Coverage across host (Sysmon) and network (Zeek, Suricata) telemetry
- Each detection has positive and negative test data, and the network rules were replayed against captured lab traffic
- Lab validation combined manual execution with Atomic Red Team (`Invoke-AtomicTest`) for T1012 and T1059.001
- Mix of scheduled SIEM analytics, Sigma rules and real-time IDS signatures

### Current Gaps
- No persistence coverage
- Credential access coverage is limited to LSASS
- Lateral movement coverage is connection-level only (no authentication or share-level context)
- No identity or cloud detection coverage
- No correlation across endpoint and network detections
- Several rules are port- or string-based and need environment-specific allowlists before production use
