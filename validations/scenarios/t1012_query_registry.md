# T1012 - Query Registry

## Objective
Detect registry enumeration with `reg.exe query` against a registry hive.

## Telemetry
- Sysmon Event ID 1 (Process Create)
- Host: WIN-ENDPOINT-01
- Index: sysmon

## Detection Logic
See `t1012_query_registry.spl`

The search matches process creation where the binary is reg.exe (by `Image`, or by `OriginalFileName` so a renamed copy is still caught), the command line contains ` query `, and the command line names a hive (`HKLM`, `HKCU` or a long-form `HKEY_*` name). Processes started by `splunkd.exe` are excluded. Every OR group is parenthesised, so the logic does not depend on Splunk's operator precedence.

The rule covers reg.exe only. PowerShell registry access (`Get-ItemProperty`, `Get-ChildItem HKLM:\`), WMI `StdRegProv` and direct API calls are not detected.

## Why It Matters
Adversaries may interact with the Windows Registry to gather information about the system, configuration, and installed software. The registry contains a significant amount of information about the operating system, configuration, software, and security, which can inform follow-on behavior such as privilege escalation (for example, checking `AlwaysInstallElevated`).

## Expected Artifacts
- `Image` ends in `\reg.exe`, or `OriginalFileName` = `reg.exe`
- `CommandLine` contains ` query ` and one of `HKLM`, `HKCU`, `HKEY_`
- `ParentImage` is not `splunkd.exe`

## Validation
1. Run `reg query HKLM\Software\Microsoft\Windows\CurrentVersion`
2. Run `reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated`
3. Run `Invoke-AtomicTest T1012`. Only the reg.exe-based tests in that technique are expected to alert.
4. Search Splunk with the detection query

## Result

| Check | Result | Date | Evidence |
|-------|--------|------|----------|
| Live lab validation | Pass (author-observed) | 2026-03-18 | Not retained (lab decommissioned) |
| Automated regression | All positive fixtures match, no negative fixture matches | Every CI run | `tests/splunk/t1012_query_registry/` (provenance in `test_config.json`) |

The rule logic changed on 2026-12-17. The previous search was `... Image="*\\reg.exe" CommandLine="*query*" OR CommandLine="*HKLM*" OR CommandLine="*HKCU*"` with no parentheses. Splunk evaluates OR before AND, so it required reg.exe plus any one of the three strings, whereas the original local test harness read it as AND-before-OR. The live validation above applied to that previous logic. The current logic is validated only by the fixtures.

## Tuning Notes
- Excluded `splunkd.exe` as a parent, as it is the core executable process for Splunk software.
- Software installers, inventory agents and admin scripts run `reg query` routinely. Add their parent processes as exclusions, or raise priority only for sensitive keys (`AlwaysInstallElevated`, `Run` / `RunOnce`, `Winlogon`, saved credentials such as PuTTY or VNC keys).
- To cover PowerShell registry reads, add a separate rule on Script Block Logging (Event ID 4104) rather than widening this one.
