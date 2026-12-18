# T1012 - Query Registry

## Objective
Detect registry enumeration with `reg.exe query`.

## Telemetry
- Sysmon Event ID 1 (Process Create), host WIN-ENDPOINT-01, index `sysmon`

## Detection Logic
See `t1012_query_registry.spl`. Matches reg.exe (by `Image`, or `OriginalFileName` to catch renamed copies) where the command line contains ` query ` and a hive (`HKLM`, `HKCU` or `HKEY_*`), excluding processes started by `splunkd.exe`. OR groups are parenthesised so the logic does not depend on operator precedence.

## Why It Matters
The registry describes the operating system, installed software and security configuration. Adversaries query it to plan follow-on actions, for example checking `AlwaysInstallElevated` before privilege escalation.

## Expected Artifacts
- `Image` ends in `\reg.exe`, or `OriginalFileName` = `reg.exe`
- `CommandLine` contains ` query ` and one of `HKLM`, `HKCU`, `HKEY_`
- `ParentImage` is not `splunkd.exe`

## Validation
1. `reg query HKLM\Software\Microsoft\Windows\CurrentVersion`
2. `reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated`
3. `Invoke-AtomicTest T1012` (only the reg.exe-based tests alert)
4. Run the detection search

## Result

| Check | Result | Evidence |
|-------|--------|----------|
| Lab validation (March 2026, initial revision) | Pass | Observed in the lab; artifacts not retained |
| Fixture tests | Pass | `tests/splunk/t1012_query_registry/`: 1 positive, 2 negative |

## Tuning Notes
- `splunkd.exe` is excluded as a parent because the Splunk forwarder queries the registry routinely.
- Installers, inventory agents and admin scripts also run `reg query`. Exclude them by parent process, or raise priority only for sensitive keys (`AlwaysInstallElevated`, `Run`/`RunOnce`, `Winlogon`, stored credentials).
- PowerShell, WMI (`StdRegProv`) and API-based registry reads are out of scope; cover them with Script Block Logging (Event ID 4104) in a separate rule.
