# Txxxx.xxx - (MITRE ATT&CK Name)

## Objective
--what is the point of this detection?

## Telemetry
--telemetry

## Detection Logic
See `<stem>.spl`, `<stem>.rules` or `<stem>.yml` (exact detection file name, in backticks)

## Why It Matters
--pull definition from: https://attack.mitre.org/techniques/Txxxx/ (use the sub-technique's own text, not the parent's)

## Expected Artifacts
--artifacts

## Validation
1. step 1 to replicate
2. step 2 to replicate
3. etc.

## Result
Do not write a bare "Pass". State what was observed, when, and what evidence exists.

| Check | Result | Date | Evidence |
|-------|--------|------|----------|
| Live lab validation | Pass / Fail (author-observed) | YYYY-MM-DD | Where the alert or search output is kept, or "not retained" |
| Automated regression | What CI runs (fixtures or PCAP replay) and its outcome | Every CI run | `tests/<engine>/<stem>/` |

If the rule logic changed after the live validation, say so, and say what the current logic has been validated against.

## Tuning Notes
--what can be adjusted?
