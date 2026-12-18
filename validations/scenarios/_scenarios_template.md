# Txxxx.xxx - ATT&CK Technique Name

## Objective
What the detection is meant to catch, in one or two sentences.

## Telemetry
- Data source, sensor or host, index

## Detection Logic
See `<stem>.spl` / `<stem>.rules` / `<stem>.yml`. Summarize the logic and its scoping.

## Why It Matters
Why adversaries use the technique (see https://attack.mitre.org/techniques/Txxxx/).

## Expected Artifacts
- Fields and values the detection keys on

## Validation
1. Steps to reproduce the activity
2. How to confirm the alert

## Result

| Check | Result | Evidence |
|-------|--------|----------|
| Lab validation (date) | Pass / Fail | Where the alert or search output is kept |
| Fixture tests / PCAP replay | Pass / Fail | `tests/<engine>/<stem>/` |

## Tuning Notes
- Known false positives, blind spots and suggested filters
