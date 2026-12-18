# Adversary Detection as Code Lab

This project simulates a small enterprise environment to design, validate, and operationalize detections across both host and network telemetry.

The focus is not just detection creation, but building a **repeatable detection engineering workflow** supported by validation, testing, and CI/CD.
<img width="969" height="1282" alt="(1) Diagram" src="https://github.com/user-attachments/assets/a34a2e9a-bd64-4e0d-9b7f-f6e8fa0b7a8b" />

---

## Project Status

The lab has been **decommissioned and is offline**. Splunk, Security Onion and the self-hosted runner no longer exist, so:

- The deploy workflows (and the parts of the validate workflow that call Splunk) require the self-hosted runner and the live systems, and will not run now.
- All live lab validation was performed in **March 2026**. The dates are recorded in each scenario under `validations/scenarios/`. No telemetry can be regenerated.
- Later changes to detection logic are validated offline only: against JSON fixtures for Splunk and Sigma, and, for Suricata, against the captured lab PCAPs, which were replayed on 2026-12-17 before being withheld from the repository (see [Test Data](#test-data)). Each scenario's Result section says which applies.

---

## What This Project Demonstrates

- Detection engineering across **endpoint and network telemetry**
- Validation of detections using **structured test data and PCAP replay**
- CI/CD pipelines for **detection quality assurance and deployment**
- Integration of **Splunk (host)** and **Security Onion (network)**
- Mapping detections to **MITRE ATT&CK techniques**
- Treating detections as **version-controlled, testable code**

<img width="1622" height="1201" alt="(3) GitHub Actions" src="https://github.com/user-attachments/assets/fe9d87e3-6e0c-45b1-889c-5ebd0d1b6bca" />

---

## Why This Matters

Many detection efforts fail due to lack of validation and consistency.

This project focuses on solving that problem by treating detections as code:
- version-controlled
- testable
- continuously validated
- deployable through CI/CD

The goal is not just to detect threats, but to ensure detections are reliable and maintainable over time.

--- 

## Project Goals

- Simulate realistic adversary behavior in a controlled lab
- Collect and centralize telemetry from multiple sources
- Develop detections aligned to MITRE ATT&CK
- Validate detections using repeatable test cases
- Track coverage and identify detection gaps
- Enforce structure and quality through CI/CD pipelines

---

## Quick Start

### Prerequisites

This project was designed for a **self-hosted Windows GitHub Actions runner** and a working lab environment.

Required components:

- Python 3.11
- Git
- Playwright
- Chromium browser for Playwright
- Suricata installed and accessible in `PATH`
- Splunk Enterprise with REST API access (used for SPL syntax validation and for deployment)
- Security Onion UI accessible from the runner

## Workflow setup

This repository includes three GitHub Actions workflows:

1. `validate`  
   runs repository validation, syntax validation, and detection tests

2. `validate-and-deploy` for Splunk  
   validates and deploys Splunk detections as alerts

3. `validate-and-deploy-securityonion`  
   validates and deploys Security Onion detections through UI automation
   
<img width="844" height="308" alt="(4) Actions Runner" src="https://github.com/user-attachments/assets/e58ba682-3e0c-4711-9829-8eba5d6a3724" />

### Important

These workflows are designed for a **self-hosted Windows runner** and will not function correctly on a default GitHub-hosted runner without major changes.

### Install dependencies

```
py -m pip install -r requirements.txt
py -m playwright install chromium
```

### Running the tests without the lab

These steps need no Splunk or Security Onion instance:

```
py scripts\validate_repo.py
py scripts\test_splunk_detections.py
py scripts\test_sigma_detections.py
py scripts\test_suricata_detections.py
```

`test_suricata_detections.py` needs Suricata on `PATH`. `validate_detection_syntax.py` needs a reachable Splunk instance for the SPL parser check.

---

## Telemetry Sources

### Host-Based (Splunk)
- Windows Event Logs
- Sysmon
- Process creation and access events
- Registry and command-line activity

### Network-Based (Security Onion)
- Zeek connection logs (used by the Sigma rules)
- Suricata alerts
- Protocol and traffic metadata

---

## Detection Lifecycle

This project models a full detection engineering lifecycle:

1. Adversary simulation generates telemetry
2. Alerts are analyzed by a cybersecurity analyst
3. Detections are developed and stored as code
4. CI/CD pipelines validate detections using test data
5. Validated detections are deployed back into the environment

This creates a continuous feedback loop for improving detection quality.

---

## Detection Validation

Each detection includes structured test coverage, a validation scenario (`validations/scenarios/<rule>.md`), and a row in the coverage matrix (`validations/detection-validation-matrix.md`).

### Splunk
- Positive and negative JSON fixtures per rule (Splunk search-result exports)
- Evaluated by a local evaluator in `scripts/test_splunk_detections.py`, which implements Splunk `search` semantics for the base search (everything before the first pipe): field comparisons with `=` and `!=`, case-insensitive `*` wildcards, implicit AND, explicit AND/OR/NOT and parentheses, with Splunk's precedence (NOT, then OR, then AND). `index=` terms are ignored and the commands after the first pipe (`table`, `sort`) are not evaluated.
- Splunk itself is used only for syntax validation: `scripts/validate_detection_syntax.py` sends each query to the Splunk REST search parser. Fixtures are not ingested into Splunk.
- Every rule parenthesises each OR group that is combined with AND, so the result does not depend on operator precedence. Splunk evaluates OR before AND, and an earlier version of the T1012 rule was read differently by Splunk and by the local evaluator for exactly that reason.

### Sigma
- Positive and negative JSON events per rule (Zeek conn records in Security Onion's field naming)
- Evaluated by a local evaluator in `scripts/test_sigma_detections.py` that supports a defined subset of Sigma: dotted field names, value lists, case-insensitive `*` / `?` wildcards, the `contains`, `startswith`, `endswith`, `cidr` and `all` modifiers, and conditions combining named selections and filters with `and`, `or` and `not`. Anything outside that subset fails the test instead of being silently ignored.

### Suricata
- Every rule is loaded into Suricata on each run, so a syntax error fails CI.
- When PCAPs are present, each is replayed against its rule and the run passes only if the expected SID fires at least `expected_alert_min` times.
- The PCAPs are no longer in the repository (see [Test Data](#test-data)), so CI skips the replay step and reports it as skipped, not passed.

---

## Test Data

```
tests/
  splunk/<rule>/{positive,negative}/*.json   + test_config.json
  sigma/<rule>/{positive,negative}/*.json    + test_config.json
  suricata/<rule>/positive/*.pcap            + test_config.json
```

- **Positive fixtures must all match, and no negative fixture may match.** Each Splunk and Sigma rule has at least one of each. Negative fixtures are what catch a rule that is too broad.
- **Every fixture's provenance is declared** in the `fixtures` manifest in its `test_config.json`: `origin` is `captured` (exported from the lab) or `synthetic` (written or derived by hand), with a description. A captured fixture must also state whether it was modified, and if so, how. A fixture file that is not declared in the manifest fails CI.
- **Test data correction.** The LSASS positive fixture originally committed for `t1003.001_lsass_access` had been hand-edited. Its extracted fields said `SourceImage` = `mimikatz.exe` and `GrantedAccess` = `0x1010`, but the same event's `_raw` and `Message` showed `svchost.exe` and `0x1000`, which the rule does not match. The test was passing on data that did not reflect what was captured. The genuine event is now a negative fixture, with the two edited fields set back to the values in its own `_raw` (recorded as `modified: true` in its manifest), and the positive fixture is now synthetic and labelled as such. Because the lab is offline, no real Mimikatz or ProcDump event can be captured to replace it.

### PCAPs are intentionally not included

The Suricata PCAPs are **excluded from the repository for security**: they contain the lab's real network activity. Each rule was replayed against its captured PCAP with Suricata 7.0.15 on 2026-12-17, before the files were removed, and the result (date, Suricata version, alert count) is recorded under `last_verified` in each `tests/suricata/<rule>/test_config.json`. Each PCAP is still listed there with `"status": "withheld"`. CI skips PCAP replay when the files are absent. `*.pcap` is in `.gitignore`.

---

## CI/CD Pipeline

GitHub Actions pipelines enforce quality and automate deployment:

### Validation Pipeline
- Repository structure validation, including two-way consistency between detections, the coverage matrix and the scenario docs (every detection has a matrix row and a scenario, and every row and scenario points to a detection that exists)
- Detection syntax validation (Sigma YAML, Suricata rule options, SPL via the Splunk parser)
- Splunk detection tests (local evaluator, positive and negative fixtures)
- Suricata rule load test and PCAP replay (replay only when PCAPs are present)
- Sigma detection tests (local evaluator, positive and negative fixtures)

### Deployment Pipelines
- Splunk detections deployed as scheduled alerts via the REST API. Each runs every 5 minutes over `-10m@m` to `-5m@m`: consecutive runs cover contiguous 5-minute windows with no gaps or overlap, and the 5-minute offset means events indexed up to 5 minutes late are still searched. A rule can override this with `earliest_time` / `latest_time` metadata.
- Security Onion detections deployed via UI automation (implemented with Playwright due to limited API support in the free version). The deploy step applies at most one Security Onion rule change per run, compared against `state/securityonion_rule_state.json`. Pull request validation does not apply that limit.

---

## Detection Scoring

Each detection has a 1 to 5 fidelity score in the coverage matrix, and Sigma `level` is derived from it. The scale and the mapping are defined in the [Scoring section of the matrix](validations/detection-validation-matrix.md#scoring).

---

## Security Onion Deployment Approach

Security Onion detections are deployed using **Playwright-based UI automation**.

This approach was intentionally chosen to:
- Simulate real-world constraints where APIs may be limited
- Demonstrate automation capability across non-API systems
- Enable full lifecycle management (create/update/delete)

Note: This method is dependent on UI structure and may require adjustments across versions.

---

## Limitations

- Lab environment does not reflect full enterprise scale
- Detection logic is simplified and requires tuning for production
- Security Onion deployment relies on UI automation
- ATT&CK coverage is partial
- Detection scores are judgement-based, not measured from alert volume (see the matrix [Scoring section](validations/detection-validation-matrix.md#scoring))
- The lab is offline, so logic changed after March 2026 has not been validated against live telemetry
- The local Splunk and Sigma evaluators implement only the subset of each language that these rules use

---

## Future Improvements

- Expand ATT&CK coverage across additional tactics
- Negative PCAPs for Suricata (benign traffic that must not alert)
- Measure scores against real alert volume and false-positive rates
- Improve Sigma > SIEM translation workflows
- Add automated reporting / dashboards

---

## Summary

This project focuses on building detections the same way mature security teams do:

- structured
- validated
- version-controlled
- continuously improved

The goal is not just visibility, but **confidence in detection quality**.
