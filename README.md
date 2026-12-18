# Adversary Detection as Code Lab

Detection engineering treated as software: host and network detections are version-controlled, mapped to MITRE ATT&CK, tested against captured and synthetic telemetry, and deployed to Splunk and Security Onion through GitHub Actions.

<img width="969" height="1282" alt="Lab architecture" src="https://github.com/user-attachments/assets/a34a2e9a-bd64-4e0d-9b7f-f6e8fa0b7a8b" />

## Highlights

- **10 detections** across Splunk (Sysmon), Sigma (Zeek) and Suricata, each mapped to ATT&CK and scored for fidelity
- **Every detection is tested**: positive and negative fixtures for Splunk and Sigma, PCAP replay for Suricata
- **CI/CD**: pull requests are validated; pushes to `main` deploy Splunk alerts via the REST API and Security Onion rules via Playwright UI automation
- **Documentation as code**: a coverage matrix and per-detection validation scenarios, checked against the detections on every run

## Detections

| Technique | Detection | Platform | Score |
|-----------|-----------|----------|-------|
| T1003.001 | LSASS memory access | Splunk | 4 |
| T1012 | Registry query via reg.exe | Splunk | 2 |
| T1059.001 | Suspicious PowerShell command line | Splunk | 4 |
| T1021.001 | East-west RDP | Sigma (Zeek) | 3 |
| T1021.002 | East-west SMB to non-DC host | Sigma (Zeek) | 3 |
| T1021.004 | East-west SSH | Sigma (Zeek) | 3 |
| T1018 | ICMP echo to internal host | Suricata | 2 |
| T1046 | Nmap SYN scan | Suricata | 4 |
| T1105 | PowerShell script download over HTTP | Suricata | 3 |
| T1071.001 | python-requests User-Agent | Suricata | 3 |

Gaps, tuning notes and the scoring scale are in the [coverage matrix](validations/detection-validation-matrix.md). Each detection has a [validation scenario](validations/scenarios/) with reproduction steps.

## Repository Layout

```
detections/      Splunk SPL, Sigma and Suricata rules
tests/           Fixtures and test configs per detection
scripts/         Validation, test and deployment tooling
validations/     Coverage matrix and validation scenarios
state/           Security Onion deployment state
docs/            Lab architecture
```

## Testing

| Engine | Method |
|--------|--------|
| Splunk | Local evaluator implementing Splunk `search` semantics for the base search (precedence, wildcards, multivalue fields); SPL syntax checked by the Splunk REST parser |
| Sigma | Local evaluator supporting field modifiers (`contains`, `startswith`, `endswith`, `cidr`, `all`) and full condition syntax; unsupported features fail the test |
| Suricata | Each rule load-tested with `suricata -T`; captured PCAPs replayed and alert counts recorded |

All positive fixtures must match and no negative fixture may match. Each fixture's provenance (`captured` or `synthetic`) is declared in its `test_config.json`. PCAPs are not published because they contain lab network activity; replay results are recorded in each rule's `last_verified` block.

## CI/CD

<img width="1622" height="1201" alt="GitHub Actions workflow runs" src="https://github.com/user-attachments/assets/fe9d87e3-6e0c-45b1-889c-5ebd0d1b6bca" />

| Workflow | Trigger | Purpose |
|----------|---------|---------|
| `validate-detections.yml` | Push, pull request | Repository and syntax validation, detection tests |
| `deploy-splunk.yml` | Push to `main` | Deploy Splunk detections as scheduled alerts (every 5 min, `-10m@m` to `-5m@m` to absorb indexing lag) |
| `deploy-securityonion.yml` | Push to `main` | Create, update or delete Security Onion rules through Playwright, one change per run, tracked in `state/` |

Security Onion's free tier has limited API support, so rules are managed through UI automation. Workflows run on a self-hosted Windows runner inside the lab network.

<img width="844" height="308" alt="Self-hosted runner" src="https://github.com/user-attachments/assets/e58ba682-3e0c-4711-9829-8eba5d6a3724" />

## Running Locally

Requires Python 3.11+ and, for Suricata tests, Suricata on `PATH`.

```
py -m pip install -r requirements.txt
py scripts\validate_repo.py
py scripts\validate_detection_syntax.py --offline
py scripts\test_splunk_detections.py
py scripts\test_sigma_detections.py
py scripts\test_suricata_detections.py
```

Deployment reads its configuration from GitHub Actions secrets: `SPLUNK_BASE_URL`, `SPLUNK_USERNAME`, `SPLUNK_PASSWORD`, `ALERT_EMAIL_TO`, `SO_UI_URL`, `SO_UI_USERNAME`, `SO_UI_PASSWORD`. Run `py -m playwright install chromium` before a Security Onion deployment.

## Status

The lab ([architecture](docs/lab-architecture.md)) was retired after live validation in March 2026. Tests run offline; deployment requires the original runner and lab systems. Rules refined after the lab was retired are verified against fixtures and recorded PCAP replays.

## Limitations

- Lab scale; rules need environment-specific tuning and allowlists for production
- Fidelity scores are analyst judgement, not measured false-positive rates
- The local Splunk and Sigma evaluators implement the language subset these rules use
- Security Onion deployment depends on the UI structure of the deployed version

## License

[MIT](LICENSE)
