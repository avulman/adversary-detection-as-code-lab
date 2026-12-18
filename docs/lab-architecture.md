# Lab Architecture

The lab was a small Active Directory environment with host and network visibility, built to generate realistic telemetry and validate detections against controlled adversary activity. It has since been retired; this document describes it as it ran in March 2026.

## Network

| Network | Subnet | Purpose |
|---------|--------|---------|
| Internal | `10.10.10.0/24` | All lab systems |
| Management | `192.168.116.0/24` | Administrative access to monitoring platforms |

## Systems

| Hostname | Role | IP Address |
|----------|------|------------|
| CORP-DC-01 | Domain controller (AD, DNS) | 10.10.10.10 |
| WIN-ENDPOINT-01 | Windows workstation, primary target | 10.10.10.20 |
| SPLUNK-SERVER | SIEM: host telemetry and scheduled detections | 10.10.10.30 |
| SENSOR-NSM | Security Onion: Zeek and Suricata | 10.10.10.40 / 192.168.116.130 |
| ATTACKER | Adversary simulation | 10.10.10.50 |

## Telemetry Flow

| Layer | Pipeline | Coverage |
|-------|----------|----------|
| Host | Endpoint → Sysmon → Splunk Universal Forwarder → Splunk (`index=sysmon`) | Process creation and access, registry, command lines |
| Network | Traffic → SENSOR-NSM → Zeek / Suricata → Security Onion | Connections, protocols, IDS alerts |

## Access Points

| Service | Address |
|---------|---------|
| Splunk Web | `http://10.10.10.30:8000` |
| Splunk REST API | `https://10.10.10.30:8089` |
| Security Onion UI | `https://192.168.116.130` |

## Design Notes
- Systems are deliberately minimal so detection logic stays focused.
- Host and network telemetry together allow the same activity to be validated at both layers.
- ATTACKER provides a known-bad source, making validation scenarios repeatable.
