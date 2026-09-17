# Methodology

## Overview

The application captures live packets in short windows, aggregates packet-level information by source IP, enriches rows with hostname/context fields, trains an Isolation Forest baseline, and applies heuristic rules to flagged rows.

## Capture

`capture_packets()` uses Scapy's `sniff()` with a configurable duration and optional interface. Packet capture permissions depend on the operating system and packet-capture configuration.

## Feature extraction

For each source IP, the code calculates:

| Feature | Meaning in the implementation |
|---|---|
| `packet_count` | Number of captured IP packets from the source |
| `total_bytes` | Sum of captured packet lengths |
| `avg_pkt_size` | Total bytes divided by packet count |
| `unique_dst_ports` | Count of destination ports observed |
| `protocols_used` | Count of distinct IP protocol numbers |
| `avg_interarrival_time` | Mean interval between packets from that source in the capture window |

The feature extraction uses Scapy packet fields and packet timestamps. It should be tested across the traffic types and interfaces of interest.

## Context enrichment

- Hostname: attempts a reverse DNS lookup with `socket.gethostbyaddr()`.
- Country and organization: local/private IPs are labeled as LAN; public IP values are randomly selected from placeholder lists in the current code. They are not real geolocation or ASN lookups.

## Anomaly detection

The app trains `sklearn.ensemble.IsolationForest` using collected baseline feature rows. The code uses `random_state=42`; the contamination setting is configurable in the UI. The model's prediction convention is `-1` for anomaly and `1` for inlier/normal.

The baseline is derived from the user's captured windows, so it may contain unusual traffic. The chosen features and contamination setting affect what is flagged.

## Heuristic classification

Flagged rows are passed through hand-written rules using packet volume, byte count, destination-port diversity, packet size, inter-arrival time, protocol count, and anomaly score. The labels (e.g. port scan, flood, beaconing, exfiltration, brute-force) are candidate interpretations for demonstration, not verified attack attribution.

## Outputs

The dashboard displays recent per-IP aggregates and anomaly alerts. The Attack Logs page displays stored alert records and offers CSV export. Data is held in Streamlit session state and is cleared by the reset control.

## Validation recommended

For a research-quality evaluation, use authorized labeled traffic or controlled test captures, define a train/test protocol, compare against baselines, report class-appropriate metrics, inspect false positives, and document network/environment details. Avoid claims of production readiness without such validation.
