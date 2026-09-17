# Real-Time Network Anomaly Detection System

A Streamlit-based academic demonstration for capturing network traffic, extracting per-source-IP features, detecting anomalous behavior with Isolation Forest, and displaying heuristic attack classifications and prevention suggestions.

## Repository contents

- `CN.py` — Main Streamlit application (rename your uploaded `CN 2.py` to this).
- `requirements.txt` — Python dependencies.
- `.gitignore` — Common Python and editor exclusions.
- `LICENSE` — MIT license template; replace the placeholder with your name if you choose this license.
- `docs/methodology.md` — Implementation details, feature definitions, and limitations.
- `docs/safety-and-ethics.md` — Authorized-use and operational safety notes.

## Features

- Captures packets through Scapy in configurable time windows.
- Aggregates packet statistics by source IP.
- Extracts packet count, total bytes, average packet size, unique destination ports, protocol count, and average inter-arrival time.
- Attempts reverse DNS hostname resolution.
- Uses placeholder/simulated country and organization enrichment for public IPs.
- Trains an Isolation Forest baseline from captured windows.
- Flags anomalies and applies simple heuristic rules to suggest possible attack categories.
- Displays dashboard summaries and attack logs, with CSV export.

## Requirements

Python 3.9+ is a suggested starting point. Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Packet capture may require administrator/root privileges and suitable packet-capture permissions. Follow your operating system's security practices; do not run with elevated privileges unless necessary and authorized.

## Run

From the repository root:

```bash
streamlit run CN.py
```

If packet capture fails due to permissions, review the operating system and Scapy/libpcap/Npcap setup. The application includes error handling for capture failures, but cannot grant capture permissions itself.

## How to use

1. Start the app and choose the network interface (or leave blank for the default).
2. Set the capture duration and number of baseline windows.
3. Click **Capture Window** for the required baseline windows.
4. Once the baseline is trained, capture further windows to score traffic and populate anomaly logs.
5. Review Dashboard and Attack Logs. Export logs as CSV if needed.

## Important implementation notes

- The app is stateful within the Streamlit session; resetting clears the model baseline and in-session logs.
- Reverse DNS is attempted using the system resolver and may return no hostname or take time.
- Country and organization values for public IPs are randomly selected placeholders in the current code; they are not verified geolocation or ASN results.
- Attack labels and prevention suggestions are heuristic and are not proof that an attack occurred.
- Isolation Forest is trained on captured baseline samples; the quality of its baseline and chosen contamination value affect results.
- This project is a classroom/demo tool, not a production intrusion detection or response system.

## Limitations and future work

- Add robust validation and handling for empty or insufficient baseline data.
- Use a legitimate GeoIP/ASN data source if real enrichment is required, with appropriate licensing and privacy review.
- Validate detection against labeled datasets or controlled, authorized test traffic.
- Add model evaluation (precision, recall, F1, PR-AUC, false-positive rate) and document the evaluation split.
- Consider PCAP replay support for safe, reproducible offline demonstrations.
- Improve protocol/transport-layer feature extraction and avoid relying on heuristic attack labels as ground truth.
- Add configurable logging retention and privacy-conscious handling of IP addresses.

## Author

[Your name]

## Acknowledgements

[Project guide, institution, datasets, and references]
