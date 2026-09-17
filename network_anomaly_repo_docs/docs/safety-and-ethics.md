# Safety, authorization, and privacy

## Authorized use only

Capture traffic only on devices and networks you own or are explicitly authorized to monitor. Obtain any required organizational approvals before capturing or analyzing traffic.

## No automatic blocking

The application currently displays heuristic prevention suggestions. Do not convert these into automatic firewall blocks or host quarantine actions without a separate, carefully reviewed response design and explicit authorization.

## Elevated privileges

Packet capture may require administrator/root privileges or operating-system packet-capture configuration. Run with elevated privileges only when necessary, and understand the risks.

## Privacy

Network metadata, including IP addresses, hostnames, timestamps, and traffic patterns, can be sensitive. Minimize collection, restrict access, set retention periods, and avoid publishing real logs or identifiable captures in a public repository.

## Reverse DNS and enrichment

Reverse DNS lookups may disclose queried IP addresses to configured DNS infrastructure and may be incomplete. Public-IP country and organization fields in the current implementation are simulated placeholders and must not be presented as verified intelligence.

## Educational scope

This project is an academic/demo tool. Its anomaly scores and heuristic labels are not conclusive evidence of malicious activity. Validate results before operational use.
