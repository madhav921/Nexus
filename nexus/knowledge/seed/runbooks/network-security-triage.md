# Runbook: Network security triage (Zeek / Suricata)
category: ids_alert, suspicious_dns, port_scan, brute_force_auth, lateral_movement

## Principles
- Distinguish confirmed signature alerts from heuristic indicators. Never assume IP reputation.
- Correlate Zeek and Suricata records for the same flow using Community ID.

## DNS tunnelling / exfiltration
High volume of unique, high-entropy subdomains (often TXT) to one domain. Identify the process on the host; isolate the host (action `isolate_host`) if unexplained.

## Scans
One source touching many ports/hosts with mostly failed connections. Block the source (action `block_ip`) at the edge.

## Brute force
Many failed logins from one source. Block it (action `block_ip`); if any login succeeded afterwards, reset the credentials (action `reset_credentials`).

## IDS exploit alerts
Validate whether the targeted service is vulnerable, look for follow-on activity, block the source (action `block_ip`).

## Lateral movement
Internal host fanning out over SMB/RDP/WinRM/SSH. Isolate the host (action `isolate_host`) and review authentication logs on targets.
