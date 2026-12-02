---
description: MITRE ATT&CK-based defensive posture review from vuln_data
argument-hint: "[optional focus, e.g. internet-exposed | ransomware | <business unit>]"
allowed-tools: mcp__postgres__query, Read, Write, Glob, Grep
---
Run a defensive posture review against Postgres `vuln_data` using only `mcp__postgres__query`. Follow the method and gotchas in CLAUDE.md. Focus: $ARGUMENTS (if empty, whole estate).

Steps:
1. Feed freshness from `sync_state`; row counts for the tables you will use (confirm empty tables are still empty).
2. Externally validated issues first: `wiz_issues` rule "Red Agent discovered critical severity vulnerability / misconfiguration" (open).
3. Open `wiz_vulnerabilities` ranked by: KEV exploit, internet exposure (join `wiz_network_exposures` on `exposed_entity_id = resource_id`, `source_ip_range='0.0.0.0/0'`), EPSS, `cisa_kev.known_ransomware_use`, `has_fix`. Group by asset and by CVE.
4. Internet-open management ports (22, 3389, 5432, 1433, 3306, 445, 5985/5986) from `wiz_network_exposures` and `tenable_asm_assets.open_ports`.
5. Secrets and malware: `wiz_secret_instances`, `wiz_malware_findings` (counts + top assets).
6. Tenable cross-check: `tenable_findings` OPEN/REOPENED with `exploited_by_malware` or high `vpr_score`. Note Tenable freshness.
7. Map the top 15 risks to ATT&CK techniques and mitigations via `mitre_*` tables; mark inferred mappings.

Write `reports/<today>_posture-review.md`: summary (5 lines max), top-15 risk table, quick wins (fix in < 1 week), data gaps. Then print the summary and the file path. Never print credentials.
