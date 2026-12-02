---
description: Summarize a LAN scan folder, diff it against the baseline, and cross-check vuln_data
argument-hint: "[scan folder, default newest scans/<timestamp>]"
allowed-tools: mcp__postgres__query, Read, Write, Glob, Grep
---
Scan folder: $ARGUMENTS (if empty, the newest `scans/20*` folder). Baseline: `scans/SUMMARY.md` + `scans/services.gnmap` (2026-11-27).

1. From `discovery_windows.csv`, `services.gnmap`, `nikto_*.txt`, `commands.log`: live hosts (ICMP vs ARP-only), open ports per host, risky services (Telnet, FTP, SMB, RDP, Postgres/MySQL/MSSQL, SOCKS/proxies, unauthenticated HTTP admin pages, EOL devices), nikto findings beyond missing headers.
2. Diff vs baseline: new hosts, gone hosts, newly opened/closed ports, changed service versions.
3. Cross-check `tenable_assets` by MAC (never by 192.168.4.x IP alone) and Wiz; state which hosts are unmonitored.
4. Map priority findings to ATT&CK (e.g. T1021 remote services, T1133, T1190, T1090 proxy) and give a concrete fix per host.

Write `<scan folder>/SUMMARY.md` (same layout as the baseline) and print the priority table. Do not run any scan from this command.
