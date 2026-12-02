---
description: What is new/changed in vuln_data in the last N hours (default 48)
argument-hint: "[hours, default 48]"
allowed-tools: mcp__postgres__query, Read, Write, Glob
---
Window = last $ARGUMENTS hours (if empty, 48). Use `mcp__postgres__query` only; follow CLAUDE.md gotchas.

1. `sync_state` freshness; note any feed not refreshed inside the window.
2. Open `wiz_vulnerabilities` with `last_detected_at` inside the window (NOT `first_detected_at`): counts by severity, KEV, internet exposure (exposures join), top assets and CVEs.
3. New/open `wiz_issues` in the window, Red Agent rule first.
4. Compare to the previous report in `reports/` if one exists; call out new assets, new KEV CVEs, newly internet-exposed hosts.
5. Map the top 10 to ATT&CK technique + mitigation.

Write `reports/<today>_window-<hours>h.md` and print a 5-line summary plus the path.
