# vbg_defensive

Defensive security toolkit with two parts:
1. MITRE ATT&CK-based defensive posture analysis of a vulnerability database (`vuln_data`, Postgres) using Claude Code.
2. A non-destructive LAN validation scan (Windows discovery + nmap/nikto in a Kali container).

> Only scan networks you own or are explicitly authorized to test. The scan performs no exploitation, brute force or DoS.

## Setup

1. Copy `CLAUDE.local.md.example` to `CLAUDE.local.md` and fill in your DB host/user and authorized scan subnet (this file is gitignored).
2. If you use env vars for the DB, copy `.env.example` to `.env` (gitignored). Never commit real credentials.

## 1. Defensive analysis (Claude Code)

Prereqs
- Claude Code installed and signed in.
- User-scope MCP server `postgres` already configured (DB `vuln_data`, read-only user; host and user go in `CLAUDE.local.md`). Check with `claude mcp list` (shows status only). Do not use `claude mcp get postgres`; it prints the connection string. If the server ever has to be re-added, take the password from an env var, never type it into a file in this folder.

Run
```powershell
cd vbg_defensive
claude
```
Then, inside Claude Code:

| Command | What it does | Output |
|---|---|---|
| `/posture-review` | Full ATT&CK-mapped posture review (KEV, internet exposure, EPSS, ransomware, secrets, malware, Tenable cross-check) | `reports/<date>_posture-review.md` |
| `/posture-review internet-exposed` | Same, limited to the given focus | same |
| `/posture-window 48` | What is new in the last N hours (uses `last_detected_at`) | `reports/<date>_window-48h.md` |
| `/lan-compare` | Summarize newest LAN scan, diff vs your baseline (`scans/SUMMARY.md`), MAC cross-check with Tenable/Wiz | `scans/<timestamp>/SUMMARY.md` |

Rules, table notes and query gotchas live in `CLAUDE.md` (loaded automatically). `.claude/settings.json` pre-approves `mcp__postgres__query` and denies reading `.env`.

Non-interactive (e.g. Task Scheduler):
```powershell
claude -p "/posture-window 24" --allowedTools "mcp__postgres__query,Read,Write,Glob"
```

## 2. LAN validation scan

Prereqs: Docker Desktop running; run from a Windows host on the target /24. Authorized scope only. Set the subnet with `-Prefix` (default `192.168.4`).

```powershell
cd vbg_defensive
powershell -ExecutionPolicy Bypass -File .\tools\lan\Invoke-LanScan.ps1                 # full run
powershell -ExecutionPolicy Bypass -File .\tools\lan\Invoke-LanScan.ps1 -DiscoveryOnly  # hosts only, ~10 s
powershell -ExecutionPolicy Bypass -File .\tools\lan\Invoke-LanScan.ps1 -SkipNikto      # nmap only
powershell -ExecutionPolicy Bypass -File .\tools\lan\Invoke-LanScan.ps1 -Prefix 10.0.0 -NiktoTargets '10.0.0.1:80','10.0.0.5:443:ssl'
```

What it does
1. Discovery on Windows: async ICMP sweep .1-.254 + `Get-NetNeighbor` (ARP). Container `nmap -sn` is not used: Docker Desktop NAT answers for all 256 IPs.
2. Kali container (`--network host`, `sleep infinity`): `nmap -sT -Pn -sV -T3 --top-ports 1000 --script "safe and not broadcast and not external and not targets-*" --script-timeout 60s`
3. nikto on every open HTTP(S) port from step 2 (or `-NiktoTargets`): `-Pause 1 -maxtime 600s -Tuning x6` (x6 = everything except DoS).
4. Container removed in a `finally` block, even on error or Ctrl+C.

No exploitation, brute force or DoS. TCP only, top 1000 ports, no UDP.

Output: `scans/<yyyy-MM-dd_HHmm>/` with `commands.log`, `discovery_windows.csv`, `live_hosts.txt`, `services.{nmap,gnmap,xml}`, `services_stdout.txt`, `nikto_<ip>_<port>.txt`. Then run `/lan-compare` in Claude Code.

Runtime (example, ~45 hosts): discovery ~10 s, tool install ~2-5 min, nmap ~20 min, nikto up to 10 min per web target (~21 targets in our test, worst case ~3.5 h). Use `-SkipNikto` for a quick check.

Troubleshooting
- "Docker engine not reachable": start Docker Desktop.
- Stale container from a killed run: `docker rm -f vbg-scan` (script also does this at start).
- nmap 0 targets: check `live_hosts.txt` exists and has LF line endings (script writes it that way).

## Repository layout

| Path | Tracked | Contents |
|---|---|---|
| `CLAUDE.md`, `.claude/commands/`, `.claude/settings.json` | yes | Claude Code rules and slash commands |
| `tools/lan/` | yes | Scan scripts |
| `CLAUDE.local.md`, `.env` | no | Site-specific hosts, users, credentials |
| `scans/`, `reports/`, `from_offensive_agent/`, `for_offensive_agent/` | no | Real scan results, findings and handoffs |

## License

MIT, see [LICENSE](LICENSE).
