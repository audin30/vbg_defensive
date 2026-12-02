#!/bin/bash
# Service + safe-script scan of hosts in /scans/live_hosts.txt. TCP connect scan, no exploitation.
# Kept in a .sh file on purpose: the --script expression loses its quotes if passed PowerShell -> bash -c.
set -u
echo "$(date -Iseconds) nmap -sT -Pn -sV -T3 --top-ports 1000 --script \"safe and not broadcast and not external and not targets-*\" --script-timeout 60s -iL /scans/live_hosts.txt -oA /scans/services" >> /scans/commands.log
nmap -sT -Pn -sV -T3 --top-ports 1000 \
  --script "safe and not broadcast and not external and not targets-*" \
  --script-timeout 60s \
  -iL /scans/live_hosts.txt -oA /scans/services > /scans/services_stdout.txt 2>&1
rc=$?
echo "$(date -Iseconds) done service scan (exit $rc)" >> /scans/commands.log
exit $rc
