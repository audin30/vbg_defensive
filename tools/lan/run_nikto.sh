#!/bin/bash
# nikto against every open HTTP(S)/web-admin service found in /scans/services.gnmap, or against
# /scans/nikto_targets.txt (host:port per line) if that file exists.
# Tuning x6 = all tests except DoS. -Pause 1 and -maxtime 600s per target. No exploitation.
set -u
targets=/scans/nikto_targets.txt
if [ ! -s "$targets" ]; then
  # gnmap: "Host: IP ()<TAB>Ports: 80/open/tcp//http//banner/, 443/open/tcp//ssl|http//.../"
  awk -F'\t' '/Ports:/ {
      split($1, h, " "); ip = h[2];
      sub(/^Ports: /, "", $2); n = split($2, ports, ", ");
      for (i = 1; i <= n; i++) {
        split(ports[i], f, "/");
        # web-ish service name, or a standard web port (printers report tcpwrapped/soap); skip 5357 (Windows WSD)
        web = (f[5] ~ /http|soap/) || (f[1] ~ /^(80|443|8080|8443)$/);
        if (f[2] == "open" && web && f[1] != 5357) {
          ssl = (f[5] ~ /^ssl\|/ || f[5] == "https" || f[1] == 443 || f[1] == 8443) ? "ssl" : "";
          print ip ":" f[1] ":" ssl
        }
      }
    }' /scans/services.gnmap > "$targets"
fi
echo "$(date -Iseconds) nikto targets: $(wc -l < "$targets")" >> /scans/commands.log

while IFS= read -r t; do
  [ -z "$t" ] && continue
  h=$(echo "$t" | cut -d: -f1); p=$(echo "$t" | cut -d: -f2); s=$(echo "$t" | cut -d: -f3)
  ssl=""; [ "$s" = "ssl" ] && ssl="-ssl"
  echo "$(date -Iseconds) nikto -h $h -p $p $ssl -Pause 1 -maxtime 600s -Tuning x6 -nointeractive" >> /scans/commands.log
  nikto -h "$h" -p "$p" $ssl -Pause 1 -maxtime 600s -Tuning x6 -nointeractive \
        -o "/scans/nikto_${h}_${p}.txt" -Format txt > /dev/null 2>&1 < /dev/null
done < "$targets"
echo "$(date -Iseconds) nikto done" >> /scans/commands.log
