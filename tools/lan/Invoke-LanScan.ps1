<#
.SYNOPSIS
  Non-destructive LAN validation scan (reproduces the 2026-11-27 run).

.DESCRIPTION
  1. Discovery on Windows: async ICMP sweep of .1-.254 + ARP/neighbor table.
     (Docker Desktop's --network host is the Docker VM, not the LAN, so nmap -sn from a
     container reports all 256 IPs up. Do not use it for discovery.)
  2. Kali container: nmap -sT -Pn -sV -T3 --top-ports 1000 --script "safe and not broadcast and not external"
  3. Kali container: nikto (-Pause 1, -maxtime 600s, -Tuning x6 = no DoS) on every open HTTP(S) port.
  No exploitation. Container is always removed at the end (try/finally).
  Only scan networks you own or are authorized to test.

.EXAMPLE
  .\tools\lan\Invoke-LanScan.ps1
  .\tools\lan\Invoke-LanScan.ps1 -SkipNikto
  .\tools\lan\Invoke-LanScan.ps1 -DiscoveryOnly
  .\tools\lan\Invoke-LanScan.ps1 -Prefix 10.0.0 -NiktoTargets '10.0.0.1:80','10.0.0.5:443:ssl'
#>
[CmdletBinding()]
param(
    [string]   $Prefix        = '192.168.4',            # /24 to scan (first three octets)
    [string]   $OutRoot,                                 # default: <repo>\scans
    [string]   $Image         = 'kalilinux/kali-rolling',
    [string]   $ContainerName = 'vbg-scan',
    [int]      $PingTimeoutMs = 1000,
    [string[]] $NiktoTargets,                            # host:port[:ssl]; default = auto from nmap
    [switch]   $SkipNikto,
    [switch]   $DiscoveryOnly
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutRoot) { $OutRoot = Join-Path $here '..\..\scans' }

$stamp = Get-Date -Format 'yyyy-MM-dd_HHmm'
New-Item -ItemType Directory -Force $OutRoot | Out-Null
$out   = Join-Path (Resolve-Path $OutRoot).Path $stamp
New-Item -ItemType Directory -Force $out | Out-Null
$log = Join-Path $out 'commands.log'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-Log([string]$msg) {
    $line = "$(Get-Date -Format o) $msg"
    [IO.File]::AppendAllText($log, $line + "`n", $utf8NoBom)
    Write-Host $line
}
function Write-LfFile([string]$path, [string[]]$lines) {
    [IO.File]::WriteAllText($path, (($lines -join "`n") + "`n"), $utf8NoBom)
}

Write-Log "START scan session, scope $Prefix.0/24, host $env:COMPUTERNAME, out $out"

# ---------- 1. Discovery (Windows) ----------
Write-Log "Windows: async ICMP 1..254 then Get-NetNeighbor"
$tasks = @{}
foreach ($i in 1..254) {
    $ip = "$Prefix.$i"
    $tasks[$ip] = (New-Object System.Net.NetworkInformation.Ping).SendPingAsync($ip, $PingTimeoutMs)
}
try { [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($tasks.Values)) } catch { }
$icmp = @{}
foreach ($kv in $tasks.GetEnumerator()) {
    $t = $kv.Value
    $icmp[$kv.Key] = ($t.Status -eq 'RanToCompletion' -and $t.Result.Status -eq 'Success')
}

$neigh = @{}
Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -like "$Prefix.*" -and $_.State -notin 'Unreachable','Incomplete' -and
                   $_.LinkLayerAddress -and $_.LinkLayerAddress -notin '00-00-00-00-00-00','FF-FF-FF-FF-FF-FF' } |
    ForEach-Object { $neigh[$_.IPAddress] = $_.LinkLayerAddress }

# include this machine's own address on the subnet
Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like "$Prefix.*" } |
    ForEach-Object { $icmp[$_.IPAddress] = $true }

$live = @($icmp.Keys | Where-Object { $icmp[$_] }) + @($neigh.Keys) |
    Where-Object { $_ -notmatch '\.(0|255)$' } | Sort-Object -Unique { [version]$_ }

$rows = foreach ($ip in $live) {
    [pscustomobject]@{ IP = $ip; ICMP = [bool]$icmp[$ip]; MAC = $neigh[$ip] }
}
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $out 'discovery_windows.csv')
Write-LfFile (Join-Path $out 'live_hosts.txt') $live
$nIcmp = @($rows | Where-Object ICMP).Count
Write-Log "discovery: $($live.Count) live hosts ($nIcmp ICMP, $($live.Count - $nIcmp) ARP-only)"

if ($DiscoveryOnly) { Write-Log "DiscoveryOnly set, stopping"; return }
if ($live.Count -eq 0) { throw "No live hosts found on $Prefix.0/24" }

# ---------- 2/3. Kali container ----------
foreach ($s in 'run_services.sh','run_nikto.sh') {
    $src = Get-Content -Raw (Join-Path $here $s)
    [IO.File]::WriteAllText((Join-Path $out $s), ($src -replace "`r`n", "`n"), $utf8NoBom)
}
if ($NiktoTargets) { Write-LfFile (Join-Path $out 'nikto_targets.txt') $NiktoTargets }

docker version --format '{{.Server.Version}}' *> $null
if ($LASTEXITCODE -ne 0) { throw "Docker engine not reachable. Start Docker Desktop first." }
docker rm -f $ContainerName *> $null   # stale container from an aborted run

try {
    Write-Log "docker run -d --name $ContainerName --network host --cap-add=NET_RAW --cap-add=NET_ADMIN -v ${out}:/scans $Image sleep infinity"
    docker run -d --name $ContainerName --network host --cap-add=NET_RAW --cap-add=NET_ADMIN `
        -v "${out}:/scans" $Image sleep infinity | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker run failed" }

    Write-Log "container: apt-get install nmap nikto"
    docker exec $ContainerName bash -c "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq nmap nikto >/dev/null"
    if ($LASTEXITCODE -ne 0) { throw "tool install failed" }

    Write-Log "container: run_services.sh (expect ~20 min for ~45 hosts)"
    docker exec $ContainerName bash /scans/run_services.sh
    if ($LASTEXITCODE -ne 0) { Write-Log "WARNING nmap exit $LASTEXITCODE, see services_stdout.txt" }

    if (-not $SkipNikto) {
        Write-Log "container: run_nikto.sh (up to 10 min per HTTP target)"
        docker exec $ContainerName bash /scans/run_nikto.sh
    }
}
finally {
    docker rm -f $ContainerName *> $null
    Write-Log "container $ContainerName removed"
}

Write-Log "END. Results in $out"
