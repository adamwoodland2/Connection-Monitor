<#
.SYNOPSIS
    NetWatch - real-time TCP/UDP connection monitor with GeoIP + heuristic threat scoring.

.DESCRIPTION
    Gathers active TCP connections and UDP endpoints from Windows, enriches remote
    public IPs with geolocation (ip-api.com) and a heuristic threat score, and serves
    a live JSON API plus a graphical HTML5 dashboard on http://localhost:<Port>/.

    No administrator rights are required. Connections are read via Get-NetTCPConnection
    / Get-NetUDPEndpoint (falls back to netstat if those cmdlets are unavailable).

.PARAMETER Port
    TCP port to serve the dashboard on. Default 8787.

.PARAMETER NoGeo
    Disable outbound GeoIP lookups (fully offline; no remote IPs leave the machine).

.PARAMETER NoBrowser
    Do not auto-open the dashboard in the default browser.

.PARAMETER UdpTrace
    Resolve outbound UDP destinations (QUIC, DNS, etc). REQUIRES AN ELEVATED SHELL.

    Windows' socket table has no field for a UDP peer, so the only way to see where UDP
    datagrams actually go is kernel eventing. This enables the analytic channel of the
    Microsoft-Windows-Kernel-Network ETW provider and folds the observed peers into the
    UDP rows, which then get geo and threat scoring exactly like TCP.

    This is kernel eventing, not packet capture: no driver, no Npcap, no payload is read -
    only the per-datagram address/port/size/PID headers the kernel already reports.
    Without elevation NetWatch prints a warning and runs normally with tracing off.

.PARAMETER HighRiskCC
    Two-letter country codes treated as an elevated-reputation risk (heuristic, minor weight).

.PARAMETER GeoKey
    ip-api.com Pro key. When set, lookups go to https://pro.ip-api.com over TLS instead of
    the free endpoint, which is plain HTTP (the free tier does not offer HTTPS).

.PARAMETER NoAuth
    Answer any local request. By default the dashboard and API require Windows integrated
    authentication and only serve the account that started NetWatch, so other users or
    services logged on to the same machine cannot read your socket table (which, with
    -UdpTrace, was gathered with administrator rights). Edge and Chrome authenticate to
    localhost silently; Firefox shows a credential prompt once. Use -NoAuth if that prompt
    is unwelcome and you are the only user on the machine.

.NOTES
    Privacy: unless -NoGeo is set, remote public IP addresses your machine talks to are
    sent to ip-api.com to resolve country / network / proxy-hosting flags. Nothing else
    is transmitted. Without -GeoKey that request is UNENCRYPTED HTTP, so anyone on the
    network path can read the list of IPs and could tamper with the answers.
    Threat scores are HEURISTIC indicators, not a definitive verdict.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 8787,
    [switch]$NoGeo,
    [switch]$NoDns,
    [switch]$NoBrowser,
    [switch]$UdpTrace,
    [string[]]$HighRiskCC = @('RU','KP','IR','CN','SY','BY'),
    [string]$GeoKey = '',
    [switch]$NoAuth
)

$ErrorActionPreference = 'Stop'
$ScriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }

# --- Shared state -----------------------------------------------------------
$script:GeoCache      = @{}                 # ip -> geo object
$script:GeoBackoffUntil = [datetime]::MinValue
$script:DnsCache      = @{}                 # ip -> hostname ('' = resolved, no PTR record)
$script:DnsPending    = @{}                 # ip -> @{ Task; Started }  (in-flight async lookups)
# On .NET Framework, Dns.GetHostEntryAsync is not true async I/O - it consumes a ThreadPool
# thread per lookup. Too many at once starves the pool, and the CIM cmdlets used to read the
# connection table need pool threads for their callbacks, which stalls the whole snapshot.
# So: keep few lookups in flight, and stop the pool throttling new threads at the default 10.
$DnsMaxInFlight       = 16      # safe against a 64-thread minimum; 48 starved the pool
$DnsGiveUpSeconds     = 10
[void][System.Threading.ThreadPool]::SetMinThreads(64, 64)
$script:GeoTask       = $null               # in-flight ip-api batch, harvested on a later poll
$script:NetstatWarned = $false              # print the netstat-fallback notice only once

# --- UDP flow tracing (-UdpTrace) -------------------------------------------
$UdpChannel             = 'Microsoft-Windows-Kernel-Network/Analytic'
$UdpEventIds            = @(42,43,58,59)    # UDPv4 send/recv, UDPv6 send/recv
$UdpFlowTtlSeconds      = 120               # forget a peer this long after its last datagram
$UdpReadIntervalSeconds = 2                 # cap channel reads independently of the poll rate
$UdpMaxEventsPerRead    = 4000              # a busy QUIC stream can emit thousands/sec
$UdpMaxFlows            = 20000             # cap on live flows: past this, new peers are dropped rather than memory
$script:UdpLastRecord   = [int64]0          # EventRecordID of the last event folded in; see Update-UdpFlows
$script:UdpCapWarned    = $false
$script:UdpTraceActive  = $false
$script:UdpChannelOwned = $false            # we enabled the channel, so we must disable it
$script:UdpFlows        = @{}               # "pid|sport|dst|dport" -> flow record
$script:UdpFlowIndex    = @{}               # "pid|sport" -> flow records (endpoint lookup)
$script:UdpWatermark    = $null             # only read events newer than this
$script:UdpNextRead     = [datetime]::MinValue
$script:UdpSwapPorts    = $null             # calibrated on the first event; see Update-UdpFlows
$script:UdpNextFullCheck = [datetime]::MinValue  # analytic logs DROP all events once full; see Update-UdpFlows
$script:UdpFullWarned   = $false
$GeoFields = 'status,message,query,country,countryCode,city,regionName,isp,org,as,asname,proxy,hosting,mobile'
# The free endpoint is HTTP only; a Pro key unlocks the TLS endpoint.
$GeoUri    = if ($GeoKey) { "https://pro.ip-api.com/batch?key=$([uri]::EscapeDataString($GeoKey))&fields=$GeoFields" }
             else         { "http://ip-api.com/batch?fields=$GeoFields" }
$GeoCacheMax = 5000                         # entries; caches are cleared wholesale past this
$DnsCacheMax = 5000

try { Add-Type -AssemblyName System.Net.Http -ErrorAction Stop } catch {}
$script:HttpClient = New-Object System.Net.Http.HttpClient
$script:HttpClient.Timeout = [TimeSpan]::FromSeconds(12)
# Whole-word only: an unanchored 'meta' or 'apple' would also discount "Metaltech Hosting"
# or "Pineapple Networks", and any hosting tenant can pick a name like that.
$KnownGoodRegex = '\b(?:microsoft|msn|google|cloudflare|amazon|aws|akamai|apple|facebook|meta|instagram|whatsapp|fastly|netflix|valve|steam|github|mozilla|cloudfront|azure|xbox|dropbox|spotify|discord|adobe|nvidia|oracle)\b'

# Ports commonly associated with malware C2 / backdoors / unusual services.
$SuspiciousPorts = @(23,1080,1337,3128,3389,4444,4445,5555,6660,6661,6662,6663,6664,6665,6666,6667,6668,6669,6697,9001,9050,12345,31337,54321)

# netstat's state names -> the PascalCase names Get-NetTCPConnection reports. Mapping them
# keeps the JSON identical whichever source produced it, so the dashboard can't tell them apart.
$NetstatStateMap = @{
    'LISTENING'    = 'Listen'
    'ESTABLISHED'  = 'Established'
    'SYN_SENT'     = 'SynSent'
    'SYN_RECEIVED' = 'SynReceived'
    'SYN_RCVD'     = 'SynReceived'
    'FIN_WAIT_1'   = 'FinWait1'
    'FIN_WAIT_2'   = 'FinWait2'
    'TIME_WAIT'    = 'TimeWait'
    'CLOSE_WAIT'   = 'CloseWait'
    'LAST_ACK'     = 'LastAck'
    'CLOSING'      = 'Closing'
    'CLOSED'       = 'Closed'
    'DELETE_TCB'   = 'DeleteTCB'
}

# ---------------------------------------------------------------------------
# Anything that is not 'public' never leaves the machine (no GeoIP / rDNS) and scores 0.
# Parse rather than prefix-match: prefix tests missed CGNAT (100.64/10 - Tailscale, carrier
# NAT), most of the multicast block, 0/8, 192.0.0/24, 198.18/15 and IPv4-mapped IPv6, so
# those were sent to ip-api and scored as internet peers.
function Get-IpScope {
    param([string]$ip)
    if ([string]::IsNullOrWhiteSpace($ip)) { return 'none' }
    if ($ip -in @('0.0.0.0','::','*'))     { return 'listen' }

    $addr = $null
    $text = ($ip -split '%')[0]                                  # drop the IPv6 zone index
    if (-not [System.Net.IPAddress]::TryParse($text, [ref]$addr)) { return 'local' }  # unparseable: keep it on-box

    if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ($addr.IsIPv4MappedToIPv6) { $addr = $addr.MapToIPv4() }   # ::ffff:a.b.c.d -> a.b.c.d
        else {
            if ($addr.Equals([System.Net.IPAddress]::IPv6Any))      { return 'listen' }
            if ($addr.Equals([System.Net.IPAddress]::IPv6Loopback)) { return 'local' }
            if ($addr.IsIPv6LinkLocal -or $addr.IsIPv6SiteLocal -or $addr.IsIPv6Multicast) { return 'local' }
            $b = $addr.GetAddressBytes()
            if (($b[0] -band 0xFE) -eq 0xFC) { return 'local' }   # ULA fc00::/7
            if ($b[0] -eq 0 -and $b[1] -eq 0)  { return 'local' }  # remaining ::/16 (compat, deprecated)
            return 'public'
        }
    }

    $b = $addr.GetAddressBytes()
    if ($b[0] -eq 0)                              { return 'local' }   # 0.0.0.0/8 "this network" (0.0.0.0 itself handled above)
    if ($b[0] -eq 10)                             { return 'local' }
    if ($b[0] -eq 127)                            { return 'local' }
    if ($b[0] -eq 100 -and ($b[1] -band 0xC0) -eq 64) { return 'local' }  # CGNAT 100.64/10
    if ($b[0] -eq 169 -and $b[1] -eq 254)         { return 'local' }  # link-local
    if ($b[0] -eq 172 -and ($b[1] -band 0xF0) -eq 16) { return 'local' }  # 172.16/12
    if ($b[0] -eq 192 -and $b[1] -eq 168)         { return 'local' }
    if ($b[0] -eq 192 -and $b[1] -eq 0 -and $b[2] -eq 0) { return 'local' }  # 192.0.0/24 IETF protocol
    if ($b[0] -eq 198 -and ($b[1] -band 0xFE) -eq 18) { return 'local' }  # 198.18/15 benchmarking
    if ($b[0] -ge 224)                            { return 'local' }  # multicast 224/4 + reserved 240/4 + broadcast
    return 'public'
}

function Get-ThreatLevel {
    param([int]$score)
    if ($score -le 0)  { return 'Local' }
    if ($score -lt 25) { return 'Low' }
    if ($score -lt 50) { return 'Medium' }
    if ($score -lt 75) { return 'High' }
    return 'Critical'
}

function Get-Threat {
    param($ip, [int]$port, $geo, [string]$scope, [string]$direction = 'Outbound', [int]$localPort = 0)

    # The port worth judging is the SERVICE port: the remote one for outbound connections, but
    # our own local one for inbound and listening sockets (the remote side of those is just the
    # client's ephemeral port - Linux clients hand out 54321 routinely).
    $svcPort = if ($direction -eq 'Outbound') { $port } else { $localPort }

    if ($scope -eq 'listen') {
        if ($SuspiciousPorts -contains $svcPort) {
            return [pscustomobject]@{ score = 25; level = (Get-ThreatLevel 25)
                reasons = @('Local listening socket (no remote peer)', "Listening on port $svcPort, commonly used by malware / backdoors") }
        }
        return [pscustomobject]@{ score = 0; level = 'Listening'; reasons = @('Local listening socket (no remote peer)') }
    }
    if ($scope -eq 'local' -or $scope -eq 'none') {
        return [pscustomobject]@{ score = 0; level = 'Local'; reasons = @('Private / loopback / link-local address') }
    }

    $score = 10
    $reasons = New-Object System.Collections.Generic.List[string]
    $reasons.Add('Public internet peer')

    if ($geo -and $geo.status -eq 'success') {
        $orgText = ("{0} {1} {2} {3}" -f $geo.org, $geo.isp, $geo.asname, $geo.as).ToLower()

        if ($geo.proxy)   { $score += 45; $reasons.Add('Anonymizing proxy / VPN / Tor exit node') }
        if ($geo.hosting) { $score += 18; $reasons.Add('Hosting / datacenter network (common for cloud apps and C2)') }

        if ($orgText -match $KnownGoodRegex) {
            $score -= 22
            $label = if ($geo.org) { $geo.org } elseif ($geo.isp) { $geo.isp } else { $geo.asname }
            $reasons.Add("Reputable provider ($label)")
        }
        if ($HighRiskCC -contains $geo.countryCode) {
            $score += 12
            $reasons.Add("Elevated-reputation region ($($geo.country)) [heuristic]")
        }
    }
    elseif (-not $NoGeo) {
        $reasons.Add('Geolocation unavailable')
    }

    if ($SuspiciousPorts -contains $svcPort) {
        $score += 25
        $side = if ($direction -eq 'Outbound') { 'Remote' } else { 'Local' }
        $reasons.Add("$side port $svcPort is commonly abused by malware / backdoors")
    }

    # Floor at 1: only private/listening sockets (handled above) may score 0 and be
    # labelled 'Local'. A public peer is at least 'Low', however reputable it is.
    if ($score -lt 1)   { $score = 1 }
    if ($score -gt 100) { $score = 100 }

    [pscustomobject]@{ score = [int]$score; level = (Get-ThreatLevel $score); reasons = $reasons.ToArray() }
}

# ---------------------------------------------------------------------------
# --- UDP flow tracing -------------------------------------------------------
function Test-Elevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# ETW carries IPv4 peers as a UInt32 and IPv6 as raw bytes.
function Convert-EtwIpAddress {
    param($value)
    try {
        if ($value -is [byte[]]) {
            if ($value.Length -eq 16) { return ([System.Net.IPAddress]$value).ToString() }
            # Some builds hand back a SOCKADDR_IN6; the address sits at offset 8.
            if ($value.Length -ge 24) {
                $b = New-Object byte[] 16
                [Array]::Copy($value, 8, $b, 0, 16)
                return ([System.Net.IPAddress]$b).ToString()
            }
            return ''
        }
        # IPAddress(Int64) reads least-significant byte first, which is the network order
        # the provider already stores, so no swap is needed here.
        return ([System.Net.IPAddress][int64][uint32]$value).ToString()
    } catch { return '' }
}

function Convert-EtwPort {
    param([uint16]$value)
    if ($script:UdpSwapPorts) { return [int]((($value -band 0xFF) -shl 8) -bor (($value -shr 8) -band 0xFF)) }
    return [int]$value
}

function Start-UdpTrace {
    if (-not (Test-Elevated)) {
        Write-Host "  [udp] -UdpTrace needs an elevated shell; continuing without UDP peers." -ForegroundColor Yellow
        Write-Host "        Re-run from an Administrator prompt to see outbound UDP destinations." -ForegroundColor DarkGray
        return
    }
    try {
        # Don't disable a channel somebody else turned on: only own what we enable.
        $state = & wevtutil.exe gl $UdpChannel 2>$null
        $already = @($state | Where-Object { $_ -match '^\s*enabled:\s*true\s*$' }).Count -gt 0
        if (-not $already) {
            # /q:true is load-bearing: enabling an Analytic channel clears its log, and without
            # quiet mode wevtutil asks "Do you want to enable and clear this log? [y/n]" on
            # stdin - which hangs the script forever at startup. It only clears OUR channel's
            # buffered events, which we skip anyway via the watermark below.
            & wevtutil.exe sl $UdpChannel /e:true /q:true 2>$null
            if ($LASTEXITCODE -ne 0) { throw "wevtutil sl returned $LASTEXITCODE" }
            $script:UdpChannelOwned = $true
        }
        $script:UdpTraceActive = $true
        # Ignore everything already buffered in the channel; start from now.
        $script:UdpWatermark = (Get-Date).AddSeconds(-5)
    } catch {
        Write-Host "  [udp] could not enable $UdpChannel : $($_.Exception.Message)" -ForegroundColor Yellow
        $script:UdpTraceActive = $false
    }
}

function Stop-UdpTrace {
    if (-not $script:UdpChannelOwned) { return }
    try { & wevtutil.exe sl $UdpChannel /e:false /q:true 2>$null } catch {}
    $script:UdpChannelOwned = $false
}

# Read new UDP datagram events and fold them into the flow table. Aggregating by
# (pid, sport, peer, dport) collapses a QUIC stream's thousands of datagrams into one row.
function Update-UdpFlows {
    if (-not $script:UdpTraceActive) { return }
    $now = Get-Date
    if ($now -lt $script:UdpNextRead) { return }
    $script:UdpNextRead = $now.AddSeconds($UdpReadIntervalSeconds)

    $filter = @{ LogName = $UdpChannel; Id = $UdpEventIds }
    if ($script:UdpWatermark) { $filter['StartTime'] = $script:UdpWatermark }

    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable $filter -Oldest -MaxEvents $UdpMaxEventsPerRead -ErrorAction Stop)
    } catch {
        # "No events were found" is the normal idle case and surfaces as an error. Fall through
        # with an empty set rather than returning: the expiry pass below still has to run, or
        # flows would never age out during a quiet spell.
        $events = @()
    }

    foreach ($e in $events) {
        $p = $e.Properties
        if ($p.Count -lt 6) { continue }
        # The StartTime filter is inclusive of the last event's millisecond (see the watermark
        # below), so the tail of the previous read comes back; the record id says which are new.
        if ([int64]$e.RecordId -le $script:UdpLastRecord) { continue }

        # Calibrate port byte order once, against the message the OS renders itself, rather
        # than assuming: the raw field is network order but that has varied across builds.
        if ($null -eq $script:UdpSwapPorts) {
            $raw = [uint16]$p[4].Value
            $swp = [uint16]((($raw -band 0xFF) -shl 8) -bor (($raw -shr 8) -band 0xFF))
            $msg = ''
            try { $msg = "$($e.Message)" } catch {}
            if     ($msg -match ":$swp\b") { $script:UdpSwapPorts = $true }
            elseif ($msg -match ":$raw\b") { $script:UdpSwapPorts = $false }
            else                           { $script:UdpSwapPorts = $true }   # provider default
        }

        $procId = [int]$p[0].Value
        $size   = [int]$p[1].Value
        $sent   = ($e.Id -eq 42 -or $e.Id -eq 58)

        # daddr/saddr describe the DATAGRAM, not the socket: the manifest renders send and
        # receive alike as "from saddr:sport to daddr:dport". So the remote peer is
        # daddr:dport on a send but saddr:sport on a receive, and the local port the other.
        if ($sent) {
            $peer  = Convert-EtwIpAddress $p[2].Value
            $pport = Convert-EtwPort ([uint16]$p[4].Value)
            $lport = Convert-EtwPort ([uint16]$p[5].Value)
        } else {
            $peer  = Convert-EtwIpAddress $p[3].Value
            $pport = Convert-EtwPort ([uint16]$p[5].Value)
            $lport = Convert-EtwPort ([uint16]$p[4].Value)
        }
        if (-not $peer) { continue }

        $key = "$procId|$lport|$peer|$pport"
        $f = $script:UdpFlows[$key]
        if (-not $f) {
            if ($script:UdpFlows.Count -ge $UdpMaxFlows) {
                # High-cardinality UDP (a port scan, a busy DNS resolver) must not grow the table
                # without bound - every flow is a row in every API response.
                if (-not $script:UdpCapWarned) {
                    $script:UdpCapWarned = $true
                    Write-Host "  [udp] over $UdpMaxFlows live flows; new peers are dropped until some expire" -ForegroundColor Yellow
                }
                continue
            }
            # Direction = who spoke first. Events arrive oldest-first, so the flow's first datagram
            # is the opening one: a request we sent makes it Outbound, a request we received makes
            # it Inbound - regardless of replies flowing the other way later.
            $f = @{ ProcId = $procId; SPort = $lport; Addr = $peer; Port = $pport
                    Dir = $(if ($sent) { 'Outbound' } else { 'Inbound' })
                    Sent = 0; Recv = 0; Bytes = 0; Packets = 0; First = $e.TimeCreated }
            $script:UdpFlows[$key] = $f
        }
        if ($sent) { $f.Sent++ } else { $f.Recv++ }
        $f.Bytes   += $size
        $f.Packets += 1
        $f.Last     = $e.TimeCreated
    }

    if ($events.Count -gt 0) { $script:UdpLastRecord = [int64]$events[-1].RecordId }
    if ($events.Count -ge $UdpMaxEventsPerRead) {
        # We're reading oldest-first and hit the cap, so there's a backlog. Skip it and jump to
        # now: for a live monitor, staying current beats replaying history we'd never catch up on.
        $script:UdpWatermark = $now
    } elseif ($events.Count -gt 0) {
        # Inclusive, not +1ms: an event logged in the same millisecond after this read finished
        # would otherwise be lost. The record-id check at the top of the loop skips the repeats.
        $script:UdpWatermark = $events[-1].TimeCreated
    }

    # Analytic channels cannot be circular: when the ~1MB log file fills, Windows silently
    # drops every subsequent event, tracing dies, and all flows age out within one TTL.
    # Measured live: a browser session fills the default log inside a couple of minutes.
    # The only remedy is a disable/re-enable cycle, which clears the log. Events between our
    # last read and the cycle are lost - the same events a full log would have dropped anyway.
    if ($now -ge $script:UdpNextFullCheck) {
        $script:UdpNextFullCheck = $now.AddSeconds(10)
        $full = $false
        try {
            $li = Get-WinEvent -ListLog $UdpChannel -ErrorAction Stop
            # Full = the file cannot grow by another 64KB evtx chunk. IsLogFull would be the
            # direct signal but reads back empty for direct channels in some sessions.
            $full = ($li.IsLogFull -eq $true) -or ($li.FileSize -ge ($li.MaximumSizeInBytes - 65536))
        } catch {}
        if ($full) {
            if ($script:UdpChannelOwned) {
                try {
                    & wevtutil.exe sl $UdpChannel /e:false /q:true 2>$null
                    & wevtutil.exe sl $UdpChannel /e:true /q:true 2>$null
                    if ($LASTEXITCODE -ne 0) { throw "wevtutil sl returned $LASTEXITCODE" }
                    $script:UdpWatermark  = $now
                    $script:UdpLastRecord = [int64]0     # the cleared log restarts its record ids
                } catch {
                    Write-Host "  [udp] could not recycle full channel, tracing stopped: $($_.Exception.Message)" -ForegroundColor Yellow
                    $script:UdpTraceActive = $false
                }
            } elseif (-not $script:UdpFullWarned) {
                # Somebody else enabled the channel; clearing their log is not ours to do.
                $script:UdpFullWarned = $true
                Write-Host "  [udp] analytic channel is full and not owned by NetWatch; UDP tracing has stalled." -ForegroundColor Yellow
            }
        }
    }

    # Expire idle flows, then rebuild the by-endpoint index used when emitting rows.
    $cutoff = $now.AddSeconds(-$UdpFlowTtlSeconds)
    $index  = @{}
    foreach ($k in @($script:UdpFlows.Keys)) {
        $f = $script:UdpFlows[$k]
        if ($f.Last -lt $cutoff) { $script:UdpFlows.Remove($k); continue }
        $ik = "$($f.ProcId)|$($f.SPort)"
        if (-not $index.ContainsKey($ik)) { $index[$ik] = New-Object System.Collections.Generic.List[object] }
        $index[$ik].Add($f)
    }
    # Store plain object[] rather than List[object]: PowerShell's @() operator compiles to a
    # typed conditional that throws "Argument types do not match" when it wraps a generic List.
    $flat = @{}
    foreach ($k in $index.Keys) { $flat[$k] = $index[$k].ToArray() }
    $script:UdpFlowIndex = $flat
}

# ---------------------------------------------------------------------------
# Split a netstat address column: 1.2.3.4:80, [::1]:80, [fe80::1%12]:546, *:*, 0.0.0.0:0
function Split-NetstatAddress {
    param([string]$addr)
    if ([string]::IsNullOrWhiteSpace($addr) -or $addr -eq '*:*' -or $addr -eq '*') {
        return @{ Address = ''; Port = 0 }
    }
    $i = $addr.LastIndexOf(':')
    if ($i -lt 0) { return @{ Address = $addr; Port = 0 } }

    $host_ = $addr.Substring(0, $i).Trim('[', ']')
    $host_ = ($host_ -split '%')[0]          # drop the IPv6 zone index
    if ($host_ -eq '*') { $host_ = '' }

    $port = 0
    if (-not [int]::TryParse($addr.Substring($i + 1), [ref]$port)) { $port = 0 }
    return @{ Address = $host_; Port = $port }
}

# One `netstat -ano` parse, used only when the NetTCPIP cmdlets are unavailable. Emits objects
# with the same property names the cmdlets use, so Get-RawConnections consumes either shape.
# Two measured gaps vs the cmdlets, both inherent to netstat:
#   - no socket creation time, so CreationTime is $null and the Age column reads '—'
#   - TCP sockets in the Bound state (bound, but neither listening nor connected) are not
#     reported at all. Every other state matched the cmdlet exactly, count for count.
function Get-NetstatRows {
    $tcp = New-Object System.Collections.Generic.List[object]
    $udp = New-Object System.Collections.Generic.List[object]

    $lines = @()
    try {
        # Function-scoped, so the script's 'Stop' preference is untouched: a native command
        # writing to stderr must not become a terminating error here.
        $ErrorActionPreference = 'Continue'
        $lines = @(netstat.exe -ano)
    } catch {
        Write-Host "  [netstat] could not run netstat -ano: $($_.Exception.Message)" -ForegroundColor DarkYellow
        return @{ Tcp = $tcp; Udp = $udp }
    }

    foreach ($line in $lines) {
        $f = -split "$line".Trim()
        if ($f.Count -lt 4) { continue }

        $procId = 0
        if ($f[0] -eq 'TCP' -and $f.Count -ge 5) {
            [void][int]::TryParse($f[4], [ref]$procId)
            $l = Split-NetstatAddress $f[1]
            $r = Split-NetstatAddress $f[2]
            $raw = $f[3].ToUpperInvariant()
            $tcp.Add([pscustomobject]@{
                LocalAddress  = $l.Address
                LocalPort     = $l.Port
                RemoteAddress = $r.Address
                RemotePort    = $r.Port
                # Unmapped values pass through rather than crash: a few localised Windows
                # builds translate this column.
                State         = if ($NetstatStateMap.ContainsKey($raw)) { $NetstatStateMap[$raw] } else { $f[3] }
                OwningProcess = $procId
                CreationTime  = $null
            })
        }
        elseif ($f[0] -eq 'UDP') {
            # UDP rows have no State column, so the PID sits one field earlier than TCP's.
            [void][int]::TryParse($f[3], [ref]$procId)
            $l = Split-NetstatAddress $f[1]
            $udp.Add([pscustomobject]@{
                LocalAddress  = $l.Address
                LocalPort     = $l.Port
                OwningProcess = $procId
                CreationTime  = $null
            })
        }
    }
    return @{ Tcp = $tcp; Udp = $udp }
}

function Get-RawConnections {
    # PID -> process name map (works without admin for names)
    $procMap = @{}
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) { $procMap[[int]$p.Id] = $p.ProcessName }
    $procMap[0] = 'System'   # PID 0 sockets are kernel-owned (usually closing/TIME_WAIT), not "Idle"

    $list = New-Object System.Collections.Generic.List[object]
    $now  = Get-Date

    # ---- Source: prefer the NetTCPIP cmdlets, fall back to netstat per-protocol ----
    # $null means "this cmdlet failed", which is distinct from "it returned no rows".
    $tcp = $null
    try { $tcp = @(Get-NetTCPConnection -ErrorAction Stop) } catch { $tcp = $null }
    $udp = $null
    try { $udp = @(Get-NetUDPEndpoint -ErrorAction Stop) } catch { $udp = $null }

    if ($null -eq $tcp -or $null -eq $udp) {
        $ns = Get-NetstatRows                                  # one parse covers both protocols
        if ($null -eq $tcp) { $tcp = $ns.Tcp.ToArray() }
        if ($null -eq $udp) { $udp = $ns.Udp.ToArray() }
        if (-not $script:NetstatWarned) {
            $script:NetstatWarned = $true
            Write-Host "  [netstat] NetTCPIP cmdlets unavailable - falling back to netstat -ano (no Age column)" -ForegroundColor DarkYellow
        }
    }

    # An accepted socket shares its listener's PID and port; its local address is the listener's
    # own, or any concrete one when the listener is bound to a wildcard. Matching on port alone
    # tagged every outbound connection whose ephemeral port collided with some listener.
    $listeners = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($c in $tcp) {
        if ("$($c.State)" -ne 'Listen') { continue }
        $la = "$($c.LocalAddress)"
        if ($la -in @('0.0.0.0', '::', '')) { $la = '*' }
        [void]$listeners.Add("$([int]$c.OwningProcess)|$([int]$c.LocalPort)|$la")
    }

    foreach ($c in $tcp) {
        $state  = "$($c.State)"
        $remote = "$($c.RemoteAddress)"
        $rport  = [int]$c.RemotePort
        $lport  = [int]$c.LocalPort
        $laddr  = "$($c.LocalAddress)"
        $procId = [int]$c.OwningProcess
        $scope  = Get-IpScope $remote
        # Bound = bound, but neither listening nor connected. Treat it as a listener so its own
        # port is the one judged, instead of an 'Outbound' socket with no peer that scores 0.
        $isListen = ($state -eq 'Listen' -or $state -eq 'Bound')
        if ($isListen) { $scope = 'listen' }

        $direction =
            if ($isListen) { 'Listen' }
            elseif ($listeners.Contains("$procId|$lport|$laddr") -or $listeners.Contains("$procId|$lport|*")) { 'Inbound' }
            else { 'Outbound' }

        $created = $null
        if ($c.CreationTime) { $created = $c.CreationTime.ToUniversalTime().ToString('o') }

        $list.Add([pscustomobject]@{
            proto     = 'TCP'
            state     = $state
            direction = $direction
            localAddr = "$($c.LocalAddress)"
            localPort = $lport
            remoteAddr= $remote
            remotePort= $rport
            procId    = $procId
            process   = if ($procMap.ContainsKey($procId)) { $procMap[$procId] } else { "PID $procId" }
            created   = $created
            scope     = $scope
        })
    }

    # ---- UDP (endpoints; connectionless, so the OS reports no remote peer) ----
    # With -UdpTrace we know the peers from kernel events, so a bound socket expands into one
    # row per peer it actually talked to. Without it, the single bound-socket row is all there is.
    $usedFlows = New-Object 'System.Collections.Generic.HashSet[object]'

    # Flows are indexed by (pid|port) only, so a port dual-bound on both families (mDNS on
    # 0.0.0.0:5353 AND [::]:5353) shares one bucket. Attach each flow to the endpoint row of
    # its own address family; fall back to the other family's row only when the flow's own
    # family has no row (a dual-stack socket bound once on ::), else every flow renders twice.
    $epFamilies = @{}
    if ($script:UdpTraceActive) {
        foreach ($u in $udp) {
            $k = "$([int]$u.OwningProcess)|$([int]$u.LocalPort)"
            if (-not $epFamilies.ContainsKey($k)) { $epFamilies[$k] = @{ v4 = $false; v6 = $false } }
            if ("$($u.LocalAddress)" -like '*:*') { $epFamilies[$k].v6 = $true } else { $epFamilies[$k].v4 = $true }
        }
    }

    foreach ($u in $udp) {
        $procId  = [int]$u.OwningProcess
        $lport   = [int]$u.LocalPort
        $pname   = if ($procMap.ContainsKey($procId)) { $procMap[$procId] } else { "PID $procId" }
        $created = $null
        if ($u.CreationTime) { $created = $u.CreationTime.ToUniversalTime().ToString('o') }

        $flows = @()
        if ($script:UdpTraceActive) {
            $ik = "$procId|$lport"
            if ($script:UdpFlowIndex.ContainsKey($ik)) {
                $epV6 = "$($u.LocalAddress)" -like '*:*'
                $fam  = $epFamilies[$ik]
                # Flows are keyed by PID + port only, so a port re-bound within the TTL would
                # inherit the previous socket's peers. A flow whose last datagram predates this
                # socket belongs to the old one; the kernel reports 1601 for some sockets, so
                # only trust a plausible creation time.
                $bornAt = $null
                if ($u.CreationTime -and $u.CreationTime.Year -ge 2000) { $bornAt = $u.CreationTime }
                $flows = @($script:UdpFlowIndex[$ik] | Where-Object {
                    if ($bornAt -and $_.Last -lt $bornAt) { return $false }
                    $fV6 = $_.Addr -like '*:*'
                    ($fV6 -eq $epV6) -or -not $(if ($fV6) { $fam.v6 } else { $fam.v4 })
                })
                foreach ($f in $flows) { [void]$usedFlows.Add($f) }
            }
        }

        if ($flows.Count -eq 0) {
            $list.Add([pscustomobject]@{
                proto = 'UDP'; state = 'Bound'; direction = 'Listen'
                localAddr = "$($u.LocalAddress)"; localPort = $lport
                remoteAddr = ''; remotePort = 0
                procId = $procId; process = $pname; created = $created; scope = 'listen'
            })
            continue
        }

        foreach ($f in $flows) {
            $list.Add([pscustomobject]@{
                proto = 'UDP'; state = 'Active'
                direction = $f.Dir
                localAddr = "$($u.LocalAddress)"; localPort = $lport
                remoteAddr = $f.Addr; remotePort = $f.Port
                procId = $procId; process = $pname; created = $created
                scope = (Get-IpScope $f.Addr)
            })
        }
    }

    # Flows whose socket has already closed - short-lived DNS queries mostly. These are exactly
    # the traffic snapshot polling misses, so surface them rather than dropping them.
    if ($script:UdpTraceActive) {
        foreach ($f in @($script:UdpFlows.Values)) {
            if ($usedFlows.Contains($f)) { continue }
            $list.Add([pscustomobject]@{
                proto = 'UDP'; state = 'Closed'
                direction = $f.Dir
                localAddr = ''; localPort = $f.SPort
                remoteAddr = $f.Addr; remotePort = $f.Port
                procId = $f.ProcId
                process = if ($procMap.ContainsKey($f.ProcId)) { $procMap[$f.ProcId] } else { "PID $($f.ProcId)" }
                created = $null
                scope = (Get-IpScope $f.Addr)
            })
        }
    }

    return $list
}

# GeoIP batch lookup, fully asynchronous: like Update-Dns this NEVER blocks the API request.
# One batch is in flight at a time; its result is harvested on a later poll.
function Update-Geo {
    param([string[]]$ips)
    if ($NoGeo) { return }

    # 1. Harvest the in-flight batch if it has finished.
    if ($script:GeoTask) {
        if (-not $script:GeoTask.IsCompleted) { return }   # still running - don't wait, don't queue another
        try {
            if ($script:GeoTask.Status -eq 'RanToCompletion' -and $script:GeoTask.Result.IsSuccessStatusCode) {
                $json = $script:GeoTask.Result.Content.ReadAsStringAsync().Result   # already buffered
                if ($script:GeoCache.Count -ge $GeoCacheMax) { $script:GeoCache = @{} }  # bound memory on long runs
                foreach ($r in ($json | ConvertFrom-Json)) {
                    if ($r.query) { $script:GeoCache[$r.query] = $r }
                }
            } else {
                if ($script:GeoTask.IsFaulted) { $null = $script:GeoTask.Exception }  # observe
                $script:GeoBackoffUntil = (Get-Date).AddSeconds(30)
                Write-Host "  [geo] batch failed, backing off 30s" -ForegroundColor DarkYellow
            }
        } catch {
            $script:GeoBackoffUntil = (Get-Date).AddSeconds(30)
            Write-Host "  [geo] batch unreadable, backing off 30s: $($_.Exception.Message)" -ForegroundColor DarkYellow
        } finally {
            $script:GeoTask = $null
        }
    }

    if ((Get-Date) -lt $script:GeoBackoffUntil) { return }

    # 2. Queue a new batch (max 100 per ip-api request) for IPs we've never looked up.
    $todo = New-Object System.Collections.Generic.List[string]
    foreach ($ip in ($ips | Select-Object -Unique)) {
        if (-not $ip -or $script:GeoCache.ContainsKey($ip)) { continue }
        if ($todo.Count -ge 100) { break }
        $todo.Add([string]$ip)
    }
    if ($todo.Count -eq 0) { return }

    # Build a guaranteed JSON array (ConvertTo-Json collapses single-element arrays).
    $body = '[' + (($todo.ToArray() | ForEach-Object { '"' + $_ + '"' }) -join ',') + ']'
    try {
        $content = New-Object System.Net.Http.StringContent($body, [Text.Encoding]::UTF8, 'application/json')
        $script:GeoTask = $script:HttpClient.PostAsync($GeoUri, $content)   # fire-and-forget
    } catch {
        $script:GeoBackoffUntil = (Get-Date).AddSeconds(30)
        Write-Host "  [geo] could not start batch, backing off 30s: $($_.Exception.Message)" -ForegroundColor DarkYellow
    }
}

# Reverse-DNS, fully asynchronous: this NEVER blocks the API request. Completed lookups are
# harvested from prior polls, new ones are fired off and land in the cache a poll or two later.
function Update-Dns {
    param([string[]]$ips)
    if ($NoDns) { return }

    # 1. Harvest anything that finished (or has been hanging too long) since the last poll.
    $pending = New-Object System.Collections.Generic.List[string]
    foreach ($k in $script:DnsPending.Keys) { $pending.Add([string]$k) }

    foreach ($ip in $pending.ToArray()) {
        $entry = $script:DnsPending[$ip]
        $task  = $entry.Task
        if ($task.IsCompleted) {
            $name = ''
            if ($task.Status -eq 'RanToCompletion' -and $task.Result -and $task.Result.HostName) {
                $name = [string]$task.Result.HostName
                if ($name -eq $ip) { $name = '' }      # resolver echoed the IP back = no real PTR
            }
            if ($task.IsFaulted) { $null = $task.Exception }   # observe, so it isn't unhandled
            # An abandoned lookup already shows '' - only a real name is worth overwriting it with.
            if (-not $entry.Abandoned -or $name) { $script:DnsCache[$ip] = $name }
            $script:DnsPending.Remove($ip)
        }
        elseif (-not $entry.Abandoned -and ((Get-Date) - $entry.Started).TotalSeconds -gt $DnsGiveUpSeconds) {
            # GetHostEntryAsync cannot be cancelled on .NET Framework: the lookup keeps its
            # ThreadPool thread until the resolver gives up. Report 'no PTR' now, but keep the
            # entry so it still counts against $DnsMaxInFlight - dropping it let real
            # concurrency climb past the cap whenever lookups were timing out.
            $script:DnsCache[$ip] = ''
            $entry.Abandoned = $true
        }
    }

    # 2. Fire off lookups for IPs we've never seen. Fire-and-forget: no waiting, no blocking.
    if ($script:DnsCache.Count -ge $DnsCacheMax) { $script:DnsCache = @{} }   # bound memory on long runs
    foreach ($ip in ($ips | Select-Object -Unique)) {
        if (-not $ip) { continue }
        if ($script:DnsCache.ContainsKey($ip) -or $script:DnsPending.ContainsKey($ip)) { continue }
        if ($script:DnsPending.Count -ge $DnsMaxInFlight) { break }
        try {
            $script:DnsPending[$ip] = @{ Task = [System.Net.Dns]::GetHostEntryAsync($ip); Started = (Get-Date); Abandoned = $false }
        } catch {
            $script:DnsCache[$ip] = ''
        }
    }
}

function Build-Snapshot {
    Update-UdpFlows          # must run before the UDP rows are built
    $raw = Get-RawConnections

    # Enrich all public remote IPs in one batch.
    $publicIps = @($raw | Where-Object { $_.scope -eq 'public' } | ForEach-Object { $_.remoteAddr })
    Update-Geo -ips $publicIps
    Update-Dns -ips $publicIps

    $out = New-Object System.Collections.Generic.List[object]
    foreach ($c in $raw) {
        # geoState lets the dashboard distinguish "still resolving" from "ip-api answered
        # but could not resolve this IP" - without it a failed lookup reads resolving forever.
        $geo = $null
        $geoState = $null                       # public rows: ok | fail | pending
        if ($c.scope -eq 'public') {
            if ($script:GeoCache.ContainsKey($c.remoteAddr)) {
                $g = $script:GeoCache[$c.remoteAddr]
                if ($g.status -eq 'success') {
                    $geoState = 'ok'
                    $geo = [pscustomobject]@{
                        country     = $g.country
                        countryCode = $g.countryCode
                        city        = $g.city
                        region      = $g.regionName
                        isp         = $g.isp
                        org         = $g.org
                        asn         = $g.as
                        asname      = $g.asname
                        proxy       = [bool]$g.proxy
                        hosting     = [bool]$g.hosting
                        mobile      = [bool]$g.mobile
                    }
                } else {
                    $geoState = 'fail'
                }
            } else {
                $geoState = 'pending'
            }
        }
        $threat = Get-Threat -ip $c.remoteAddr -port $c.remotePort -geo ($(if ($c.scope -eq 'public' -and $script:GeoCache.ContainsKey($c.remoteAddr)) { $script:GeoCache[$c.remoteAddr] } else { $null })) -scope $c.scope -direction $c.direction -localPort $c.localPort

        $id = "{0}|{1}:{2}|{3}:{4}|{5}" -f $c.proto,$c.localAddr,$c.localPort,$c.remoteAddr,$c.remotePort,$c.procId

        # $null = still resolving (or not applicable); '' = resolved with no PTR record
        $hostName = $null
        if ($c.scope -eq 'public' -and $script:DnsCache.ContainsKey($c.remoteAddr)) {
            $hostName = $script:DnsCache[$c.remoteAddr]
        }

        $out.Add([pscustomobject]@{
            id         = $id
            hostname   = $hostName
            proto      = $c.proto
            state      = $c.state
            direction  = $c.direction
            localAddr  = $c.localAddr
            localPort  = $c.localPort
            remoteAddr = $c.remoteAddr
            remotePort = $c.remotePort
            procId     = $c.procId
            process    = $c.process
            created    = $c.created
            scope      = $c.scope
            geo        = $geo
            geoState   = $geoState
            threat     = $threat
        })
    }

    [pscustomobject]@{
        serverTime  = (Get-Date).ToUniversalTime().ToString('o')
        geoEnabled  = (-not $NoGeo)
        dnsEnabled  = (-not $NoDns)
        dnsPending  = @($script:DnsPending.Values | Where-Object { -not $_.Abandoned }).Count
        udpTrace    = $script:UdpTraceActive
        udpFlows    = $script:UdpFlows.Count
        count       = $out.Count
        connections = $out.ToArray()
    }
}

# ---------------------------------------------------------------------------
function Send-Response {
    param($Context, [byte[]]$Bytes, [string]$ContentType, [int]$Status = 200)
    try {
        $Context.Response.StatusCode      = $Status
        $Context.Response.ContentType     = $ContentType
        $Context.Response.Headers['Cache-Control'] = 'no-store'
        $Context.Response.ContentLength64 = $Bytes.Length
        $Context.Response.OutputStream.Write($Bytes, 0, $Bytes.Length)
    } catch {}
    finally { try { $Context.Response.OutputStream.Close() } catch {} }
}

function Send-Text {
    param($Context, [string]$Text, [string]$ContentType = 'text/plain; charset=utf-8', [int]$Status = 200)
    Send-Response -Context $Context -Bytes ([Text.Encoding]::UTF8.GetBytes($Text)) -ContentType $ContentType -Status $Status
}

# ---------------------------------------------------------------------------
if ($env:NETWATCH_NOSERVE) { return }   # test hook: define functions without starting the server

$listener = New-Object System.Net.HttpListener
$prefix   = "http://localhost:$Port/"
$listener.Prefixes.Add($prefix)

# 'localhost' keeps other machines out, but not other Windows accounts or their services on
# this one. Integrated auth makes the browser prove which account it runs as - Edge and Chrome
# do so silently for localhost, Firefox prompts once - and the request handler then admits only
# the account that started NetWatch. http.sys rejects unauthenticated requests before we ever
# see them, so nobody else can trigger the (expensive) snapshot either.
$script:OwnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
if (-not $NoAuth) { $listener.AuthenticationSchemes = [System.Net.AuthenticationSchemes]::Negotiate }

try {
    $listener.Start()
} catch {
    Write-Host "Failed to start listener on $prefix" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host "Try a different port:  .\netwatch.ps1 -Port 9000" -ForegroundColor Yellow
    exit 1
}

if ($UdpTrace) {
    Start-UdpTrace
    # Second safety net for the `exit` path, which skips the finally block below. The handler
    # has to be self-contained - at exit time it runs in a scope where this script's functions
    # are no longer resolvable - and is only registered when we own the channel.
    # A hard kill (Stop-Process -Force) bypasses both; recover with:
    #   wevtutil sl Microsoft-Windows-Kernel-Network/Analytic /e:false
    if ($script:UdpChannelOwned) {
        $null = Register-EngineEvent PowerShell.Exiting -Action ([scriptblock]::Create(
            "try { & wevtutil.exe sl '$UdpChannel' /e:false /q:true 2>`$null } catch {}"))
    }
}

$dashUrl = "http://localhost:$Port/"
Write-Host ""
Write-Host "  NetWatch is live" -ForegroundColor Cyan
Write-Host "  Dashboard : $dashUrl" -ForegroundColor Green
Write-Host "  Access    : $(if ($NoAuth) { 'any local user (-NoAuth)' } else { "Windows account $([Security.Principal.WindowsIdentity]::GetCurrent().Name) only" })"
Write-Host "  GeoIP     : $(if ($NoGeo) { 'disabled (-NoGeo)' } elseif ($GeoKey) { 'pro.ip-api.com over HTTPS (public remote IPs only)' } else { 'ip-api.com over plain HTTP (public remote IPs only; -GeoKey for TLS)' })"
Write-Host "  UDP peers : $(if ($script:UdpTraceActive) { 'traced via ETW kernel events' } else { 'not resolved (-UdpTrace, elevated, to enable)' })"
Write-Host "  Stop      : press Ctrl+C in this window" -ForegroundColor DarkGray
Write-Host ""

# Prime the connection/geo/DNS caches now so the browser's first poll isn't a cold start.
try { $null = Build-Snapshot } catch {}

if (-not $NoBrowser) {
    try { Start-Process $dashUrl | Out-Null } catch {}
}

try {
    $acceptFails = 0
    while ($listener.IsListening) {
        # Not GetContext(): it blocks inside native code, where PowerShell cannot see a Ctrl+C.
        # It only returns when a request arrives, so the script would stop fine while the
        # dashboard was polling and hang once the tab was closed. Measured: a stop request
        # against blocking GetContext() sat in 'Stopping' forever; waiting on the async version
        # in short slices hands control back to PowerShell often enough to be interrupted (~140ms).
        $task = $listener.GetContextAsync()
        $gotContext = $false
        while ($true) {
            try {
                if ($task.Wait(200)) { $gotContext = $true; break }
            } catch {
                $null = $task.Exception     # observe: accept faulted or listener stopped
                break
            }
            if (-not $listener.IsListening) { break }
        }
        if (-not $gotContext) {
            # A faulted accept while the listener is still up is transient (e.g. a client
            # dropped mid-handshake) - keep serving. Only repeated failures mean shutdown.
            if ($listener.IsListening -and ++$acceptFails -lt 5) { continue }
            break
        }
        $acceptFails = 0

        $ctx = $task.Result

        if (-not $NoAuth) {
            $sid = $null
            try { $sid = $ctx.User.Identity.User } catch {}
            if ($null -eq $sid -or -not $sid.Equals($script:OwnerSid)) {
                Send-Text -Context $ctx -Text 'Forbidden: NetWatch only answers the Windows account that started it (run with -NoAuth to allow any local user)' -Status 403
                continue
            }
        }

        $path = $ctx.Request.Url.AbsolutePath.ToLower()

        switch -Regex ($path) {
            '^/api/connections/?$' {
                try {
                    $sw = [Diagnostics.Stopwatch]::StartNew()
                    $snap = Build-Snapshot
                    $tBuild = $sw.ElapsedMilliseconds
                    $json = $snap | ConvertTo-Json -Depth 8 -Compress
                    $tJson = $sw.ElapsedMilliseconds - $tBuild
                    $ctx.Response.Headers['X-Timing'] = "build=$tBuild;json=$tJson"
                    Send-Text -Context $ctx -Text $json -ContentType 'application/json; charset=utf-8'
                } catch {
                    Send-Text -Context $ctx -Text (@{ error = "$($_.Exception.Message)" } | ConvertTo-Json) -ContentType 'application/json' -Status 500
                }
                break
            }
            '^/api/health/?$' {
                Send-Text -Context $ctx -Text '{"ok":true}' -ContentType 'application/json'
                break
            }
            '^/$' {
                $htmlPath = Join-Path $ScriptRoot 'dashboard.html'
                if (Test-Path $htmlPath) {
                    Send-Text -Context $ctx -Text (Get-Content -Path $htmlPath -Raw -Encoding UTF8) -ContentType 'text/html; charset=utf-8'
                } else {
                    Send-Text -Context $ctx -Text 'dashboard.html not found next to netwatch.ps1' -Status 404
                }
                break
            }
            default {
                Send-Text -Context $ctx -Text 'Not found' -Status 404
                break
            }
        }
    }
}
finally {
    try { $listener.Stop(); $listener.Close() } catch {}
    # Leaving the analytic channel on would keep Windows logging every datagram system-wide
    # long after we exit, so this must run on every path out - including Ctrl+C.
    Stop-UdpTrace
    Write-Host "`n  NetWatch stopped." -ForegroundColor Cyan
}
