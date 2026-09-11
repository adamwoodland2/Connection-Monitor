# NetWatch

Real-time TCP/UDP connection monitor with a graphical HTML5 dashboard, GeoIP lookup
and heuristic threat scoring.

A browser can't read the OS socket table, so NetWatch runs a tiny local server that
gathers connections, enriches them, and serves a live dashboard at `http://localhost:8787/`.

## Quick start

```powershell
.\netwatch.ps1
```
or just double-click `Start-NetWatch.cmd`.

The browser opens automatically at `http://localhost:8787/`. Press `Ctrl+C` in the
console to stop.

No administrator rights are required, and there are no dependencies — PowerShell and
the `Get-NetTCPConnection` cmdlets ship with Windows.

### Options

| Switch | Meaning |
|---|---|
| `-Port 9000` | Serve on a different port (default 8787) |
| `-NoGeo` | Fully offline: no IP data leaves the machine |
| `-NoDns` | Disable reverse-DNS hostname lookups |
| `-NoBrowser` | Don't auto-open the browser |
| `-UdpTrace` | Resolve outbound UDP destinations — **needs an elevated shell** (see below) |
| `-HighRiskCC RU,KP` | Country codes treated as elevated risk |
| `-GeoKey <key>` | ip-api.com Pro key: GeoIP lookups switch to `pro.ip-api.com` over HTTPS (the free endpoint is plain HTTP) |
| `-NoAuth` | Serve any local user. By default only the Windows account that started NetWatch can open the dashboard or API (see Privacy) |

### Seeing where UDP actually goes

By default UDP rows show a bound socket and no peer, because Windows' socket table has no
field for one — `MIB_UDPROW_OWNER_PID` is just `{localAddr, localPort, pid}`, which is why
`netstat` prints `*:*`. That hides most QUIC/HTTP-3 traffic, which on a modern desktop is a
large share of what leaves the machine.

`-UdpTrace` closes that gap by enabling the analytic channel of the
`Microsoft-Windows-Kernel-Network` ETW provider and aggregating its per-datagram events into
flows. Traced UDP rows carry a real remote endpoint and get geo and threat scoring exactly
like TCP:

```powershell
.\netwatch.ps1 -UdpTrace        # from an Administrator prompt
```

This is **kernel eventing, not packet capture** — no driver, no Npcap, and no payload is
read, only the address/port/size/PID headers the kernel already reports. Notes:

- **Elevation is required** and is the only reason this isn't the default. Without it
  NetWatch prints a warning and runs normally with tracing off.
- NetWatch disables the channel again on exit, including on `Ctrl+C`. If it's killed
  outright, turn it off with
  `wevtutil sl Microsoft-Windows-Kernel-Network/Analytic /e:false`.
- Flows are aggregated by `(pid, source port, peer, peer port)` and expire 120s after their
  last datagram, so one QUIC stream is a single row rather than thousands.
- Datagrams from a socket that has already closed — short-lived DNS lookups, mostly — still
  appear, marked `Closed`. These are exactly what snapshot polling otherwise misses.
- Under a heavy stream NetWatch skips backlog rather than lag behind, so counts are a live
  sample, not an audit trail.

## What you see

Each connection row shows:

- **Process** and PID that owns the socket
- **Protocol** (TCP/UDP) and **direction** (Outbound / Inbound / Listen)
- **Remote endpoint** — target IP and port
- **Hostname (rDNS)** — reverse-DNS name of the peer, e.g. `cdn-185-199-110-133.github.com`.
  Shows `resolving…` until it lands, or `no PTR` when the address has no reverse record
  (very common for cloud IPs)
- **Location** — country code chip, country, city
- **Network** — owning organisation / ISP and ASN, plus `PROXY/VPN`, `HOSTING`, `MOBILE` badges
- **Threat** — heuristic level and 0-100 score with a colour meter
- **Age** — how long the connection has been open

Click any row to expand the full detail, including the exact reasoning behind its
threat score. Brand-new connections flash and are tagged `NEW`, and sort to the top.

Controls: free-text filter, protocol filter, threat filter, hide local / hide listeners,
refresh interval (1.5s–10s) and pause.

## How the threat score works

The score is a transparent, additive heuristic — every contribution is listed in the
row's expanded view:

| Signal | Effect |
|---|---|
| Private / loopback / link-local peer | `Local`, score 0 |
| Listening socket (no remote peer) | `Listening`, score 0 — unless it listens on a malware-associated port, then 25 |
| Public internet peer | base 10 |
| Anonymising proxy / VPN / Tor exit | +45 |
| Hosting / datacenter network | +18 |
| Reputable provider (Microsoft, Google, Cloudflare, Akamai, Apple, …; whole-word match on the org / ISP / AS name) | −22 |
| Elevated-reputation region | +12 |
| Service port commonly abused by malware (4444, 31337, 6667, …) — the remote port for outbound connections, the local port for inbound and listening sockets | +25 |

Bands: `Low` <25, `Medium` 25–49, `High` 50–74, `Critical` 75+.

**This is a heuristic risk indicator, not a verdict.** A high score means "worth a look",
not "malicious" — plenty of legitimate software talks to datacenter IPs, and real malware
often hides behind reputable CDNs. Use it to prioritise, then investigate.

## Performance: nothing blocks a poll

Both enrichments (GeoIP and reverse DNS) are slow network operations, so **neither runs on the
request path**. Each poll returns whatever is already cached and fires the missing lookups in the
background; results appear a poll or two later. A row shows `resolving…` in the meantime.

That design matters more than it sounds. Three measured traps, all from blocking calls that
hide inside native code where PowerShell can't see them:

- Doing the GeoIP batch synchronously made polls spike to **3.4 s**.
- Reverse DNS is worse than it looks: on .NET Framework `Dns.GetHostEntryAsync` is *not* true
  async I/O — it burns a ThreadPool thread per lookup. Firing ~30 at once against the default
  10-thread minimum starved the pool, and because `Get-NetTCPConnection` is a CIM cmdlet that
  needs pool threads for its callbacks, **reading the connection table itself stalled to 3.4 s**.
  Fixed by raising the pool minimum and capping lookups in flight (16).
- `HttpListener.GetContext()` blocks natively until a request arrives, and **PowerShell cannot
  deliver a Ctrl+C while it's parked there**. The symptom was maddening: the script stopped
  fine while the dashboard was polling, then hung once the tab was closed. Measured with a
  pipeline-stop, blocking `GetContext()` sat in `Stopping` indefinitely; waiting on
  `GetContextAsync()` in 200 ms slices stops in ~140 ms, because control returns to PowerShell
  between slices.

Steady-state polls now run ~250-300 ms, and every response carries an `X-Timing:
build=..;json=..` header if you want to check for yourself.

## Limitations worth knowing

- **UDP is connectionless.** Windows exposes UDP *endpoints* (local bind + owning process)
  but no remote peer, so by default UDP rows have no target IP or country, and are hidden —
  toggle **hide listeners + UDP** to see them. Run elevated with `-UdpTrace` to resolve the
  peers via kernel eventing; those rows then behave like TCP rows and are no longer hidden.
- **Snapshot polling**, not kernel eventing. Connections shorter-lived than the refresh
  interval can be missed. Lower the interval to 1.5s to catch more.
- **Direction is inferred** by matching the local port against the listening-port set.
- **Windows only.** The backend reads the socket table via `Get-NetTCPConnection` /
  `Get-NetUDPEndpoint` and serves over .NET `HttpListener`, so it won't run on Linux or
  macOS even under `pwsh`.
- If those cmdlets are unavailable (they ship in the `NetTCPIP` module, absent from some
  stripped Server Core images), NetWatch falls back to parsing `netstat -ano` and says so
  once in the console. The fallback is faithful on every connection state, but netstat
  exposes no socket creation time — so **Age** shows `—` — and it omits TCP sockets in the
  `Bound` state.

## Privacy

Unless you pass `-NoGeo`, the **remote public IP addresses** your machine is
connected to are sent to `ip-api.com` (free tier, batched, cached per IP) to resolve
country, network and proxy/hosting flags. Private, loopback, link-local, CGNAT (100.64/10),
multicast and IPv4-mapped IPv6 addresses are never sent, and nothing else about your
machine is transmitted.

**Local access is limited to your account.** The dashboard listens on `localhost`, which
keeps other machines out, but not other users or services logged on to the same PC. So the
listener requires Windows integrated authentication and only answers the account that
started NetWatch; everyone else gets `403`. Edge and Chrome sign in to localhost silently.
Firefox shows a credential prompt once per session — enter your Windows login, or start
with `-NoAuth` if you are the only user on the machine.

**The free endpoint is plain HTTP.** Anyone on the network path (your ISP, a hotel Wi-Fi
operator) can read that list of IPs and could tamper with the geo answers, which would skew
the threat score. The dashboard escapes everything it renders, so tampering cannot inject
into the page. If that matters to you, pass an ip-api Pro key with `-GeoKey` and lookups
move to `pro.ip-api.com` over HTTPS, or run with `-NoGeo` for a fully offline monitor —
you still get processes, ports, direction and port-based threat signals.

## Files

| File | Purpose |
|---|---|
| `netwatch.ps1` | PowerShell backend + HTTP server |
| `dashboard.html` | The dashboard UI (vanilla JS/CSS, no external assets) |
| `Start-NetWatch.cmd` | Double-click launcher |

The dashboard is backend-agnostic — it just consumes `GET /api/connections`.
Keep `dashboard.html` in the same folder as `netwatch.ps1`.

## License

[MIT](LICENSE) © 2026 Adam Woodland
