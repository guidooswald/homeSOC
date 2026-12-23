<div align="center">

<img src="public/homesoc-icon.svg" alt="HomeSOC Logo" width="84" height="84" />

# HomeSOC

**Home Network Security Operations Center for Windows 11**

A fast, native desktop utility for LAN host discovery, real-time ARP/UPnP/DNS/DHCP watchdogs, live per-process ETW & socket monitoring, and 2.4 / 5 / 6 GHz Wi-Fi spectrum analysis — presented in a crisp, keyboard-friendly interface with Dark and Bright themes.

**[📖 Step-by-Step Security Detection Guide (GUIDE.md)](GUIDE.md)**

[![Version](https://img.shields.io/badge/version-0.2.0-d99b43)](#installation--building)
[![Platform](https://img.shields.io/badge/platform-Windows%2011%20x64-1e1b17)](#requirements)
[![Tauri](https://img.shields.io/badge/Tauri-v2-24C8DB)](https://tauri.app)
[![Rust](https://img.shields.io/badge/Rust-2021-orange)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-7cb369)](LICENSE)
[![Microsoft Store](https://img.shields.io/badge/Microsoft%20Store-9NFLDWLSMKF4-0078D4)](https://apps.microsoft.com/detail/9NFLDWLSMKF4)

</div>

---

## Screenshots

> *Sensitive network identifiers (IPs, MAC addresses, device names, hostnames, user paths, SSIDs, and BSSIDs) are blurred in the screenshots below.*

| LAN Host Discovery & Trust Matrix | Live Per-Process ETW Traffic & Sockets |
| :---: | :---: |
| ![LAN Host Discovery](store/assets/screenshot-1-lan.png) | ![Local Process Traffic](store/assets/screenshot-2-procs.png) |
| **Wi-Fi Spectrum Analyzer (2.4 / 5 / 6 GHz)** | **Real-Time Watchdog (ARP / UPnP / DNS / DHCP)** |
| ![Wi-Fi Spectrum Analyzer](store/assets/screenshot-3-wifi.png) | ![Real-Time Watchdog](store/assets/screenshot-4-watchdog.png) |

---

## Key Features

### `01: LAN_HOSTS` — Network Discovery & Trust Tracking
- **Multi-protocol subnet discovery:** Combines ARP (`SendARP`), ICMP ping (`IcmpSendEcho`), NetBIOS (`NBSTAT`), mDNS, SSDP/UPnP description parsing, and passive DHCP fingerprinting.
- **Port scanning & TLS inspection:** `quick` (52 ports), `standard` (100+ ports), and custom port ranges with HTTP banner/title capture and X.509 certificate metadata inspection.
- **Trust & inventory management:** Classify hosts as `Safe`, `Unknown`, `Suspicious`, or `Untrusted`, edit custom names/categories/notes, and persist everything locally in `%APPDATA%\com.guidooswald.homesoc\`.
- **Baseline Drift Check:** Snapshot a clean LAN baseline (`baseline.json`, or automatically compare against the previous scan) to flag newly joined devices, missing trusted hosts, gateway/IP MAC takeovers, newly opened ports, TLS certificate changes, and hostname/vendor drift — filterable via `DRIFT` (`9`) or the inline Drift drawer.
- **Deep Device Investigation:** On-demand probing (HTTP/TLS, SNMPv2c, SMB2, WS-Discovery) plus privacy-conscious **24-bit OUI prefix** vendor lookup (`api.maclookup.app`) and public reference enrichment.
- **Backup & Restore:** Export and import device inventory and scan snapshots as JSON using the native Windows **Save As** dialog.

### `02: LOCAL_PROCS` — Real-Time Per-Process Traffic, Sockets & Security Checks
- **Live ETW byte attribution:** Captures per-process Rx/Tx rates via `Microsoft-Windows-Winsock-AFD` ETW (gracefully falls back to socket-only enumeration if not elevated or in `Performance Log Users`).
- **Offline process security & risk rating:** Evaluates every tracked process strictly locally with zero automatic network requests using Windows Authenticode and Windows Security Catalog verification (`WinVerifyTrust` with offline-only cache/no-revocation flags), including `SYSTEM` / service / Protected Processes (PPL) resolved via `NtQuerySystemInformation(SystemProcessIdInformation)` and `PID 4` (`ntoskrnl.exe`), plus read-only Service Control Manager mapping showing which Windows services run inside shared `svchost.exe` hosts, parent-process lineage checks, Living-off-the-Land (LotL) + external I/O detection, drop-path heuristics (`%TEMP%`, `Downloads`, `AppData`), and system binary masquerading checks (`Verified`, `Unverified`, `Suspicious`, `Malicious`, `System`). Search services via `grep`, filter anytime with the **`RISKY`** filter (`5`), or sort by risk score.
- **Click-only SHA-256 hash verification:** Clicking **`[CHECK HASH ONLINE]`** in `PROC_INSPECTOR` computes a local SHA-256 digest and queries **only the hash** (never uploading the executable) against **Team Cymru MHR** (DNS TXT) and **CIRCL Hashlookup** (`hashlookup.circl.lu`, honoring `KnownMalicious` first), plus optional user-supplied free keys for **VirusTotal API v3** (4 req/min rate limit) and **MalwareBazaar (abuse.ch)**.
- **Smooth, epoch-aligned history graphs:** Fixed time-bucket downsampling (`1m`, `5m`, `15m`, `30m`, `1h`) keeps historical curves stable without morphing as they scroll into the past.
- **Per-socket tracking with 30-minute retention:** Tracks accumulated `rx_bytes` and `tx_bytes` per socket (separated by locality), retains closed sockets for 30 minutes with a `LAST SEEN` column, and includes live search (`grep`) and sortable columns (`PROTO`, `STATE`, `LOCAL`, `REMOTE`, `TRAFFIC`, `LAST SEEN`).
- **Scope filtering:** Toggle between `ALL_IP`, `NO_LOC` (exclude loopback/local NIC), and `NO_LAN` (external internet only).

### `03: WIFI` — Spectrum Analyzer
- **Tri-band visibility:** Renders overlapping channel curves across **2.4 GHz**, **5 GHz** (including DFS radar channel markers), and **6 GHz** bands via Win32 WLAN APIs (`WlanScan`, `WlanGetNetworkBssList`).
- **Channel scoring & recommendations:** Identifies overlap warnings and recommends optimal clear channels.
- **Station retention:** Keeps unseen stations visible for 60 seconds during continuous scanning so intermittent beacons do not flicker.

### `04: WATCHDOG` — Real-Time LAN & Router Watchdogs
- **ARP / Gateway Spoofing Guard (every 5s, zero packets):** Reads Windows' kernel ARP neighbor cache (`GetIpNetTable2`) to detect gateway MAC takeovers and single MACs claiming multiple LAN IPv4 addresses.
- **Host Metadata & Likely-Cause Explanations:** Automatically enriches alerts and ARP cache entries with `HOST`, `DHCP_HOST`, category, trust status, and `LAA / RANDOMIZED` tags from your host list and live DHCP cache, and displays tailored `POSSIBLE EXPLANATIONS` (e.g., distinguishing cross-subnet mobile VPN/AdGuard tunnels from real ARP spoofing).
- **Router UPnP IGD Port-Forwarding Audit & Kill Switch (every 60s, RFC1918 LAN-only):** Queries your router's `InternetGatewayDevice` (`WANIPConnection`/`WANPPPConnection`) to list active port forwards with matched target hostnames, flag new-vs-baseline or sensitive ports (RDP, SMB, SSH, Telnet, DBs, Docker, ADB, VNC), and remove suspicious rules via a confirmed **`[DELETE]`** button.
- **DNS & `hosts` File Guard (every 5s local + click-only `[VERIFY DNS]`):** Watches physical adapter DNS servers (VPN-aware) and Windows' `hosts` file SHA-256/entries locally; clicking **`[VERIFY DNS]`** compares fixed-IP canary domains against Cloudflare/Quad9 DoH and tests for NXDOMAIN hijacking.
- **Rogue DHCP Server Guard (passive always-on + click-only `[PROBE DHCP]`):** Tracks adapter `Dhcpv4Server` changes and DHCP Option 54 (Server Identifier) broadcasts on UDP/67, with an on-demand `DHCPDISCOVER` probe (graceful fallback if Windows holds UDP/68).
- **Persistent Alerts, Ignore Rules & Windows Toasts:** Stores the last 200 alerts and allowlist rules locally in `%APPDATA%\com.guidooswald.homesoc\watchdog_alerts.json`, anchors expectations to `baseline.json` (or auto-learns on launch), and triggers native Windows toast notifications for `high`-severity alerts (with a `[TOAST: ON/OFF]` toggle and 5-minute cooldown).

### Desktop Ergonomics & Integration
- **System telemetry dock:** Resizable split dock with **2/3 `LIVE_TRAFFIC`** and **1/3 `HOST_CPU`** (1 Hz Win32 `GetSystemTimes`).
- **Browser Picker Modal:** Clicking any HTTP/HTTPS port, external IP, or reference URL opens a picker listing installed browsers, an **Incognito / Private** toggle, and a **Copy URL** button.
- **Dark & Bright themes:** Persisted theme toggle that also themes the native Windows 11 title bar and window borders via Win32 `DwmSetWindowAttribute`.
- **Microsoft Store Feedback:** One-click **`[★ RATE]`** button in the top bar opening the Microsoft Store review page (`ms-windows-store://review/?ProductId=9NFLDWLSMKF4`).
- **Build traceability:** Displays the version, git commit count build number, and short SHA directly in the Windows title bar, browser tab title, and header badge.

---

## Architecture

```mermaid
flowchart LR
    UI["React + TypeScript UI (Vite)"] -->|Tauri IPC| CORE["Rust Core (homesoc_lib)"]
    UI -.->|Web Mode HTTP/SSE| SRV["homesoc-server (Axum, 127.0.0.1:1421)"]
    SRV --> CORE
    CORE --> SCAN["LAN Scanner<br/>(ARP, ICMP, Ports, mDNS, SSDP, NetBIOS)"]
    CORE --> ETW["Process Traffic & Sockets<br/>(ETW AFD + IP Helper)"]
    CORE --> WIFI["Wi-Fi Analyzer<br/>(Win32 WLAN API)"]
    CORE --> WD["Watchdog Engine<br/>(ARP, UPnP IGD, DNS/hosts, DHCP)"]
    CORE --> SYS["System Telemetry<br/>(GetIfTable2 + GetSystemTimes)"]
    CORE --> STORE["Local Inventory Store<br/>(%APPDATA%\\com.guidooswald.homesoc)"]
```

---

## Keyboard Shortcuts

| Key | View | Action |
| --- | --- | --- |
| `p` | Global | Toggle `02: LOCAL_PROCS` |
| `w` | Global | Toggle `03: WIFI` |
| `g` | Global | Toggle `04: WATCHDOG` |
| `t` | Global | Toggle bottom telemetry dock |
| `/` | `LAN_HOSTS` / `LOCAL_PROCS` | Focus search (`grep`) input |
| `↑` / `↓` | `LAN_HOSTS` | Navigate device list |
| `1`–`9` | `LAN_HOSTS` | Switch view filter (`ALL` / `UNKNOWN` / `SAFE` / `FLAGGED` / `PORTS>0` / `ALERTS` / `MOBILE` / `LAA_MAC` / `DRIFT`) |
| `Esc` | Global | Blur input / clear active search |
| `r` | `LOCAL_PROCS` | Refresh process snapshot |
| `l` | `LOCAL_PROCS` | Cycle scope filter (`ALL_IP` → `NO_LOC` → `NO_LAN`) |
| `1`–`5` | `LOCAL_PROCS` | Switch process filter (`ALL` / `IO>0` / `ESTAB` / `LISTEN` / `RISKY`) |

---

## Security & Privacy

HomeSOC runs locally on your machine with **no cloud account, no ads, and no developer telemetry**.

- **Security Audit:** See [SECURITY_REPORT.md](SECURITY_REPORT.md) for the full static security audit and applied remediations (strict RFC1918 SSDP SSRF & CRLF guards, Tauri WebView2 CSP, `Host`/`Origin` validation on the local Web Mode API, body/import size limits, `KNOWN_BROWSERS` registry allowlist, aligned Win32 FFI buffers, and atomic writes).
- **Privacy Policy:** See [PRIVACY.md](PRIVACY.md).

> **Note on ETW permissions:** Live per-process byte counters require running as Administrator or being a member of Windows' **Performance Log Users** group. Without that privilege, HomeSOC still displays active/recent TCP & UDP sockets, LAN discovery, host CPU, overall network traffic, and Wi-Fi spectrum data.

---

## Requirements

- **OS:** Windows 11 x64 (Windows 10 2004+ / build `19041+` supported)
- **For building from source:**
  - [Node.js](https://nodejs.org/) 20+
  - [Rust](https://www.rust-lang.org/tools/install) (stable, `msvc` toolchain)
  - Windows 10/11 SDK (for `makeappx.exe` when building MSIX)

---

## Installation & Building

### Microsoft Store
Available via the Microsoft Store (Store ID: `9NFLDWLSMKF4`):
- **Web:** https://apps.microsoft.com/detail/9NFLDWLSMKF4
- **Store App:** `ms-windows-store://pdp/?productid=9NFLDWLSMKF4`

### Run in Development / Web Mode
```powershell
npm install

# Web Mode (starts homesoc-server on 127.0.0.1:1421 + Vite on 127.0.0.1:1420)
npm run web

# Web Mode and auto-open in browser
npm run start
```

### Build Native Windows App (Tauri)
```powershell
npm run build        # Typecheck + Vite production bundle
npm run tauri build  # Produces homesoc.exe, .msi, and -setup.exe
```

### Build Microsoft Store MSIX Package
```powershell
# Generate Store listing artwork (store/assets/*.png)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\generate-store-assets.ps1

# Pack MSIX using Windows SDK makeappx.exe
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-msix.ps1
```

### Create Desktop Shortcut
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\create-desktop-shortcut.ps1
```

---

## Testing & Verification

```powershell
# Run Rust unit tests
cargo test --manifest-path src-tauri\Cargo.toml

# Check all Rust targets (native app + homesoc-server)
cargo check --manifest-path src-tauri\Cargo.toml --all-targets

# Type-check frontend
npx tsc --noEmit
```

---

## Project Structure

```text
homeSOC/
├── public/                 # App icons & CSP-safe theme-init.js
├── scripts/                # MSIX packager, Store asset generator, launchers
├── src/                    # React + TypeScript frontend
│   ├── api/                # Tauri IPC & Web Mode HTTP client
│   ├── components/         # LAN matrix, Process/Socket view, Wi-Fi spectrum, charts
│   ├── context/            # Browser Picker modal context
│   ├── types/              # Shared TypeScript interfaces
│   └── utils/              # IP scope classification & tooltips
├── src-tauri/              # Rust backend & Tauri v2 shell
│   ├── src/bin/            # Companion homesoc-server (Axum)
│   ├── src/scanner/        # ARP, ICMP, ports, mDNS, SSDP, NetBIOS, mobile ID
│   ├── src/baseline.rs     # LAN baseline snapshot & drift detection engine
│   ├── src/watchdog/       # ARP, UPnP IGD, DNS/hosts, DHCP watchdogs & toasts
│   ├── src/process_security.rs # Offline Authenticode/heuristics & click-only hash checks
│   ├── src/process_traffic.rs  # ETW AFD monitor, sockets, locality filtering
│   ├── src/wifi.rs         # Win32 WLAN spectrum & channel recommendations
│   ├── src/traffic.rs      # Interface throughput & CPU utilization
│   ├── src/investigator.rs # Deep device investigation
│   ├── src/browser.rs      # Installed browser discovery & validated launcher
│   └── src/store.rs        # Atomic local JSON inventory store
├── store/                  # Microsoft Store descriptions (EN/DE/ES/FR) & assets
├── GUIDE.md                # Step-by-step network & host threat detection guide
├── LICENSE                 # MIT License
├── PRIVACY.md              # Privacy policy
└── SECURITY_REPORT.md      # Security audit & remediation report
```

---

## License

HomeSOC is licensed under the [MIT License](LICENSE).
