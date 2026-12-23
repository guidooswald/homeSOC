# HomeSOC Step-by-Step Security Detection Guide

This practical walkthrough shows how to use **HomeSOC** to audit your home network and Windows PC, establish a trustworthy baseline, spot real threats, and separate true attacks from benign quirks (like randomized phone MACs or local VPN tunnels).

---

## Quick Navigation
1. [Step 1 — Initial Setup & Clean Baseline (`01: LAN_HOSTS`)](#step-1--initial-setup--clean-baseline-01-lan_hosts)
2. [Step 2 — Detecting Rogue Devices & Drift (`01: LAN_HOSTS`)](#step-2--detecting-rogue-devices--drift-01-lan_hosts)
3. [Step 3 — Catching Live LAN & Router Attacks (`04: WATCHDOG`)](#step-3--catching-live-lan--router-attacks-04-watchdog)
4. [Step 4 — Inspecting Suspicious Processes & Sockets (`02: LOCAL_PROCS`)](#step-4--inspecting-suspicious-processes--sockets-02-local_procs)
5. [Step 5 — Auditing Your Wi-Fi Environment (`03: WIFI`)](#step-5--auditing-your-wi-fi-environment-03-wifi)
6. [Step 6 — Incident Response Checklist](#step-6--incident-response-checklist)

---

## Step 1 — Initial Setup & Clean Baseline (`01: LAN_HOSTS`)

1. **Pick your primary LAN adapter:**
   - Open **`01: LAN_HOSTS`**. Leave virtual adapters hidden (`SHOW VIRTUAL` off) unless you specifically want to inspect Hyper-V, WSL, or VPN subnets.
   - Select your active Ethernet or Wi-Fi adapter in `--iface`. HomeSOC automatically fills your subnet CIDR (for example `192.168.1.0/24`).
2. **Run a baseline scan:**
   - Choose **`Standard`** profile (scans 100+ common TCP ports and grabs HTTP/TLS/UPnP/NetBIOS/mDNS banners) and click **`[EXEC_SCAN]`**.
3. **Classify every host you recognize:**
   - Select each device in `HOST_MATRIX` and use `NODE_INSPECTOR` on the right to set a **custom name** (e.g., `"Main Router"`, `"Living Room TV"`, `"Work Laptop"`) and **trust status**:
     - **`SAFE`** — confirmed device you own or authorize.
     - **`UNKNOWN`** — not yet verified.
     - **`SUSPICIOUS`** — needs investigation (unexpected ports or unknown identity).
     - **`UNTRUSTED`** — confirmed unauthorized device.
   - **Tip on phones & tablets (`LAA_MAC`, hotkey `8`):** Modern iOS, Android, and Windows devices randomize their Wi-Fi MAC address (the second hex digit is `2`, `6`, `A`, or `E`). They often show `Unknown vendor` — check `DHCP_Host` (e.g., `iPhone`, `Pixel`, `Galaxy`) and mDNS hints before flagging them.
4. **Save your golden baseline:**
   - Once you recognize all devices and ports, click **`[=] SET_BASELINE`** (top bar or left rail).
   - This writes a unified snapshot (`baseline.json`) covering both your **LAN hosts/ports/TLS certs** and your **Watchdog expectations** (gateway MAC, DNS servers, DHCP server, Windows `hosts` SHA-256, and router UPnP port forwards).

---

## Step 2 — Detecting Rogue Devices & Drift (`01: LAN_HOSTS`)

Run a fresh scan periodically (or whenever something feels off) and inspect:

1. **Click `DRIFT:` in the telemetry bar** (or press **`9`** for the `DRIFT` filter):
   - **`new_device`** — a brand-new host joined your LAN since the baseline.
   - **`missing_device`** — a previously trusted host (e.g., NAS, router, camera) disappeared.
   - **`gateway_mac_changed` / `ip_mac_conflict`** — **high-priority** indicator of ARP spoofing or a replaced router.
   - **`new_ports`** — a device suddenly opened new TCP ports. Pay special attention to:
     - `21` (FTP), `22` (SSH), `23` (Telnet), `135/139/445` (SMB/RPC), `554` (RTSP camera), `1883` (unencrypted MQTT), `2375` (unauthenticated Docker API), `3389` (RDP), `5555` (Android ADB), `5900` (VNC), `6379` (Redis).
   - **`tls_cert_changed`** — a router, NAS, or admin panel changed its TLS certificate unexpectedly (normal on renewal, suspicious otherwise).
2. **Investigate unfamiliar hosts deeply:**
   - Select the host and click **`DEEP INVESTIGATION`** inside `NODE_INSPECTOR`. This probes SNMPv2c, SMB2, WS-Discovery/ONVIF, deep HTTP headers/titles, and optional 24-bit OUI vendor lookup (never sends your full MAC).
3. **Update the baseline only after confirming changes are legitimate.**

---

## Step 3 — Catching Live LAN & Router Attacks (`04: WATCHDOG`)

Press **`g`** (or click **`[04: WATCHDOG]`**) to monitor your LAN and router continuously without running full subnet scans. Notice the live badge right on the tab (`OK`, `WARN:<n>`, or pulsing `ALERT:<n>`) visible from every view.

### 3.1 Review the Live Alert Feed
- Each alert includes:
  - **Severity & category** (`HIGH` / `WARNING` / `INFO` across `ARP`, `UPNP`, `DNS`, `DHCP`).
  - **Host context chips** (`HOST`, `DHCP_HOST`, `CAT`, `TRUST`, `LAA / RANDOMIZED`) automatically pulled from your host list and live DHCP cache.
  - **`POSSIBLE EXPLANATIONS`** explaining both malicious and benign causes.
- Actions:
  - **`[ACK]`** — marks the alert reviewed (keeps it in `ALL` history).
  - **`[IGNORE]`** — adds a persistent allowlist rule so a known benign quirk stops alerting or firing Windows toasts (restore anytime via `[+] IGNORE RULES`).
  - **`[TOAST: ON/OFF]`** — toggles native Windows 11 toast notifications for `HIGH`-severity alerts (5-minute cooldown per alert type).

### 3.2 ARP / Gateway Guard (every 5s, zero packets)
- **Red `ALERT` (`Gateway MAC changed`):**
  - High risk of an ARP spoofing / man-in-the-middle (MITM) attack impersonating your router. Confirm whether your router was replaced/rebooted or you joined a different network; if not, proceed to [Step 6](#step-6--incident-response-checklist).
- **`WARNING` (`Duplicate MAC claims 2+ IPs`):**
  - Open **`[+] SHOW ARP CACHE`** to inspect the `HOST / DHCP_HOST`, `LAA` tag, and ARP `STATE` (`REACHABLE` vs `STALE`).
  - **Common benign case (cross-subnet + `LAA`):** A phone/tablet running an on-device VPN or local ad-blocker (such as **AdGuard for Android**, WireGuard, or Tailscale) or roaming between networks can expose a secondary `172.16–172.31.x.x` IP alongside its `192.168.x.x` Wi-Fi IP under the same randomized MAC. Regular 4G/5G cellular data does not appear in Wi-Fi ARP.
  - **Action:** If it matches a device marked `SAFE` in your host list, click `[IGNORE]`. If it is unknown or claims the **gateway IP**, treat it as a real attack.

### 3.3 Router UPnP IGD Port Forwards (every 60s, RFC1918 LAN-only)
- Lists every inbound port forward opened automatically on your router (protocol, external port, internal LAN target + hostname, description, lease duration).
- **`OFF` / no router responded** means UPnP is disabled on your router — that is the safest posture.
- If you see a **`NEW`** or **`RISK`** mapping (RDP, SMB, SSH, Telnet, DB, Docker, ADB, VNC, or permanent `lease=0`) that you do not recognize:
  1. Click **`[DELETE]`** → **`CONFIRM`** to remove it immediately from the router.
  2. Inspect the target LAN device shown in parentheses.

### 3.4 DNS & `hosts` File Guard (every 5s local + click-only `[VERIFY DNS]`)
- **Automatic local checks:** Flags DNS server changes (suppressing false alarms when a VPN tunnel adapter is active) and monitors `%SystemRoot%\System32\drivers\etc\hosts` SHA-256 and entries.
- Click **`[+] SHOW HOSTS`** whenever `hosts` is flagged as `MODIFIED` or `SUSPICIOUS` (e.g., redirecting `microsoft.com`, `google.com`, `login.live.com`, or mapping domains to non-loopback IPs).
- Click **`[VERIFY DNS]`** *(click-only — never runs in the background)* to compare fixed-IP canary domains (`one.one.one.one`, `dns.quad9.net`, `example.com`) against Cloudflare/Quad9 DoH and test for NXDOMAIN hijacking.

### 3.5 Rogue DHCP Server Guard
- Watches your adapter's `Dhcpv4Server` AND passively extracts DHCP **Option 54 (Server Identifier)** from LAN broadcasts on UDP/67.
- Click **`[PROBE DHCP]`** to broadcast a synthetic `DHCPDISCOVER` and see every DHCP server answering on your LAN (if Windows' DHCP Client service holds UDP/68, HomeSOC falls back gracefully and keeps passive monitoring active).
- Any unexpected DHCP server IP is usually a second router/extender/Pi-hole/NAS with DHCP accidentally enabled — or a rogue DHCP attack redirecting your traffic.

---

## Step 4 — Inspecting Suspicious Processes & Sockets (`02: LOCAL_PROCS`)

Press **`p`** (or click **`[02: LOCAL_PROCS]`**) to inspect what is talking on your Windows PC itself.

> **Tip:** Run HomeSOC as **Administrator** (or add your user to Windows' *Performance Log Users* group) to unlock live per-process ETW byte counters. Socket lists and offline signature verification work even without elevation.

1. **Focus on external & risky activity:**
   - Press **`l`** to cycle scope to **`NO_LAN`** (hides loopback and local subnet traffic so only internet connections remain).
   - Press **`5`** to filter **`RISKY`**, or sort by **`RISK`**.
2. **Inspect flagged processes in `PROC_INSPECTOR`:**
   - Check the **offline Authenticode / Windows Security Catalog** status (`Verified`, `Unverified`, `Suspicious`, `Malicious`, `System`).
   - Watch for **Living-off-the-Land (LotL)** binaries (`powershell.exe`, `cmd.exe`, `rundll32.exe`, `mshta.exe`, `certutil.exe`) making external connections, **system binary masquerading** (e.g., `svchost.exe` outside `C:\Windows\System32`), or executables running from `%TEMP%`, `Downloads`, or `Users\Public`.
   - For shared **`svchost.exe`** processes, check the **`HOSTED SERVICES`** chips (`SVC:<count>`) to see which Windows services own that process.
   - **`PID 4` (`System`)** maps to `ntoskrnl.exe` — its sockets belong to kernel drivers such as SMB (`srv2.sys`) or HTTP (`http.sys`).
3. **Check a suspicious executable's SHA-256 hash (click-only):**
   - Click **`[CHECK HASH ONLINE]`** — HomeSOC computes the SHA-256 digest locally and queries **only the hash** (the file is never uploaded) against **Team Cymru MHR** and **CIRCL Hashlookup** (free, no key needed), plus optional free API keys you add in **`[API KEYS]`** for **VirusTotal v3** and **MalwareBazaar**.
   - Or click **`[VT WEB]`** to open the hash page directly on VirusTotal in your browser with no API key required.
4. **Review 30-minute socket history:**
   - Use the sockets table search (`grep`) and sort by **`TRAFFIC`** or **`LAST SEEN`** to catch short-lived callbacks that already closed.
   - Click any external IP or HTTP/HTTPS port to open the **Browser Picker** (supports Incognito/Private mode or copying the URL).

---

## Step 5 — Auditing Your Wi-Fi Environment (`03: WIFI`)

Press **`w`** (or click **`[03: WIFI]`**) to inspect nearby wireless networks across **2.4 GHz**, **5 GHz**, and **6 GHz**:

1. Click **`[↻ SCAN NOW]`** to force an active beacon probe (unseen stations are retained for 60s during continuous scanning).
2. Check your own SSID's **BSSID** list — confirm every AP broadcasting your network name belongs to your router/mesh nodes (no unknown extra BSSID cloning your SSID).
3. Verify strong security (**WPA3** or **WPA2-AES** with **PMF** enabled, **WPS disabled**).
4. Review overlap warnings and **DFS radar channel** markers, and follow the recommended clear channel to cut interference.

---

## Step 6 — Incident Response Checklist

If HomeSOC uncovers a genuine issue:

1. **Unknown LAN device:** Log into your router admin page, check DHCP leases/traffic, block its MAC or move untrusted IoT devices onto a **Guest / IoT VLAN**, and rotate your Wi-Fi password if it shouldn't be there.
2. **Unauthorized UPnP port forward:** Delete it directly in `04: WATCHDOG` (`[DELETE]` → `CONFIRM`), then disable UPnP in your router settings.
3. **Confirmed ARP spoof / Rogue DHCP / DNS hijack:**
   - Disconnect the affected machine from untrusted Wi-Fi or unplug the rogue device.
   - Verify router DNS/DHCP settings and check for updated firmware.
   - Enable encrypted DNS (**DNS-over-HTTPS**) in Windows 11 Network Settings.
4. **Suspicious or Malicious local process:**
   - Do **not** blindly delete system files; confirm the exact path and hash on VirusTotal (`[VT WEB]`).
   - Disconnect the PC from the network if active exfiltration is suspected.
   - Run a full **Microsoft Defender Offline scan** (`Windows Security → Virus & threat protection → Scan options`).
5. **Save evidence:** Use **`[+] EXPORT_JSON`** in `01: LAN_HOSTS` to archive your device inventory and scan snapshot before resetting your baseline.

---

## Keyboard Shortcuts Reference

| Key | Scope | Action |
| --- | --- | --- |
| `p` | Global | Toggle `02: LOCAL_PROCS` |
| `w` | Global | Toggle `03: WIFI` |
| `g` | Global | Toggle `04: WATCHDOG` |
| `t` | Global | Toggle bottom `LIVE_TRAFFIC` / `HOST_CPU` dock |
| `/` | `LAN_HOSTS` / `LOCAL_PROCS` | Focus search (`grep`) |
| `1`–`9` | `LAN_HOSTS` | Filter hosts (`ALL` / `UNKNOWN` / `SAFE` / `FLAGGED` / `PORTS>0` / `ALERTS` / `MOBILE` / `LAA_MAC` / `DRIFT`) |
| `1`–`5` | `LOCAL_PROCS` | Filter processes (`ALL` / `IO>0` / `ESTAB` / `LISTEN` / `RISKY`) |
| `l` | `LOCAL_PROCS` | Cycle scope (`ALL_IP` → `NO_LOC` → `NO_LAN`) |
| `r` | `LAN_HOSTS` / `LOCAL_PROCS` | Reload saved inventory / refresh processes |
| `Esc` | Global | Clear search / close modal / blur input |
