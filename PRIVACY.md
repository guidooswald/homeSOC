# Privacy Policy — HomeSOC

**Last updated:** 2026-12-18  
**Publisher:** guidooswald  
**Repository:** https://github.com/guidooswald/homeSOC

HomeSOC is a local Windows 11 network security and diagnostics utility. It does **not** require an account, does **not** run ads, and does **not** transmit analytics, telemetry, or inventory data to the developer.

## 1. Data Processed Locally on Your Device

To provide its core features, HomeSOC reads and processes the following information strictly on your local computer:

- **LAN & Network Discovery Data:** IP addresses, MAC addresses, OUI vendor names, hostnames, open ports, and service banners discovered on the local subnet you choose to scan.
- **Process, Socket & Executable Trust Telemetry:** Local Windows process names, executable paths (including `SYSTEM`/protected image paths resolved via `SystemProcessIdInformation` and active Windows Service names hosted inside `svchost.exe`), PIDs/parent PIDs, active/recent TCP/UDP sockets, per-process byte counters (via Windows ETW and IP Helper APIs), offline Authenticode/Windows Security Catalog digital signature verification (`WinVerifyTrust` with offline-only cache/no-revocation flags), and local path/heuristic risk scoring.
- **Wi-Fi Spectrum Data:** Visible nearby SSIDs, BSSIDs, channels, signal levels, and adapter status (via Windows WLAN APIs).
- **Real-Time LAN & Router Watchdog Telemetry:** Local Windows kernel ARP neighbor entries (`GetIpNetTable2`, every 5s, zero packets sent), physical adapter DNS/DHCP/gateway configuration (`GetAdaptersAddresses`), Windows `hosts` file SHA-256 and entries, passive DHCP Option 54 broadcasts (UDP/67), and RFC1918 LAN-only router UPnP IGD port-mapping tables (every 60s).
- **User Inventory Metadata:** Custom device names, categories, trust labels, notes, UI theme/layout preferences, watchdog ignore rules/notification preference, and any optional third-party API keys you save.

## 2. Where Data Is Stored

All persistent data (device inventory, last scan snapshot, LAN & watchdog baseline snapshot in `baseline.json`, watchdog alert history/ignore rules/toast preference in `watchdog_alerts.json` capped at 200 events, DHCP fingerprint cache, UI theme preference, and optional VirusTotal/MalwareBazaar API keys in `threat_intel_keys.json`) is stored **locally** in your Windows user profile directory:

```
%APPDATA%\com.guidooswald.homesoc\
```

You can export your inventory as JSON at any time using the built-in export dialog, and you can delete all stored data by removing that folder (or clear saved API keys inside `PROC_INSPECTOR -> [API KEYS]`).

## 3. Optional Outbound Network Requests

HomeSOC runs locally and does not phone home. **No executable file is ever uploaded, and zero process hash requests happen automatically.** Outbound internet requests occur **only** when you explicitly click/trigger optional features:

- **DNS Hijack Verification (Click-Triggered Only):** Only when you click **`[VERIFY DNS]`** in `04: WATCHDOG` does HomeSOC query public DNS-over-HTTPS JSON APIs (`cloudflare-dns.com`, with fallback to `dns.quad9.net:5053`) for fixed canary domains (`one.one.one.one`, `dns.quad9.net`, `example.com`) and a randomized nonexistent hostname to compare against your local resolver. This check never runs automatically in the background.
- **Process SHA-256 Hash Check (Click-Triggered Only):** Only when you click **`[CHECK HASH ONLINE]`** in `PROC_INSPECTOR` does HomeSOC compute the executable's local SHA-256 hash and query **only the 64-character SHA-256 hex digest**:
  - `hash.cymru.com` — receives the split SHA-256 digest via DNS TXT lookup (Team Cymru Malware Hash Registry).
  - `hashlookup.circl.lu` — receives only the SHA-256 digest via HTTPS GET (CIRCL Hashlookup / NSRL).
  - `www.virustotal.com` — **only if you configure your own VirusTotal API v3 key**, receives only the SHA-256 digest (file is never uploaded).
  - `mb-api.abuse.ch` — **only if you configure your own MalwareBazaar Auth-Key**, receives only the SHA-256 digest.
- **Deep Investigation:** When you run a Deep Investigation on a LAN device, HomeSOC may query third-party public services to help identify the device:
  - `api.maclookup.app` — receives **only the 24-bit OUI vendor prefix** (first 6 hex characters), never the full 48-bit MAC address.
  - `api.duckduckgo.com`, `en.wikipedia.org`, and `www.wikidata.org` — receive public device/model search terms derived from vendor or banner strings.
- **External IP / Link Lookup:** When you click a port, IP, or link and choose a browser in the Browser Picker dialog, HomeSOC opens that URL in the browser you selected.

## 4. Third-Party Sharing

HomeSOC does not sell, rent, or share personal information with third parties. Aside from the optional user-initiated lookups listed in Section 3, no data leaves your machine.

## 5. Contact

If you have questions or privacy concerns regarding HomeSOC, please open an issue at:  
https://github.com/guidooswald/homeSOC/issues
