# HomeSOC Security Vulnerability Report

- **Date:** 2026-12-14
- **Repository:** `homeSOC` (`v0.1.0`, build `63` / `f2141b9` at remediation)
- **Audit Baseline:** `f5e070b` (`master`) · **Last Updated:** `f2141b9` (remediations + strict CSP inline-script extraction)
- **Scope:** Full static source code and configuration audit across Rust backend (`src-tauri/`), Tauri desktop configuration (`src-tauri/tauri.conf.json`, `src-tauri/capabilities/default.json`), React/TypeScript frontend (`src/`), launcher scripts (`scripts/`), and dependency manifests (`package.json`, `src-tauri/Cargo.toml`).
- **Assessment Type:** Defensive source code security audit (no exploit payloads included).

---

## Executive Summary

HomeSOC has a solid baseline of defensive engineering—including strict `http://`/`https://` URL validation in the browser launcher and frontend, parameterized `Command::new().arg(...)` invocations (no shell concatenation), `0` npm audit vulnerabilities, and atomic temp-file writes in `InventoryStore`.

However, this deep scan identified **10 actionable findings** (3 **High**, 3 **Medium**, 4 **Low/Informational**) centered on three main risk areas:

1. **Web Mode API & SSDP Attack Surface:** The companion HTTP server (`homesoc-server.rs`) binds to `127.0.0.1:1421` without authentication, `Origin`/`Host` checks, or CSRF protection. Combined with a loopback/link-local SSRF and CRLF injection vulnerability in `ssdp.rs`, either a malicious webpage (via DNS rebinding) or a hostile LAN device responding to SSDP `M-SEARCH` can reach local API endpoints—including launching browsers via `/api/open-url` or mutating inventory.
2. **Desktop Hardening & Windows Process Execution:** Tauri's Content Security Policy (`csp`) is explicitly set to `null`, removing defense-in-depth against script injection in WebView2. Additionally, `browser.rs` accepts arbitrary executables registered under user-writable `HKCU\SOFTWARE\Clients\StartMenuInternet` and invokes `reg` / `explorer.exe` without absolute paths.
3. **Rust FFI Soundness & Resource Limits:** `enumerate_active_sockets()` casts `Vec<u8>` buffers to aligned Win32 table structs (`MIB_*TABLE_OWNER_PID`), creating potential undefined behavior from unaligned references. Several API endpoints and SSDP task loops also lack payload size or concurrency bounds.

### Findings Summary & Remediation Status

| ID | Severity | Title | Primary Location | CWE | Status |
| --- | --- | --- | --- | --- | --- |
| **HS-01** | **High** | Unauthenticated local HTTP API with no CSRF, `Origin`, or `Host` validation | [homesoc-server.rs](src-tauri/src/bin/homesoc-server.rs) | CWE-306, CWE-352, CWE-346 | **Mitigated** (`Host` & `Origin` middleware added; per-session bearer token deferred to avoid changing Web Mode UX) |
| **HS-02** | **High** | SSRF to loopback/link-local (`169.254.169.254`) and CRLF injection in SSDP UPnP fetcher | [ssdp.rs](src-tauri/src/scanner/ssdp.rs) | CWE-918, CWE-93, CWE-113 | **Fixed** (RFC1918-only allowlist, responder IP match, CRLF/whitespace rejection) |
| **HS-03** | **High** | Content Security Policy (CSP) disabled in Tauri WebView2 (`"csp": null`) | [tauri.conf.json](src-tauri/tauri.conf.json) | CWE-693, CWE-1021 | **Fixed** (Restrictive CSP enabled) |
| **HS-04** | **Medium** | Arbitrary executable discovery via `HKCU` registry & unqualified binary names in `browser.rs` | [browser.rs](src-tauri/src/browser.rs) | CWE-426, CWE-427 | **Fixed** (Registry allowlisted to `KNOWN_BROWSERS`, `SystemRoot` absolute paths, `rfind(".exe")`) |
| **HS-05** | **Medium** | Unaligned pointer casts in `enumerate_active_sockets()` (`Vec<u8>` → `MIB_*TABLE_OWNER_PID`) | [process_traffic.rs](src-tauri/src/process_traffic.rs) | CWE-119, CWE-758 | **Fixed** (8-byte-aligned `Vec<u64>` allocation) |
| **HS-06** | **Medium** | Missing request body size limits and unbounded import/storage growth | [homesoc-server.rs](src-tauri/src/bin/homesoc-server.rs), [store.rs](src-tauri/src/store.rs) | CWE-400, CWE-770 | **Fixed** (`DefaultBodyLimit` 5 MiB import / 256 KiB default, 10k record & field length caps) |
| **HS-07** | **Low** | Outbound disclosure of device MAC addresses and metadata during Deep Investigation | [investigator.rs](src-tauri/src/investigator.rs) | CWE-200, CWE-359 | **Fixed** (Truncated to 24-bit OUI prefix for `api.maclookup.app`) |
| **HS-08** | **Low** | Disabled TLS certificate verification in port scanner (`CertCaptureVerifier`) | [ports.rs](src-tauri/src/scanner/ports.rs) | CWE-295 | **Accepted by Design** (Required to inspect self-signed LAN appliance certs) |
| **HS-09** | **Low** | Raw pointer aliasing fragility in `handle_etw_event` & unbounded write in `save_json_file` | [process_traffic.rs](src-tauri/src/process_traffic.rs), [lib.rs](src-tauri/src/lib.rs) | CWE-758, CWE-400 | **Fixed** (Safe disjoint destructuring & 50 MiB export limit) |
| **HS-10** | **Low** | Non-atomic writes in `dhcp_sniffer.rs` & unbounded task spawning in `enrich_ssdp_hits` | [dhcp_sniffer.rs](src-tauri/src/dhcp_sniffer.rs), [ssdp.rs](src-tauri/src/scanner/ssdp.rs) | CWE-362, CWE-770 | **Fixed** (Atomic temp-file rename & semaphore cap of 16 / max 256 hits) |

---

## Detailed Findings

### HS-01 — Unauthenticated Local HTTP API Without CSRF, `Origin`, or `Host` Validation
- **Severity:** High
- **CWE:** CWE-306 (Missing Authentication for Critical Function), CWE-352 (Cross-Site Request Forgery), CWE-346 (Origin Validation Error)
- **Locations:**
  - `src-tauri/src/bin/homesoc-server.rs:358, 380–406`
  - `src-tauri/src/bin/homesoc-server.rs:237–245` (`/api/open-url`)
  - `src-tauri/src/bin/homesoc-server.rs:97–144` (`/api/scan`)
  - `src-tauri/src/bin/homesoc-server.rs:209–220` (`/api/inventory/import`)
  - `src-tauri/src/bin/homesoc-server.rs:310–327` (`/api/investigate`)

#### Description
In Web Mode, `homesoc-server` listens on `127.0.0.1:1421` and exposes all operational and mutating endpoints with no authentication token, no `Host` header validation, no `Origin` verification, and no CSRF defense.

#### Impact
- **DNS rebinding:** A malicious webpage visited by the user can rebind a domain it controls to `127.0.0.1` and make same-origin `fetch()` requests to `homesoc-server` on port `1421`, reading the full LAN inventory, active processes/sockets, and Wi-Fi scan results.
- **Unauthorized local actions:** Any local unprivileged process or cross-origin browser request can trigger network scans, launch deep investigations, overwrite device inventory metadata, or invoke `/api/open-url` to open arbitrary `http://`/`https://` URLs in any installed browser.

#### Remediation
1. Add Axum middleware that:
   - Strictly validates the `Host` header equals `127.0.0.1:<port>` or `localhost:<port>`.
   - Rejects requests carrying an `Origin` header not matching the expected UI origin (`http://127.0.0.1:1420` / `http://localhost:1420`).
   - Requires a cryptographically random per-session bearer token (e.g., passed via an `Authorization: Bearer <token>` or `X-HomeSOC-Token` header) generated at startup.
2. Avoid relying solely on loopback binding as a security boundary.

---

### HS-02 — SSRF to Loopback / Link-Local & CRLF Injection in SSDP UPnP XML Fetcher
- **Severity:** High
- **CWE:** CWE-918 (Server-Side Request Forgery), CWE-93 (CRLF Injection), CWE-113 (HTTP Request Splitting)
- **Locations:**
  - `src-tauri/src/scanner/ssdp.rs:52–67` (`parse_private_http_url`)
  - `src-tauri/src/scanner/ssdp.rs:117–128` (`fetch_upnp_xml`)

#### Description
1. **Overly permissive IP allowlist:** `parse_private_http_url` explicitly allows `ip.is_loopback()` (`127.0.0.0/8`) and `ip.is_link_local()` (`169.254.0.0/16`, which includes cloud instance metadata services such as `169.254.169.254`).
2. **Unsanitized request target (`path`):** The extracted `path` is interpolated directly into the raw HTTP/1.1 request string without stripping or rejecting `\r`, `\n`, control characters, or whitespace:
   ```rust
   let req = format!(
       "GET {path} HTTP/1.1\r\nHost: {ip}:{port}\r\nUser-Agent: HomeSOC/0.1\r\nConnection: close\r\n\r\n"
   );
   ```

#### Impact
A rogue or compromised device on the local network responding to HomeSOC's SSDP `M-SEARCH` multicast probe can supply a crafted `LOCATION` header pointing to `127.0.0.1:1421` (or another local service) and inject arbitrary HTTP headers or a secondary HTTP request into the TCP stream. Combined with **HS-01**, this enables a LAN device to interact with the unauthenticated local `homesoc-server` API directly.

#### Remediation
1. Reject `ip.is_loopback()`, `ip.is_unspecified()`, `ip.is_multicast()`, and `ip.is_link_local()` (specifically `169.254.169.254` or all of `169.254.0.0/16` unless specifically scoped to the active LAN subnet).
2. Prefer checking that the `LOCATION` IP matches the SSDP responder's source IP (`src.ip()`).
3. Strictly validate `path` starts with `/` and contains no control characters (`\r`, `\n`, `\0`) or whitespace; reject the URL otherwise.

---

### HS-03 — Tauri Content Security Policy (CSP) Disabled
- **Severity:** High
- **CWE:** CWE-693 (Protection Mechanism Failure), CWE-1021
- **Location:**
  - `src-tauri/tauri.conf.json:27–29`

#### Description
The native Tauri window configuration sets:
```json
"security": {
  "csp": null
}
```
Disabling CSP removes browser-enforced restrictions on script execution, inline scripts, external resource loading, and frame embedding inside WebView2.

#### Impact
If any future change introduces an XSS vector (for example, rendering untrusted LAN device banners, HTTP titles, mDNS hostnames, SSIDs, or imported JSON fields as HTML), an attacker could execute arbitrary JavaScript inside the privileged Tauri context and invoke any command registered in `invoke_handler`—including `save_json_file`, `open_url_in_browser`, `start_scan`, and `import_inventory`.

#### Remediation
Define a restrictive CSP in `src-tauri/tauri.conf.json`, for example:
```json
"security": {
  "csp": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ipc: http://ipc.localhost https://ipc.localhost; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
}
```
Verify both dark/bright themes and IPC calls continue working after enabling CSP.

---

### HS-04 — Registry-Based Arbitrary Executable Discovery & Unqualified Binary Invocation
- **Severity:** Medium
- **CWE:** CWE-426 (Untrusted Search Path), CWE-427 (Uncontrolled Search Path Element)
- **Locations:**
  - `src-tauri/src/browser.rs:185–261` (`discover_registry_browsers`)
  - `src-tauri/src/browser.rs:197–199` (`Command::new("reg")`)
  - `src-tauri/src/browser.rs:321–325` (`Command::new("explorer.exe")`)
  - `src-tauri/src/browser.rs:338–348` (`Command::new(&selected.exe_path)`)

#### Description
1. `discover_registry_browsers` reads `HKCU\SOFTWARE\Clients\StartMenuInternet` (writable by the current user without elevation) and accepts **any** `.exe` file found there (lines 244–259), even if it is not in `KNOWN_BROWSERS`.
2. `extract_exe_from_reg_value` uses `lower.find(".exe")`, which returns the first occurrence of `.exe` rather than the end of the executable token.
3. Both `reg` (line 197) and `explorer.exe` (line 321) are invoked via unqualified names resolved through `PATH`.

#### Impact
- If a malicious registry entry exists under `HKCU\SOFTWARE\Clients\StartMenuInternet`, HomeSOC presents it as a selectable browser and executes it when chosen (or via `/api/open-url` in Web Mode).
- Invoking `reg` and `explorer.exe` without absolute paths risks binary hijacking if a writable directory precedes `%SystemRoot%\System32` in `PATH`.

#### Remediation
1. Restrict discovered registry executables to paths matching an allowlist of known browser executable names (or signed binaries under trusted install directories) unless explicitly configured by the user.
2. Invoke Windows system utilities using `%SystemRoot%\System32\reg.exe` and `%SystemRoot%\explorer.exe` (via `std::env::var_os("SystemRoot")`).
3. Prefer reading the Windows Registry directly using `windows-sys` (`RegOpenKeyExW` / `RegQueryValueExW`) instead of spawning `reg.exe`.

---

### HS-05 — Unaligned Pointer Casts in `enumerate_active_sockets()`
- **Severity:** Medium
- **CWE:** CWE-119 (Improper Restriction of Operations within Bounds of a Memory Buffer), CWE-758 (Reliance on Undefined, Unspecified, or Implementation-Defined Behavior)
- **Locations:**
  - `src-tauri/src/process_traffic.rs:1622–1678` (`fetch_ip_helper_table`)
  - `src-tauri/src/process_traffic.rs:1687–1690` (`MIB_TCPTABLE_OWNER_PID`)
  - `src-tauri/src/process_traffic.rs:1723–1726` (`MIB_TCP6TABLE_OWNER_PID`)
  - `src-tauri/src/process_traffic.rs:1759–1762` (`MIB_UDPTABLE_OWNER_PID`)
  - `src-tauri/src/process_traffic.rs:1784–1787` (`MIB_UDP6TABLE_OWNER_PID`)

#### Description
`fetch_ip_helper_table` allocates a `Vec<u8>`, which only guarantees 1-byte alignment. `enumerate_active_sockets()` then casts `buf.as_ptr()` directly to `*const MIB_TCPTABLE_OWNER_PID` (and the IPv6/UDP equivalents), which require 4-byte alignment, and creates shared references (`&*...`) and typed slices (`std::slice::from_raw_parts`).

#### Impact
Creating a misaligned reference in Rust is immediate Undefined Behavior (UB). While x86-64 hardware often masks unaligned loads, compiler optimizations (or debug assertions in newer Rust toolchains) can miscompile or panic on misaligned references.

#### Remediation
Allocate `Vec<u64>` (8-byte aligned, matching `alloc_trace_properties()` elsewhere in the same file) with `len = size.div_ceil(size_of::<u64>())`, or read table headers and rows with `std::ptr::read_unaligned`.

---

### HS-06 — Missing Request Body Size Limits & Unbounded Import Growth
- **Severity:** Medium
- **CWE:** CWE-400 (Uncontrolled Resource Consumption), CWE-770 (Allocation of Resources Without Limits or Throttling)
- **Locations:**
  - `src-tauri/src/bin/homesoc-server.rs:209–220` (`/api/inventory/import`)
  - `src-tauri/src/store.rs:173–224` (`import_from_value`)
  - `src-tauri/src/store.rs:280–305` (`save` / `save_last_scan`)

#### Description
1. `homesoc-server.rs` uses Axum's default JSON extractor without explicit `DefaultBodyLimit` configuration across endpoints and applies no field-length or record-count caps in `InventoryStore::import_from_value`.
2. Imported `custom_name`, `custom_category`, `notes`, and record counts are stored verbatim into `inventory.json` and re-serialized on every update/scan.

#### Impact
A large or malicious JSON import file (or an automated POST to `/api/inventory/import` in Web Mode) can exhaust memory or disk space and degrade UI responsiveness when rendering oversized text fields.

#### Remediation
1. Enforce an explicit Axum `DefaultBodyLimit` (e.g., 5 MiB) on `/api/inventory/import` and smaller limits (e.g., 64 KiB) on other POST routes.
2. Bound maximum imported record counts (e.g., 10,000 records) and individual string lengths (e.g., `custom_name` ≤ 128 chars, `notes` ≤ 4,096 chars) in `InventoryStore::import_from_value` and `update_meta`.

---

### HS-07 — Outbound Disclosure of Device Metadata During Deep Investigation
- **Severity:** Low
- **CWE:** CWE-200 (Exposure of Sensitive Information), CWE-359 (Exposure of Private Personal Information)
- **Locations:**
  - `src-tauri/src/investigator.rs:1680–1766` (`query_internet_intel`, `fetch_mac_lookup`)
  - `src-tauri/src/investigator.rs:1817` (`api.duckduckgo.com`)
  - `src-tauri/src/investigator.rs:1890` (`en.wikipedia.org`)
  - `src-tauri/src/investigator.rs:1934` (`www.wikidata.org`)

#### Description
When the user initiates a Deep Investigation on a LAN device, HomeSOC sends outbound HTTPS requests containing the device's full MAC address (`https://api.maclookup.app/v2/macs/{mac}`) and derived search queries (vendor, model, hostname, banner tokens) to third-party APIs.

#### Impact
Device MAC addresses and internal device names/model strings leave the local network and are logged by external third parties. Note that OUI lookups only require the 24-bit OUI prefix, not the full 48-bit MAC address.

#### Remediation
1. Send only the 6-hex-character OUI prefix (or rely strictly on the embedded local `mac_oui` database) when performing external vendor lookups.
2. Provide an explicit "Offline / Local-only Investigation" toggle so users can inspect devices without transmitting metadata externally.

---

### HS-08 — Disabled TLS Certificate Verification in Port Scanner (`CertCaptureVerifier`)
- **Severity:** Low
- **CWE:** CWE-295 (Improper Certificate Validation)
- **Locations:**
  - `src-tauri/src/scanner/ports.rs:310–345`

#### Description
`CertCaptureVerifier` implements `ServerCertVerifier` to accept all server certificates and signatures unconditionally. This is intentional for inspecting self-signed certificates on LAN appliances (routers, NAS, printers), and only minimal HTTP `GET /` metadata is sent over that connection.

#### Impact
Active attackers on the LAN can intercept the scanner's `GET /` probe (low sensitivity, no credentials or cookies are sent) and spoof TLS metadata reported for that port.

#### Remediation
Document clearly in code and UI that scanned TLS metadata is **unverified / self-reported** unless chained to a trusted CA, and keep `CertCaptureVerifier` strictly isolated from `reqwest` or any client transmitting user data.

---

### HS-09 — Raw Pointer Aliasing Fragility in `handle_etw_event` & Unbounded Write in `save_json_file`
- **Severity:** Low
- **CWE:** CWE-758, CWE-400
- **Locations:**
  - `src-tauri/src/process_traffic.rs:807–812` (`handle_etw_event`)
  - `src-tauri/src/lib.rs:400–422` (`save_json_file`)

#### Description
1. `handle_etw_event` creates a raw pointer `&guard.local_ips as *const HashSet<IpAddr>` and dereferences it inside `unsafe` while mutably borrowing `guard.tracker`. Today the two fields are disjoint struct members, so it does not alias in practice—but a safe struct split/destructuring (`let MonitorInner { ref local_ips, ref mut tracker, .. } = *guard;`) eliminates the `unsafe` block entirely.
2. `save_json_file` writes arbitrary `content` from the IPC caller without checking its size (e.g., max 50 MiB) or checking that the chosen path matches an allowed extension if strict policy is desired.

#### Remediation
1. Replace the raw pointer in `handle_etw_event` with safe disjoint field borrowing.
2. Add a reasonable upper size bound in `save_json_file` (e.g., 50 MiB).

---

### HS-10 — Non-Atomic Cache Write in `dhcp_sniffer.rs` & Unbounded Task Spawning in `enrich_ssdp_hits`
- **Severity:** Low
- **CWE:** CWE-362 (Concurrent Execution / Partial Write), CWE-770 (Allocation Without Limits)
- **Locations:**
  - `src-tauri/src/dhcp_sniffer.rs:96`
  - `src-tauri/src/scanner/ssdp.rs:200–216` (`join_all_vec`)

#### Description
1. Unlike `InventoryStore` (which writes to a temp file and renames atomically), `dhcp_sniffer.rs` writes directly to its JSON cache file via `fs::write`. A crash or termination mid-write can corrupt the file.
2. `enrich_ssdp_hits` spawns one Tokio task per unique SSDP responder without a concurrency semaphore or maximum hit cap. On a busy or hostile LAN flooding SSDP responses, this can spawn an unbounded number of tasks and TCP connections.

#### Remediation
1. Reuse the atomic write-temp-then-rename pattern from `store.rs` in `dhcp_sniffer.rs`.
2. Cap SSDP responder entries (e.g., max 256) and gate `fetch_upnp_xml` with a `tokio::sync::Semaphore` (e.g., 8–16 concurrent fetches).

---

## Dependency Audit

- **Frontend (`npm audit`):** `0 vulnerabilities` found (both runtime and dev dependencies).
- **Rust (`src-tauri/Cargo.lock`):** `cargo-audit` is not installed in the current environment. Recommend installing and running `cargo audit` periodically (or adding it to CI) to monitor RustSec advisories for `rustls`, `tokio`, `axum`, `reqwest`, `x509-parser`, and `mdns-sd`.

---

## Positive Security Controls Observed

- **URL scheme validation:** Both the Rust backend (`browser::validate_http_url`) and React frontend (`sanitizeHttpUrl`) strictly allow only `http://` and `https://` URLs and reject control characters, whitespace, `javascript:`, `file:`, and `data:` URIs.
- **No XSS sinks in frontend:** Zero uses of `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write`, `eval`, or `new Function` across `src/`.
- **Minimal Tauri capabilities:** `src-tauri/capabilities/default.json` grants only `"core:default"` (no broad filesystem, shell, or HTTP plugin permissions exposed to the WebView).
- **Safe process argument passing:** `browser.rs` passes arguments via `Command::arg(...)` rather than shell string interpolation.
- **Atomic inventory persistence:** `InventoryStore::save` and `save_last_scan` write via temporary files before renaming.
- **Bounded SSDP response reads:** `fetch_upnp_xml` caps XML response reads at 64 KiB and enforces 2-second connect/write/read timeouts.
- **Strict Wi-Fi IE bounds checking:** `wifi.rs` uses checked arithmetic (`checked_add`) when slicing 802.11 Information Elements from `WLAN_BSS_ENTRY`.

---

## Recommended Remediation Roadmap

1. **Immediate (High):**
   - Fix **HS-02**: Block loopback/link-local IPs and reject CR/LF/whitespace in `ssdp.rs`.
   - Fix **HS-01**: Add `Host`, `Origin`, and session-token validation middleware to `homesoc-server.rs`.
   - Fix **HS-03**: Enable a restrictive CSP in `src-tauri/tauri.conf.json`.
2. **Short-term (Medium):**
   - Fix **HS-04**: Restrict `HKCU` registry browser execution to known browsers and use absolute `System32` paths for `reg.exe` / `explorer.exe`.
   - Fix **HS-05**: Change `fetch_ip_helper_table` buffer allocation from `Vec<u8>` to aligned `Vec<u64>` (or `read_unaligned`).
   - Fix **HS-06**: Enforce body size limits on `homesoc-server` and record/string limits in `InventoryStore`.
3. **Hardening (Low):**
   - Fix **HS-07**: Truncate MAC lookups to the 24-bit OUI prefix and add a local-only investigation mode.
   - Fix **HS-09 & HS-10**: Remove the unnecessary `unsafe` pointer cast in `handle_etw_event`, add a semaphore/cap in `enrich_ssdp_hits`, use atomic writes in `dhcp_sniffer.rs`, and add `cargo audit` to CI.

---

## Post-Remediation Update (2026-12-14)

- **Strict CSP follow-up (HS-03):** Extracted the inline theme-init `<script>` from `index.html` into `public/theme-init.js` (`<script src="/theme-init.js"></script>`) so WebView2 runs cleanly under `script-src 'self'` with zero inline-script CSP violations.
- **Build traceability:** Added version and build number (`v<CARGO_PKG_VERSION> (build <git-count> · <git-hash>)`) to the native Windows title bar (`src-tauri/src/lib.rs`), browser tab title (`src/main.tsx`), and header brand badge (`src/components/HeaderBar.tsx`).
- **Remaining items:**
  - **HS-01** per-session bearer token authentication (optional future enhancement for Web Mode; `Host` & `Origin` validation is already active).
  - **HS-08** `CertCaptureVerifier` remains intentionally unverified for self-signed LAN device certificate inspection.
  - **HS-11** Install `cargo-audit` in CI to monitor RustSec advisories.

---

## Process Security & Click-Only Hash Lookup Addendum (2026-12-18)

- **Offline Authenticode & Catalog verification (`src-tauri/src/process_security.rs`):** All automatic `WinVerifyTrust` embedded and `CryptCATAdmin*` catalog checks pass `WTD_REVOKE_NONE` and `WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE`, preventing Windows Crypto from triggering background CRL/OCSP/AIA HTTP requests during passive monitoring. `SYSTEM`, service, and Protected Process (PPL) executable paths are resolved read-only via `NtQuerySystemInformation(SystemProcessIdInformation)` and `QueryDosDeviceW` (`PID 4` mapped to `ntoskrnl.exe`), and hosted Windows Services are enumerated read-only via `OpenSCManagerW(SC_MANAGER_ENUMERATE_SERVICE)`.
- **PID-bound executable hashing:** `check_process_hash` and `/api/processes/hash-check` accept only a tracked `pid` (never a client-supplied file path), resolve `exe_path` exclusively from `ProcessTrafficMonitor`, enforce a 512 MiB file size cap, and transmit only the computed SHA-256 hex digest.
- **API key hygiene & header injection protection:** Optional user-supplied VirusTotal and MalwareBazaar keys are validated (`validate_api_key`) to reject control/whitespace/CR/LF/non-ASCII characters and > 256-character inputs, persisted atomically via temp-file rename in `%APPDATA%\com.guidooswald.homesoc\threat_intel_keys.json`, and never echoed back over IPC or HTTP (`ThreatIntelKeyStatus` exposes boolean presence flags only).
- **Strict click-only outbound lookups & CSP preservation:** Online lookups (Team Cymru MHR via `DnsQuery_W`, CIRCL Hashlookup honoring `KnownMalicious` before `known_good`, plus key-gated VirusTotal with 4 req/min rate limiting and MalwareBazaar) run strictly on explicit user click inside the Rust backend, leaving `src-tauri/tauri.conf.json` CSP (`default-src 'self'`) unchanged.
