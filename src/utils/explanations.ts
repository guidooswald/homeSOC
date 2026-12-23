import { DeviceInfo, PortInfo, TrustStatus } from "../types/network";

export function getDetectedHostname(device: DeviceInfo): string | null {
  const candidate = (
    device.hostname ||
    device.mdns_hostname ||
    device.netbios?.computer_name ||
    ""
  ).trim();
  if (!candidate) return null;
  const normalizedHost = candidate.replace(/\.local$/i, "").toLowerCase();
  const normalizedDisplay = device.display_name.trim().toLowerCase();
  if (normalizedHost === normalizedDisplay) {
    return null;
  }
  return candidate;
}

export interface Explanation {
  title: string;
  body: string;
  note?: string;
}

export const TRUST_EXPLANATIONS: Record<TrustStatus, Explanation> = {
  safe: {
    title: "TRUST :: SAFE",
    body: "Known, authorized device on your home network (e.g. your PC, router, NAS, or verified smart home gear).",
    note: "Saved in local inventory.json by MAC/ID.",
  },
  unknown: {
    title: "TRUST :: UNKNOWN",
    body: "Newly discovered or not yet classified by you. Verify its MAC vendor, hostname, and open ports before marking Safe.",
    note: "Unclassified non-gateway hosts raise an INFO notice.",
  },
  suspicious: {
    title: "TRUST :: SUSPICIOUS",
    body: "Device shows unexpected ports, unrecognized vendor/name, or odd behavior that needs closer inspection.",
    note: "Triggers a HIGH operator alert in Security Audit.",
  },
  untrusted: {
    title: "TRUST :: UNTRUSTED",
    body: "Confirmed unauthorized or unwanted host. Consider blocking its MAC/IP at your router or isolating it on a guest VLAN.",
    note: "Triggers a HIGH operator alert in Security Audit.",
  },
};

const CATEGORY_MAP: Record<string, Explanation> = {
  "Router / Gateway": {
    title: "CATEGORY :: ROUTER / GATEWAY",
    body: "Your default LAN gateway routing traffic between your home subnet and the internet (ISP modem/router).",
  },
  "NAS / Storage": {
    title: "CATEGORY :: NAS / STORAGE",
    body: "Network-attached storage or file server detected via Synology/QNAP/SMB/NFS/AFP/rsync signals.",
  },
  "Smart Home / IoT": {
    title: "CATEGORY :: SMART HOME / IOT",
    body: "Connected home automation, lighting, sensor, or energy device (Hue, Netatmo, Espressif, Tuya, HomeKit, MQTT).",
  },
  "Windows PC": {
    title: "CATEGORY :: WINDOWS PC",
    body: "Windows workstation or server fingerprinted via NetBIOS, MS-RPC (135), RDP (3389), WinRM, WSDAPI, or TTL ~128.",
  },
  "Apple Device": {
    title: "CATEGORY :: APPLE DEVICE",
    body: "Apple hardware identified by OUI vendor, AirPlay/RAOP/Companion-Link mDNS services, or iDevice port 62078.",
  },
  "Media / TV": {
    title: "CATEGORY :: MEDIA / TV",
    body: "Smart TV, streamer, speaker, or media server (Google Cast, Sonos, Marantz/Denon, Plex, Jellyfin, UPnP MediaRenderer).",
  },
  Printer: {
    title: "CATEGORY :: PRINTER",
    body: "Network printer or print server exposing IPP (631), LPD (515), or JetDirect (9100), or advertising _ipp/_printer mDNS.",
  },
  "Camera / NVR": {
    title: "CATEGORY :: CAMERA / NVR",
    body: "IP camera or video recorder detected via RTSP (554) or known camera vendors (Hikvision, Dahua, Reolink, Axis).",
  },
  "Linux / Server": {
    title: "CATEGORY :: LINUX / SERVER",
    body: "Unix/Linux host, Raspberry Pi, or container host identified via SSH (22), Docker API, or vendor fingerprint.",
  },
  "Network Device": {
    title: "CATEGORY :: NETWORK DEVICE",
    body: "Managed switch, Wi-Fi access point, mesh node, or secondary router (ASUS, UniFi, MikroTik, Fritz!Box, Netgear).",
  },
  "Mobile / Randomized": {
    title: "CATEGORY :: MOBILE / RANDOMIZED",
    body: "Likely a phone, tablet, or laptop using Wi-Fi MAC randomization (Locally Administered Address bit set).",
  },
  "Gaming / Console": {
    title: "CATEGORY :: GAMING / CONSOLE",
    body: "Gaming console, handheld, or dedicated gaming station assigned manually or inferred by the operator.",
  },
  "VM / Container": {
    title: "CATEGORY :: VM / CONTAINER",
    body: "Virtual machine, Hyper-V guest, Docker container, or hypervisor endpoint.",
  },
  "Saved Inventory": {
    title: "CATEGORY :: SAVED INVENTORY",
    body: "Loaded from your local inventory.json backup rather than an active live scan; run [EXEC_SCAN] to check if online.",
  },
  Unknown: {
    title: "CATEGORY :: UNKNOWN",
    body: "Host replied on the network (ARP/mDNS/SSDP) but did not expose enough open ports or banners to fingerprint its role.",
  },
};

export function explainCategory(category: string): Explanation {
  return (
    CATEGORY_MAP[category] ?? {
      title: `CATEGORY :: ${category.toUpperCase()}`,
      body: "Automatically inferred device role based on OUI vendor, open ports, ICMP TTL, mDNS, SSDP/UPnP, and NetBIOS signals.",
    }
  );
}

const PORT_DETAILS: Record<number, { summary: string; risk?: string }> = {
  21: {
    summary: "FTP (File Transfer Protocol) for uploading/downloading files.",
    risk: "Unencrypted credentials & file contents can be sniffed on the LAN.",
  },
  22: {
    summary: "SSH (Secure Shell) encrypted remote command-line & SFTP access.",
  },
  23: {
    summary: "Telnet unencrypted text terminal shell.",
    risk: "Sends passwords and commands in plaintext; disable or replace with SSH.",
  },
  25: {
    summary: "SMTP mail transfer service for sending email.",
  },
  53: {
    summary: "DNS resolver/forwarder translating domain names to IP addresses.",
  },
  80: {
    summary: "Plaintext HTTP web interface, device admin console, or REST API.",
  },
  111: {
    summary: "RPCbind / Portmapper used by NFS and Unix RPC services.",
  },
  135: {
    summary: "Microsoft RPC Endpoint Mapper used by Windows DCOM/WMI management.",
  },
  139: {
    summary: "NetBIOS Session Service for legacy Windows file/printer sharing.",
  },
  443: {
    summary: "HTTPS encrypted web interface or API over TLS.",
  },
  445: {
    summary: "SMB (Server Message Block) file & printer sharing over TCP.",
    risk: "Common lateral-movement target; restrict shares and keep OS patched.",
  },
  515: {
    summary: "LPD (Line Printer Daemon) legacy network printing spooler.",
  },
  548: {
    summary: "AFP (Apple Filing Protocol) for macOS Time Machine / NAS shares.",
  },
  554: {
    summary: "RTSP (Real Time Streaming Protocol) for IP camera video streams.",
  },
  631: {
    summary: "IPP / CUPS modern network printing and print-server web UI.",
  },
  1883: {
    summary: "Unencrypted MQTT message broker for IoT telemetry and automation.",
    risk: "Traffic is plaintext; prefer TLS on port 8883 with authentication.",
  },
  2049: {
    summary: "NFS (Network File System) shared storage mount service.",
  },
  2375: {
    summary: "Unencrypted Docker Engine remote control API.",
    risk: "CRITICAL: Anyone on the LAN who reaches port 2375 can run root containers.",
  },
  2376: {
    summary: "Docker Engine remote API protected with TLS.",
  },
  3000: {
    summary: "Common web app / Grafana / AdGuard / local dev HTTP port.",
  },
  3306: {
    summary: "MySQL / MariaDB relational database server.",
  },
  3389: {
    summary: "Microsoft RDP (Remote Desktop Protocol) graphical remote login.",
    risk: "Keep NLA enabled, use strong passwords, and never expose to WAN.",
  },
  5000: {
    summary: "UPnP control point, Synology DSM HTTP, or local web service.",
  },
  5001: {
    summary: "HTTPS service (commonly Synology DSM admin UI or IoT control port).",
  },
  5353: {
    summary: "mDNS / Bonjour zero-configuration service discovery.",
  },
  5357: {
    summary: "Windows WSDAPI (Web Services on Devices) for LAN device discovery.",
  },
  5432: {
    summary: "PostgreSQL database server.",
  },
  5555: {
    summary: "Android Debug Bridge (ADB) over TCP/IP.",
    risk: "Grants shell/app install access without USB; disable unless actively debugging.",
  },
  5900: {
    summary: "VNC (Virtual Network Computing) remote desktop screen sharing.",
    risk: "Verify password strength & encryption; often lacks strong auth.",
  },
  5985: {
    summary: "WinRM (Windows Remote Management) over HTTP.",
  },
  5986: {
    summary: "WinRM (Windows Remote Management) over HTTPS.",
  },
  6379: {
    summary: "Redis in-memory key/value datastore.",
    risk: "Often runs without authentication by default; ensure bind/auth is locked down.",
  },
  8008: {
    summary: "HTTP alternate / Google Cast & smart speaker control API.",
  },
  8080: {
    summary: "HTTP alternate web console, proxy, or IoT admin interface.",
  },
  8096: {
    summary: "Jellyfin / Emby media streaming web server.",
  },
  8123: {
    summary: "Home Assistant smart-home automation web dashboard.",
  },
  8443: {
    summary: "HTTPS alternate admin UI (routers, UniFi, Cast, management consoles).",
  },
  8883: {
    summary: "MQTT over TLS encrypted IoT message broker.",
  },
  8888: {
    summary: "Alternate HTTP service (often Amazon/Echo local API or dev server).",
  },
  9000: {
    summary: "Management console (Portainer, SonarQube, PHP-FPM, or NAS admin).",
  },
  9090: {
    summary: "Cockpit Linux admin UI or Prometheus metrics server.",
  },
  9100: {
    summary: "Raw TCP printing (HP JetDirect) — sends raw print jobs directly.",
  },
  9443: {
    summary: "Alternate HTTPS admin interface (e.g. Portainer / appliances).",
  },
  27017: {
    summary: "MongoDB NoSQL database server.",
    risk: "Verify authentication and IP binding are enabled.",
  },
  32400: {
    summary: "Plex Media Server web interface & streaming API.",
  },
  62078: {
    summary: "Apple iPhone/iPad Wi-Fi sync & lockdownd pairing daemon.",
  },
};

export function explainPort(port: PortInfo): Explanation {
  const known = PORT_DETAILS[port.port];
  const baseBody = known
    ? known.summary
    : `Open TCP port ${port.port} (${port.service}) accepted a TCP 3-way handshake during the scan.`;

  const extraParts: string[] = [];
  if (port.http_title) extraParts.push(`Page title: "${port.http_title}"`);
  if (port.http_server) extraParts.push(`Server: ${port.http_server}`);
  if (port.banner) extraParts.push(`Banner: ${port.banner}`);

  return {
    title: `PORT ${port.port}/${port.protocol.toUpperCase()} :: ${port.service}`,
    body: extraParts.length > 0 ? `${baseBody} ${extraParts.join(" · ")}` : baseBody,
    note: port.risk_note || known?.risk,
  };
}

export function explainHttpStatus(status: number): Explanation {
  if (status >= 200 && status < 300) {
    return {
      title: `HTTP ${status} :: SUCCESS`,
      body: "The web server returned a normal response body. HomeSOC extracted the <title> and Server header if present.",
    };
  }
  if (status >= 300 && status < 400) {
    return {
      title: `HTTP ${status} :: REDIRECT`,
      body: "The device redirects requests (commonly from HTTP port 80 to HTTPS login on port 443/8443).",
    };
  }
  if (status === 401 || status === 403) {
    return {
      title: `HTTP ${status} :: AUTH / FORBIDDEN`,
      body: "Good sign: the web endpoint requires authentication or denies unauthenticated access to '/'.",
    };
  }
  if (status === 404) {
    return {
      title: "HTTP 404 :: NOT FOUND",
      body: "An HTTP server is running on this port, though '/' returned no index page (common on REST APIs).",
    };
  }
  return {
    title: `HTTP ${status} :: RESPONSE`,
    body: "HTTP status code returned by GET / probe.",
  };
}

export function explainTtl(ttl: number): Explanation {
  const family =
    ttl <= 64
      ? "Initial TTL ~64 (typical for Linux, macOS, iOS, Android, routers, and embedded IoT)."
      : ttl <= 128
        ? "Initial TTL ~128 (typical for Microsoft Windows)."
        : "Initial TTL ~255 (typical for network switches, Cisco/enterprise appliances).";
  return {
    title: `ICMP TTL = ${ttl}`,
    body: `Time-To-Live remaining in the ICMP Echo Reply packet. ${family}`,
    note: "On a single LAN hop, initial TTL usually equals the observed TTL.",
  };
}

export function explainLatency(ms: number): Explanation {
  const quality =
    ms <= 5
      ? "Wired/fast Wi-Fi response (<= 5 ms)."
      : ms <= 30
        ? "Normal local Wi-Fi latency."
        : "Elevated LAN latency (power-saving sleep mode on IoT/phone or weak Wi-Fi signal).";
  return {
    title: `RTT LATENCY = ${ms} ms`,
    body: `Round-trip time measured via Windows ICMP ping (or ARP fallback). ${quality}`,
  };
}

export function explainMac(
  mac: string | null,
  vendor: string | null,
  isRandomized: boolean
): Explanation {
  if (!mac) {
    return {
      title: "MAC ADDRESS :: UNAVAILABLE",
      body: "Layer-2 hardware address was not returned by Windows SendARP (host may have answered only mDNS/SSDP or resides across a routed segment).",
    };
  }
  if (isRandomized) {
    return {
      title: `MAC ${mac} :: LAA / RANDOMIZED`,
      body: "The 2nd hex digit indicates the Locally Administered Address (LAA) bit is set — typical of iOS/Android/Windows Wi-Fi privacy randomization, VMs, or containers.",
      note: "Randomized MACs do not match an IEEE hardware vendor and may rotate on reconnect.",
    };
  }
  return {
    title: `MAC ${mac}`,
    body: vendor
      ? `48-bit Ethernet/Wi-Fi hardware address. The first 3 bytes (OUI) are registered to "${vendor}".`
      : "48-bit hardware address. Its 3-byte OUI prefix was not found in the local IEEE OUI database.",
  };
}

export function explainMdnsService(serviceType: string): Explanation {
  const st = serviceType.toLowerCase();
  if (st.includes("_airplay") || st.includes("_raop")) {
    return {
      title: `MDNS :: ${serviceType}`,
      body: "Apple AirPlay / Remote Audio Output Protocol — device can receive streamed audio/video from Apple devices.",
    };
  }
  if (st.includes("_googlecast")) {
    return {
      title: `MDNS :: ${serviceType}`,
      body: "Google Cast / Chromecast protocol — smart speaker, Nest display, or Android TV cast receiver.",
    };
  }
  if (st.includes("_hap") || st.includes("_homekit")) {
    return {
      title: `MDNS :: ${serviceType}`,
      body: "Apple HomeKit Accessory Protocol (HAP) — smart-home bridge or accessory.",
    };
  }
  if (st.includes("_ipp") || st.includes("_printer")) {
    return {
      title: `MDNS :: ${serviceType}`,
      body: "Internet Printing Protocol / Bonjour printer advertisement for driverless printing.",
    };
  }
  if (st.includes("_smb")) {
    return {
      title: `MDNS :: ${serviceType}`,
      body: "SMB/CIFS file-sharing service advertised on the local network.",
    };
  }
  if (st.includes("_ssh")) {
    return {
      title: `MDNS :: ${serviceType}`,
      body: "SSH remote shell server advertised via Zeroconf/Bonjour.",
    };
  }
  if (st.includes("_http")) {
    return {
      title: `MDNS :: ${serviceType}`,
      body: "Web interface or local HTTP API advertised via mDNS.",
    };
  }
  if (st.includes("_companion-link")) {
    return {
      title: `MDNS :: ${serviceType}`,
      body: "Apple Continuity / Companion Link used for Handoff, Universal Clipboard, and Apple TV pairing.",
    };
  }
  if (st.includes("_spotify-connect")) {
    return {
      title: `MDNS :: ${serviceType}`,
      body: "Spotify Connect audio playback endpoint on the LAN.",
    };
  }
  if (st.includes("_sonos")) {
    return {
      title: `MDNS :: ${serviceType}`,
      body: "Sonos wireless speaker discovery service.",
    };
  }
  return {
    title: `MDNS :: ${serviceType}`,
    body: "Zero-configuration multicast DNS (Bonjour) service broadcast by this device on UDP port 5353.",
  };
}

export function explainNetbiosEntry(tag: string): Explanation {
  const match = tag.match(/<([0-9A-Fa-f]{2})>/);
  const code = match?.[1]?.toUpperCase();
  const decoded =
    code === "00"
      ? "Workstation / Computer Name or Workgroup (<00>)."
      : code === "20"
        ? "File & Print Sharing Server service (<20>)."
        : code === "1D"
          ? "Local Master Browser (<1D>)."
          : code === "1E"
            ? "Browser Service Elections (<1E>)."
            : code === "1C"
              ? "Domain Controller (<1C>)."
              : code === "03"
                ? "Messenger Service (<03>)."
                : `NetBIOS service suffix <${code ?? "??"}>.`;
  return {
    title: `NETBIOS :: ${tag}`,
    body: decoded,
    note: "Collected directly from UDP port 137 NBSTAT query.",
  };
}

export const FIELD_EXPLANATIONS: Record<string, Explanation> = {
  brandBadge: {
    title: "HOMESOC :: 0.1",
    body: "Local Home Network Security Operations Center. Discovers active LAN hosts, fingerprints hardware/services, and tracks device trust.",
  },
  runtimeNative: {
    title: "MODE :: NATIVE WIN11",
    body: "Running inside the native Windows 11 Tauri desktop window with direct Rust IPC.",
  },
  runtimeWeb: {
    title: "MODE :: LOCAL WEB",
    body: "Running in your browser proxied to the local Rust HTTP/SSE backend (127.0.0.1:1421). Shares the same local inventory.json.",
  },
  ifaceFlag: {
    title: "--iface ADAPTER",
    body: "Selects which Windows network adapter originates ARP probes and sets the default subnet CIDR and gateway.",
  },
  refreshIfaces: {
    title: "REFRESH ADAPTERS",
    body: "Re-queries Windows IP Helper APIs for currently connected IPv4 network adapters and gateways.",
  },
  virtFlag: {
    title: "--virt VIRTUAL ADAPTERS",
    body: "Show or hide virtual/tunnel adapters (WSL, Hyper-V, OpenVPN, WireGuard, Bluetooth, link-local 169.254.x.x).",
  },
  cidrFlag: {
    title: "--cidr TARGET SUBNET",
    body: "IPv4 CIDR range to sweep (e.g. 192.168.1.0/24 = 254 hosts). Capped at /22 (1,022 hosts) for fast local safety.",
  },
  portsFlag: {
    title: "--ports SCAN PROFILE",
    body: "quick(52): top home/IoT/admin ports. std(106): broader service list. custom: comma-separated ports & ranges like 22,80,8000-8010.",
  },
  execScan: {
    title: "EXECUTE NETWORK SCAN",
    body: "Runs parallel Windows SendARP, mDNS, and SSDP/UPnP discovery, then probes ICMP RTT/TTL, PTR DNS, NetBIOS, TCP ports, HTTP titles, and TLS certs.",
  },
  abortScan: {
    title: "ABORT ACTIVE SCAN",
    body: "Signals the Rust scanner cancellation token to stop remaining ARP and TCP port probes immediately.",
  },
  hostsMetric: {
    title: "TELEMETRY :: HOSTS",
    body: "Total active devices discovered in the current scan (or loaded from your last saved local snapshot).",
  },
  portsMetric: {
    title: "TELEMETRY :: PORTS",
    body: "Total open TCP ports detected across all hosts, plus how many hosts have at least one open port.",
  },
  trustMetric: {
    title: "TELEMETRY :: TRUST RATIO",
    body: "Breakdown of hosts by your classification: S = Safe, U = Unknown, F = Flagged (Suspicious + Untrusted).",
  },
  alertsMetric: {
    title: "TELEMETRY :: ALERTS",
    body: "Security findings across the network: H = High severity (Telnet, ADB, unauthenticated Docker/Redis, flagged hosts), W = Warnings (SMB, RDP, FTP, expired TLS).",
  },
  driftMetric: {
    title: "TELEMETRY :: BASELINE DRIFT",
    body: "Compares each subnet scan against your saved LAN baseline (or the previous scan if no baseline is set) to spot new hosts, offline trusted hosts, IP/MAC swaps, newly opened ports, TLS cert changes, and identity drift.",
    note: "Click to inspect all detected baseline drift items or snapshot the current scan as your baseline.",
  },
  railHide: {
    title: "TOGGLE COMMAND RAIL",
    body: "Hide or show the left filter/command rail to give more width to the host matrix and inspector. Hotkey: B.",
  },
  viewAll: {
    title: "VIEW :: ALL [1]",
    body: "Display all discovered or loaded hosts regardless of trust status or open ports.",
  },
  viewUnknown: {
    title: "VIEW :: UNKNOWN [2]",
    body: "Filter to unclassified devices you haven't reviewed yet — start here after a scan to spot unfamiliar hardware.",
  },
  viewSafe: {
    title: "VIEW :: SAFE [3]",
    body: "Filter to devices you have explicitly marked as trusted/safe.",
  },
  viewFlagged: {
    title: "VIEW :: FLAGGED [4]",
    body: "Filter to devices marked Suspicious or Untrusted for follow-up or router blocking.",
  },
  viewPorts: {
    title: "VIEW :: PORTS > 0 [5]",
    body: "Show only hosts with at least one open TCP port detected.",
  },
  viewAlerts: {
    title: "VIEW :: ALERTS [6]",
    body: "Show only hosts with High or Warning security observations (exposed risky ports, expired certs, or flagged status).",
  },
  viewMobile: {
    title: "VIEW :: MOBILE [7]",
    body: "Show mobile phones and tablets detected via device category, iOS/Android DHCP or unicast mDNS fingerprints, Apple lockdownd (62078), Android ADB (5555), or phone hostnames.",
  },
  viewLaa: {
    title: "VIEW :: LAA_MAC [8]",
    body: "Show devices using a Locally Administered Address (LAA) — randomized or rotating Wi-Fi privacy MAC addresses used by phones, laptops, or VMs.",
  },
  viewDrift: {
    title: "VIEW :: DRIFT [9]",
    body: "Show hosts exhibiting baseline drift since your saved LAN baseline (or previous scan): new devices, IP/MAC conflicts, new open ports, or changed TLS/host metadata.",
  },
  sortIp: {
    title: "SORT :: IP_ADDR",
    body: "Sort hosts numerically by IPv4 address (e.g. .1, .2, .11, .101).",
  },
  sortPorts: {
    title: "SORT :: OPEN_PORTS",
    body: "Put hosts with the most exposed TCP ports at the top.",
  },
  sortTrust: {
    title: "SORT :: TRUST_LVL",
    body: "Sort highest risk first: Untrusted -> Suspicious -> Unknown -> Safe.",
  },
  sortVendor: {
    title: "SORT :: VENDOR",
    body: "Group devices alphabetically by resolved MAC OUI manufacturer.",
  },
  loadSaved: {
    title: "LOAD SAVED LOCAL DATA [R]",
    body: "Reloads last_scan.json merged with the latest trust labels, names, and notes from inventory.json (useful to sync between tabs).",
  },
  importJson: {
    title: "IMPORT JSON BACKUP",
    body: "Imports a previously exported HomeSOC JSON bundle (or raw inventory.json), restoring trust status, custom names, and notes.",
  },
  exportJson: {
    title: "EXPORT JSON BACKUP",
    body: "Downloads a portable JSON backup containing all saved inventory records (trust, names, notes) plus the current scan data.",
  },
  setBaseline: {
    title: "SAVE LAN BASELINE",
    body: "Snapshots the currently discovered subnet hosts, MACs, open ports, and TLS certificates into baseline.json as your clean reference state for future drift checks.",
  },
  clearBaseline: {
    title: "CLEAR SAVED BASELINE",
    body: "Removes baseline.json so future scans fall back to comparing against the previous scan instead.",
  },
  gwTag: {
    title: "TAG :: GATEWAY (GW)",
    body: "Default IPv4 gateway for your selected adapter (typically your home router).",
  },
  localTag: {
    title: "TAG :: LOCAL HOST",
    body: "This Windows 11 PC running HomeSOC.",
  },
  laaTag: {
    title: "TAG :: LAA (RANDOMIZED MAC)",
    body: "Locally Administered Address bit is set on this MAC — common on iOS/Android/Windows Wi-Fi privacy mode or VMs/containers.",
  },
  colTrust: {
    title: "COLUMN :: TRUST",
    body: "Your security classification for the device ([SAFE], [UNKN], [SUSP], [UNTR]), saved locally across scans.",
  },
  colNode: {
    title: "COLUMN :: NODE / CLASS",
    body: "Best resolved name (Custom Alias > UPnP > mDNS > NetBIOS > DNS > Vendor) and inferred device category.",
  },
  colIp: {
    title: "COLUMN :: IP / RTT / TTL",
    body: "IPv4 address, ICMP round-trip latency (or L2/mDNS discovery), and remaining IP TTL.",
  },
  colMac: {
    title: "COLUMN :: MAC / OUI_VENDOR",
    body: "48-bit hardware MAC address from SendARP and the manufacturer registered for its 3-byte OUI prefix.",
  },
  colPorts: {
    title: "COLUMN :: OPEN_PORTS",
    body: "Open TCP ports found in the scan profile. Amber-highlighted ports carry a security risk note.",
  },
  colWarn: {
    title: "COLUMN :: WARN",
    body: "Count of High and Warning security findings detected on this host.",
  },
  aliasField: {
    title: "OPERATOR ALIAS",
    body: "Friendly custom name for this device. Auto-saves to local inventory.json when you leave the field and overrides auto-detected names.",
  },
  categoryField: {
    title: "DEVICE CATEGORY OVERRIDE",
    body: "Override the auto-detected device class with a preset or custom category. Saved locally in inventory.json and preserved across future scans.",
  },
  notesField: {
    title: "OPERATOR NOTES",
    body: "Free-text notes (room/location, owner, router static lease, why it was flagged). Auto-saves locally on blur.",
  },
  commitMeta: {
    title: "COMMIT METADATA",
    body: "Explicitly saves custom name, notes, and trust status to your local inventory.json (outside Git).",
  },
  osHint: {
    title: "OS FINGERPRINT HINT",
    body: "Heuristic OS family inferred from ICMP Echo Reply initial TTL (<=64 Unix/Linux/Apple/IoT, <=128 Windows, <=255 Network Gear).",
  },
  firstSeen: {
    title: "FIRST SEEN",
    body: "Timestamp when HomeSOC first recorded this MAC/device ID in your local inventory.json.",
  },
  lastSeen: {
    title: "LAST SEEN",
    body: "Most recent timestamp when this device was observed online by a scan.",
  },
  ptrDns: {
    title: "REVERSE DNS (PTR)",
    body: "Hostname returned by querying your LAN DNS server (usually your router) for the device's IP address.",
  },
  mdnsHost: {
    title: "MDNS HOSTNAME (.local)",
    body: "Self-announced Bonjour / Zeroconf hostname broadcast over multicast UDP port 5353.",
  },
  netbiosName: {
    title: "NETBIOS NAME / WORKGROUP",
    body: "Windows/Samba computer name and workgroup retrieved via UDP port 137 NBSTAT query.",
  },
  upnpName: {
    title: "UPNP FRIENDLY NAME",
    body: "Human-readable name parsed from the device's SSDP/UPnP XML descriptor fetched over LAN HTTP.",
  },
  upnpMfg: {
    title: "UPNP MANUFACTURER",
    body: "Hardware manufacturer declared in the device's UPnP XML descriptor.",
  },
  upnpModel: {
    title: "UPNP MODEL",
    body: "Device model name and model number reported via UPnP XML.",
  },
  upnpSerial: {
    title: "UPNP SERIAL NUMBER",
    body: "Hardware serial number or UUID exposed by the device's UPnP XML descriptor.",
  },
  ssdpServer: {
    title: "SSDP SERVER HEADER",
    body: "OS and UPnP stack version string advertised in the SSDP M-SEARCH UDP response.",
  },
  tlsCert: {
    title: "TLS X.509 CERTIFICATE",
    body: "Leaf certificate presented during the TLS handshake on this HTTPS/TLS port (parsed via rustls + x509-parser).",
  },
  tlsSelfSigned: {
    title: "SELF-SIGNED CERTIFICATE",
    body: "Certificate Subject equals Issuer (normal for home routers, NAS boxes, and printers using local self-signed HTTPS certs).",
  },
  tlsExpired: {
    title: "EXPIRED CERTIFICATE",
    body: "Certificate validity window (notAfter) is in the past. Update device firmware or renew its certificate.",
  },
  splitter: {
    title: "RESIZE PANES",
    body: "Drag left or right to resize the matrix and inspector panes. Double-click to reset to default width.",
  },
  localStorePath: {
    title: "LOCAL JSON PERSISTENCE",
    body: "Full path to inventory.json on your machine (outside the Git repository). Stores trust status, custom names, notes, and history.",
  },
  hotkeyLegend: {
    title: "TERMINAL KEYBOARD SHORTCUTS",
    body: "P switches LAN/Processes · J/K or Arrow keys move row selection · / focuses grep · 1-8 (LAN) or 1-4 (Processes) switch filters · L cycles traffic scope ALL_IP/NO_LOC/NO_LAN (Processes) · B toggles rail (LAN) · T toggles traffic chart · R reloads/refreshes · Esc clears.",
  },
  liveTraffic: {
    title: "LIVE NETWORK TRAFFIC MONITOR",
    body: "1-second Windows GetIfTable2 interface byte/packet counter sampler with an in-memory 1-hour ring buffer.",
  },
  trafficIn: {
    title: "INBOUND TRAFFIC (RX)",
    body: "Incoming bytes/sec received by the selected adapter (or all hardware NICs combined) plus cumulative bytes over the chosen history window.",
  },
  trafficOut: {
    title: "OUTBOUND TRAFFIC (TX)",
    body: "Outgoing bytes/sec transmitted from this machine plus peak and cumulative outbound volume in the selected window.",
  },
  trafficWindow: {
    title: "TRAFFIC HISTORY WINDOW",
    body: "Select how far back the chart displays: 1m, 5m (default), 15m, 30m, or 1h. History accumulates continuously while HomeSOC runs.",
  },
  trafficScope: {
    title: "TRAFFIC INTERFACE SCOPE",
    body: "Toggle between the currently selected adapter in --iface and an aggregate across all active hardware NICs.",
  },
  hostCpu: {
    title: "HOST CPU UTILIZATION",
    body: "1-second Windows GetSystemTimes CPU load monitor across all logical processor cores, sharing the selected time window.",
  },
  cpuTotal: {
    title: "TOTAL CPU UTILIZATION",
    body: "Combined non-idle CPU time (user space + kernel/system) averaged across all logical cores, with window peak and average.",
  },
  cpuBreakdown: {
    title: "USER / SYSTEM CPU SPLIT",
    body: "Breaks current CPU utilization into user-mode application threads (USR) and Windows kernel/driver/interrupt execution (SYS).",
  },
  viewLan: {
    title: "VIEW :: LAN HOSTS",
    body: "Scan and inspect devices on your local subnet (ARP, ICMP, mDNS, SSDP, NetBIOS, ports, and trust classification).",
  },
  viewProcesses: {
    title: "VIEW :: LOCAL PROCESSES",
    body: "Monitor running local Windows processes, per-process RX/TX history charts, 5-minute top consumers, and active TCP/UDP sockets.",
    note: "Shortcut: P toggles between LAN Hosts and Local Processes.",
  },
  viewWifi: {
    title: "VIEW :: 03 WIFI SPECTRUM",
    body: "Analyze all Wi-Fi networks in range across 2.4 GHz, 5 GHz, and 6 GHz bands, inspect RF channel overlaps, and view optimal channel recommendations.",
    note: "Shortcut: W switches to/from Wi-Fi Analyzer.",
  },
  wifiScanMode: {
    title: "WIFI SCAN SCHEDULE",
    body: "ONCE captures an on-demand active RF probe; 1s, 5s, and 10s poll continuously and trigger throttled driver beacon sweeps.",
  },
  wifiOverlap: {
    title: "CHANNEL OVERLAP ANALYSIS",
    body: "Adjacent-channel overlap (two APs sharing partial spectrum, e.g. Ch 4 overlapping Ch 1 & 6 on 2.4 GHz) causes destructive RF collisions even worse than co-channel sharing.",
  },
  wifiChannelRec: {
    title: "CHANNEL RECOMMENDATION ENGINE",
    body: "Scores every channel from 0–100 based on co-channel and adjacent-channel overlap weighted by neighbor RSSI, channel width, and DFS status.",
  },
  wifiBssLoad: {
    title: "802.11e QBSS LOAD",
    body: "Station count and airtime channel utilization (%) directly advertised in AP beacon/probe frames when supported by the access point.",
  },
  wifiPmf: {
    title: "PROTECTED MANAGEMENT FRAMES (802.11w)",
    body: "Protects deauthentication and disassociation frames against spoofing attacks. Required on WPA3, optional/capable on WPA2.",
  },
  wifiWps: {
    title: "WI-FI PROTECTED SETUP (WPS)",
    body: "Advertises WPS PIN/PBC support in beacon vendor IEs. WPS PIN mode is historically vulnerable to brute-force Pixie-Dust attacks.",
  },
  wifiAdapterStatus: {
    title: "WLAN ADAPTER STATE",
    body: "Active Windows 802.11 wireless adapter enumerated via WlanEnumInterfaces and its current association state (CONNECTED / DISCONNECTED).",
  },
  wifiConnectedSummary: {
    title: "CURRENTLY ASSOCIATED AP",
    body: "Your live associated SSID, radio band, active channel, live RSSI signal strength, and negotiated link rate reported by the Windows WLAN interface.",
  },
  wifiBandAll: {
    title: "VIEW :: ALL SUPPORTED BANDS",
    body: "Display RF spectrum graphs for every band your Wi-Fi adapter supports side-by-side and list networks across all bands.",
    note: "Automatically sizes the spectrum tile height so all supported bands fit cleanly.",
  },
  wifiBand24: {
    title: "BAND :: 2.4 GHz (ISM)",
    body: "2400–2484 MHz (Channels 1–13/14). Longest wall penetration but only three non-overlapping 20 MHz channels (1, 6, 11).",
    note: "Clicking isolates the 2.4 GHz spectrum graph at optimum height and filters the table below.",
  },
  wifiBand5: {
    title: "BAND :: 5 GHz (UNII-1..3)",
    body: "5170–5835 MHz. Supports 20/40/80/160 MHz channels with much higher throughput and minimal adjacent-channel overlap; Channels 52–144 require DFS radar checks.",
    note: "Clicking isolates the 5 GHz spectrum graph at optimum height and filters the table below.",
  },
  wifiBand6: {
    title: "BAND :: 6 GHz (Wi-Fi 6E / 7)",
    body: "5945–7125 MHz spectrum exclusive to Wi-Fi 6E/7 clients with wide clean 80/160/320 MHz channels and mandatory WPA3 + PMF security.",
    note: "Clicking isolates the 6 GHz spectrum graph at optimum height and filters the table below.",
  },
  wifiScanNowBtn: {
    title: "ACTIVE RF BEACON PROBE",
    body: "Triggers WlanScan on the wireless NIC to force fresh 802.11 probe/beacon discovery across all channels. During 1s/5s/10s mode, the bar shows time remaining until the next background poll.",
  },
  wifiBandApCount: {
    title: "VISIBLE ACCESS POINTS",
    body: "Total unique BSSID radios currently visible or retained (up to 60s) on this radio band.",
  },
  wifiBandClean: {
    title: "CLEAR SPECTRUM",
    body: "No spectral overlap was detected between any two APs currently operating in this frequency band.",
  },
  wifiBandConnCh: {
    title: "ASSOCIATED CHANNEL & WIDTH",
    body: "Channel number and channel bandwidth (20/40/80/160 MHz) of the BSSID your adapter is currently connected to in this band.",
  },
  wifiChannelHeatmap: {
    title: "PER-CHANNEL QUALITY SCORES (0–100)",
    body: "Each tile scores a candidate channel (green >=85, amber 60–84, red <60). ★ marks the recommended best channel, ● marks your currently connected channel, and dashed borders denote 5 GHz DFS radar channels.",
    note: "Hover any channel tile for exact co-channel/adjacent counts and strongest neighbor dBm.",
  },
  wifiFilterAll: {
    title: "FILTER :: ALL ACCESS POINTS",
    body: "Show every discovered or recently retained BSSID matching the selected band tab.",
  },
  wifiFilterOverlap: {
    title: "FILTER :: OVERLAPPING CHANNELS",
    body: "Show only access points experiencing co-channel or adjacent-channel RF spectrum overlap with another nearby AP.",
  },
  wifiFilterConnected: {
    title: "FILTER :: CURRENTLY CONNECTED",
    body: "Show only the specific BSSID radio your machine is currently associated with.",
  },
  wifiFilterInsecure: {
    title: "FILTER :: OPEN / WEP / WPS",
    body: "Highlight access points with weak or missing encryption (Open, WEP) or WPS PIN/PBC enabled.",
  },
  wifiColSsid: {
    title: "COLUMN :: SSID / BSSID / VENDOR",
    body: "Network name (SSID), hardware radio MAC address (BSSID), OUI chipset vendor, [CONN] badge, or retention age (retained up to 60s if temporarily missed).",
    note: "Click to sort · Hover any row for full AP details.",
  },
  wifiColChannel: {
    title: "COLUMN :: BAND / CHANNEL & OVERLAP",
    body: "Operating band (2.4G / 5G / 6G), primary channel, channel width in MHz, and whether the AP overlaps neighboring radios (CO-CH or ADJ).",
  },
  wifiColSignal: {
    title: "COLUMN :: SIGNAL STRENGTH (RSSI)",
    body: "Received Signal Strength Indicator in dBm (-30 dBm strongest to -100 dBm noise floor) plus Windows link quality % meter.",
  },
  wifiColPhy: {
    title: "COLUMN :: WI-FI GENERATION & PHY RATE",
    body: "Highest detected 802.11 generation (Wi-Fi 4/5/6/6E/7), PHY standard, and theoretical maximum link speed in Mbps.",
  },
  wifiColSecurity: {
    title: "COLUMN :: SECURITY, PMF & WPS",
    body: "Authentication suite parsed from 802.11 RSN IEs (WPA3/WPA2/Open), cipher / 802.11w Protected Management Frames status, and WPS flag.",
  },
  wifiColLoad: {
    title: "COLUMN :: QBSS AIRTIME LOAD",
    body: "Channel utilization (%) and associated client station count from 802.11e QBSS Load beacons (shows — if the AP does not broadcast IE 11).",
  },
  wifiInspectSignal: {
    title: "LIVE RSSI HISTORY & SPECTRUM",
    body: "Rolling signal strength trend (dBm) captured across scans alongside channel placement and beacon timing telemetry.",
    note: "Drag the handle below the chart to resize height.",
  },
  wifiInspectBandCh: {
    title: "PRIMARY & CENTER CHANNEL",
    body: "Primary 20 MHz control/beacon channel versus the wideband center channel (e.g. an 80 MHz channel spanning Ch 36–48 centers on Ch 42).",
  },
  wifiInspectFreqSpan: {
    title: "OCCUPIED FREQUENCY SPAN (MHz)",
    body: "Exact lower-to-upper RF frequency boundaries used by this AP (center frequency ± bandwidth/2). Overlaps occur whenever two AP spans intersect.",
  },
  wifiInspectPhyGen: {
    title: "WI-FI GENERATION & BSS TYPE",
    body: "Decoded 802.11 amendment (HT/VHT/HE/EHT), theoretical peak PHY rate at this channel width, and network mode (Infrastructure vs Ad-Hoc).",
  },
  wifiInspectBeaconUptime: {
    title: "BEACON INTERVAL, UPTIME & COUNTRY",
    body: "Beacon frame period in milliseconds (typically ~102 ms), time since AP radio boot derived from the 64-bit TSF timestamp, and 802.11d regulatory country code.",
  },
  wifiInspectLastSeen: {
    title: "CACHE FRESHNESS (60s RETENTION)",
    body: "Indicates whether this BSSID appeared in the latest Windows driver scan or is temporarily retained from earlier continuous scans (pruned if unseen for >60s).",
  },
  wifiInspectAuthCipher: {
    title: "AKM AUTHENTICATION & CIPHER SUITE",
    body: "Key management (SAE, PSK, 802.1X, OWE) and encryption cipher (CCMP-128, GCMP-256, TKIP, WEP) decoded directly from RSN IE 48.",
  },
  wifiInspectRoaming: {
    title: "FAST ROAMING STANDARDS (k/v/r)",
    body: "802.11k (Radio Measurement neighbor reports), 802.11v (BSS Transition steering), and 802.11r (Fast BSS Transition handoff) advertised by the AP.",
  },
  wifiInspectOverlapCard: {
    title: "CHANNEL OVERLAP & SWITCH ADVICE",
    body: "Lists every nearby AP colliding with this radio's frequency span and shows the highest-scoring channel recommendation for this band.",
    note: "Click any overlapping AP entry to jump straight to that BSSID.",
  },
  procEtwStatus: {
    title: "WINSOCK AFD ETW CAPTURE",
    body: "Real-time per-process socket byte attribution via Microsoft-Windows-Winsock-AFD Event Tracing for Windows + IP Helper socket table.",
  },
  procColProcess: {
    title: "LOCAL PROCESS & PID",
    body: "Executable image name, Windows Process ID (PID), and whether the process is still running or recently exited within the retention window.",
  },
  procCol5m: {
    title: "5-MINUTE TOTAL TRAFFIC",
    body: "Cumulative inbound (RX) plus outbound (TX) bytes transferred by this process over the rolling last 5 minutes (default descending sort).",
  },
  procColLive: {
    title: "LIVE PROCESS RATE",
    body: "Current 1-second inbound (IN ▼) and outbound (OUT ▲) byte rate plus peak throughput inside the selected chart window.",
  },
  procColHistory: {
    title: "PER-PROCESS TRAFFIC SPARKLINE",
    body: "Mini dual-series chart of inbound (green) and outbound (amber) B/s over the selected history window (1m–1h).",
  },
  procColSockets: {
    title: "ACTIVE TCP/UDP SOCKETS",
    body: "Current open TCP connections (ESTABLISHED / LISTEN / other states) and bound UDP endpoints owned by this PID.",
  },
  procExcludeLocal: {
    title: "TRAFFIC SCOPE FILTER [L]",
    body: "Switch between ALL_IP (filter nothing), NO_LOC (hide loopback 127.0.0.0/8, ::1 & this host's IPs), and NO_LAN (hide localhost plus all private/intranet 10/8, 172.16/12, 192.168/16, link-local & ULA traffic — external internet only).",
    note: "Shortcut L cycles modes and applies retroactively across history sparklines, 5m totals, and socket lists.",
  },
  procFilterAll: {
    title: "FILTER :: ALL PROCESSES [1]",
    body: "Show every running or recently active process with open TCP/UDP sockets or recorded byte traffic in the selected window.",
  },
  procFilterActive: {
    title: "FILTER :: ACTIVE I/O (IO>0) [2]",
    body: "Show only processes that transferred non-zero inbound or outbound bytes right now or over the rolling 5-minute window.",
  },
  procFilterEstab: {
    title: "FILTER :: ESTABLISHED SOCKETS [3]",
    body: "Show only processes with at least one active TCP ESTABLISHED connection to a remote or local endpoint.",
  },
  procFilterListen: {
    title: "FILTER :: LISTENING PORTS [4]",
    body: "Show only processes holding at least one TCP LISTEN server socket waiting for incoming connections.",
  },
  procFilterRisky: {
    title: "FILTER :: SECURITY WATCH / RISKY [5]",
    body: "Show processes rated Malicious or Suspicious, or Unverified processes communicating with external hosts or carrying offline warning flags.",
  },
  procColRisk: {
    title: "LOCAL BINARY RISK RATING",
    body: "Offline risk assessment combining Authenticode/Catalog verification, path hygiene, masquerading detection, and Living-off-the-Land + parent-process checks.",
    note: "Zero network requests happen until you click [CHECK HASH ONLINE] inside PROC_INSPECTOR.",
  },
  procSecurityCard: {
    title: "PROCESS SECURITY & HASH CHECK",
    body: "Evaluates executable trust offline via WinVerifyTrust (embedded & Windows Security Catalog), parent-process lineage, and drop-path heuristics.",
    note: "No file or SHA-256 hash leaves this PC unless you explicitly click Check Hash Online.",
  },
  procCheckHash: {
    title: "ONLINE SHA-256 REPUTATION LOOKUP",
    body: "Computes the local SHA-256 digest of the executable and queries only the hash (never the file) against Team Cymru MHR, CIRCL Hashlookup, and optional VirusTotal / MalwareBazaar keys.",
  },
  procThreatKeys: {
    title: "OPTIONAL THREAT-INTEL API KEYS",
    body: "Team Cymru MHR and CIRCL Hashlookup work free without keys. Optionally supply your own free VirusTotal v3 API key (4 req/min) or MalwareBazaar Auth-Key, stored locally in %APPDATA%.",
  },
  deepInvestigate: {
    title: "DEEP HOST INVESTIGATION",
    body: "Runs a full 65,535 TCP port sweep on this single host, probes SNMP v2c (UDP 161), WS-Discovery/ONVIF (UDP 3702), SMB2 Negotiate (TCP 445), deep HTTP headers/cookies/Shodan-style favicon MMH3 & SHA-256 hashes, ICMP/PTR/NetBIOS, and queries online MAC registry, DuckDuckGo, Wikipedia & Wikidata to rank likely device types.",
    note: "Only non-PII hardware/vendor/product strings leave the LAN during internet lookups.",
  },
  themeToggle: {
    title: "COLOR THEME",
    body: "Switch between Dark terminal mode and Bright daylight mode. Updates UI surfaces, graphs, and the native Windows title bar.",
  },
  licenseInfo: {
    title: "MIT LICENSE",
    body: "HomeSOC is open-source software released under the MIT License — Copyright (c) 2026 Guido Oswald. Click to view the full license text.",
  },
  viewWatchdog: {
    title: "VIEW :: 04: WATCHDOG",
    body: "Real-time LAN & router watchdogs: ARP/gateway spoof guard, router UPnP IGD port-forward audit, DNS & hosts file guard, and rogue DHCP server detection.",
    note: "Hotkey: [g]. Automatic checks run locally every 5s (UPnP LAN every 60s).",
  },
  guardMetric: {
    title: "REAL-TIME GUARD STATUS",
    body: "Live summary from 04: WATCHDOG across ARP spoofing, UPnP port forwards, DNS/hosts integrity, and rogue DHCP monitoring. Click to open Watchdog.",
  },
  watchdogArp: {
    title: "ARP / GATEWAY SPOOF GUARD",
    body: "Reads Windows' kernel ARP neighbor table every 5 seconds with zero packets sent. Flags gateway MAC changes (MITM risk) and single MACs claiming multiple IPs.",
  },
  watchdogUpnp: {
    title: "ROUTER UPnP IGD PORT FORWARDS",
    body: "Discovers your router's InternetGatewayDevice over RFC1918 LAN every 60 seconds and lists active UPnP port forwards. You can delete suspicious rules immediately.",
  },
  watchdogDns: {
    title: "DNS & HOSTS FILE GUARD",
    body: "Monitors your physical adapter's DNS servers (VPN-aware) and Windows hosts file SHA-256 & entries every 5 seconds strictly locally.",
  },
  watchdogVerifyDns: {
    title: "CLICK-ONLY DOH DNS VERIFICATION",
    body: "Only when clicked, compares your local DNS resolver against Cloudflare/Quad9 DoH for fixed-IP canary domains and tests for NXDOMAIN hijacking.",
    note: "Never runs automatically in the background.",
  },
  watchdogDhcp: {
    title: "ROGUE DHCP SERVER GUARD",
    body: "Monitors your adapter's DHCPv4 server and passive UDP/67 DHCP Option 54 broadcasts to spot unauthorized DHCP servers on the LAN.",
  },
  watchdogProbeDhcp: {
    title: "ACTIVE DHCPDISCOVER PROBE",
    body: "Broadcasts a single synthetic DHCPDISCOVER to detect quiet rogue DHCP servers. Falls back cleanly if Windows DHCP Client holds UDP/68.",
  },
  watchdogToast: {
    title: "WINDOWS TOAST NOTIFICATIONS",
    body: "Toggle native Windows 11 toast notifications for HIGH-severity watchdog alerts (5-minute cooldown per alert type).",
  },
  rateStore: {
    title: "RATE IN MICROSOFT STORE",
    body: "Enjoying HomeSOC? Open the Microsoft Store review page (Store ID: 9NFLDWLSMKF4) to leave a rating or feedback.",
  },
};
