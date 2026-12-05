use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::Duration;

use reqwest::Client;
use tokio::sync::OnceCell;

use crate::investigator::{fetch_duckduckgo, fetch_wikipedia};
use crate::models::{
    DeepInvestigationRequest, HttpDeepFingerprint, OnlineMacLookup, PortInfo, PortInsight,
    SmbInfo, WebIntelItem, WsDiscoveryInfo,
};

#[derive(Debug, Clone, Default)]
pub struct PortRegistryCache {
    pub iana_tcp: HashMap<u16, (String, String)>,
    pub nmap_tcp: HashMap<u16, (String, Option<String>)>,
}

static REGISTRY_CACHE: OnceLock<OnceCell<PortRegistryCache>> = OnceLock::new();

fn registry_cell() -> &'static OnceCell<PortRegistryCache> {
    REGISTRY_CACHE.get_or_init(OnceCell::new)
}

async fn get_or_fetch_registries(client: &Client, notes: &mut Vec<String>) -> PortRegistryCache {
    registry_cell()
        .get_or_init(|| async {
            let (iana_res, nmap_res) =
                tokio::join!(fetch_iana_tcp_registry(client), fetch_nmap_tcp_registry(client));
            PortRegistryCache {
                iana_tcp: iana_res.unwrap_or_default(),
                nmap_tcp: nmap_res.unwrap_or_default(),
            }
        })
        .await
        .clone()
        .tap_empty_note(notes)
}

trait RegistryNotesExt {
    fn tap_empty_note(self, notes: &mut Vec<String>) -> Self;
}

impl RegistryNotesExt for PortRegistryCache {
    fn tap_empty_note(self, notes: &mut Vec<String>) -> Self {
        if self.iana_tcp.is_empty() && self.nmap_tcp.is_empty() {
            notes.push(
                "Online IANA/Nmap port registries unavailable (offline or timed out); used local heuristics & probed signatures."
                    .to_string(),
            );
        }
        self
    }
}

async fn fetch_iana_tcp_registry(client: &Client) -> Option<HashMap<u16, (String, String)>> {
    let url = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv";
    let resp = tokio::time::timeout(Duration::from_secs(8), client.get(url).send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = tokio::time::timeout(Duration::from_secs(8), resp.text())
        .await
        .ok()?
        .ok()?;
    let map = parse_iana_csv(&body);
    if map.is_empty() {
        None
    } else {
        Some(map)
    }
}

async fn fetch_nmap_tcp_registry(
    client: &Client,
) -> Option<HashMap<u16, (String, Option<String>)>> {
    let url = "https://raw.githubusercontent.com/nmap/nmap/master/nmap-services";
    let resp = tokio::time::timeout(Duration::from_secs(8), client.get(url).send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = tokio::time::timeout(Duration::from_secs(8), resp.text())
        .await
        .ok()?
        .ok()?;
    let map = parse_nmap_services(&body);
    if map.is_empty() {
        None
    } else {
        Some(map)
    }
}

fn parse_csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::with_capacity(6);
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            fields.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    fields.push(cur.trim().to_string());
    fields
}

/// Parses IANA `service-names-port-numbers.csv` into `port -> (service_name, description)` for TCP.
pub fn parse_iana_csv(csv_text: &str) -> HashMap<u16, (String, String)> {
    let mut out = HashMap::new();
    for (idx, raw_line) in csv_text.lines().enumerate() {
        if idx == 0 || raw_line.trim().is_empty() {
            continue;
        }
        let cols = parse_csv_fields(raw_line);
        if cols.len() < 4 {
            continue;
        }
        let svc = cols[0].trim();
        let port_str = cols[1].trim();
        let proto = cols[2].trim();
        let descr = cols[3].trim();

        if !proto.eq_ignore_ascii_case("tcp") {
            continue;
        }
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let descr_lower = descr.to_ascii_lowercase();
        if descr_lower == "unassigned" || descr_lower == "reserved" {
            continue;
        }
        if svc.is_empty() && descr.is_empty() {
            continue;
        }
        let clean_svc = if svc.is_empty() {
            descr.chars().take(40).collect::<String>()
        } else {
            svc.to_string()
        };
        let clean_descr = if descr.is_empty() {
            clean_svc.clone()
        } else {
            descr.chars().take(180).collect::<String>()
        };
        out.entry(port).or_insert((clean_svc, clean_descr));
    }
    out
}

/// Parses Nmap `nmap-services` into `port -> (service_name, optional_comment)` for TCP.
pub fn parse_nmap_services(text: &str) -> HashMap<u16, (String, Option<String>)> {
    let mut out = HashMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (main_part, comment) = match line.split_once('#') {
            Some((m, c)) => {
                let trimmed = c.trim();
                let clean = trimmed
                    .split("http://")
                    .next()
                    .and_then(|s| s.split("https://").next())
                    .unwrap_or(trimmed)
                    .trim_end_matches(|ch: char| ch == '-' || ch == ' ' || ch == '|')
                    .trim();
                (
                    m.trim(),
                    if clean.is_empty() {
                        None
                    } else {
                        Some(clean.chars().take(160).collect())
                    },
                )
            }
            None => (line, None),
        };
        let mut parts = main_part.split_whitespace();
        let Some(svc) = parts.next() else {
            continue;
        };
        let Some(port_proto) = parts.next() else {
            continue;
        };
        if svc.eq_ignore_ascii_case("unknown") {
            continue;
        }
        let Some((p_str, proto)) = port_proto.split_once('/') else {
            continue;
        };
        if !proto.eq_ignore_ascii_case("tcp") {
            continue;
        }
        let Ok(port) = p_str.parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        out.entry(port).or_insert((svc.to_string(), comment));
    }
    out
}

fn extract_port_from_url(raw_url: &str) -> Option<u16> {
    let after_scheme = raw_url.split("://").nth(1).unwrap_or(raw_url);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let (_, port_part) = host_port.rsplit_once(':')?;
    port_part.trim().parse::<u16>().ok()
}

fn friendly_mdns_usage(service_type: &str) -> (&'static str, &'static str) {
    let s = service_type.to_ascii_lowercase();
    if s.contains("_airplay") {
        ("Apple AirPlay Receiver", "Receives wireless audio/video streaming from Apple devices.")
    } else if s.contains("_raop") {
        ("AirPlay / RAOP Audio", "Streams synchronized AirPlay audio (Remote Audio Output Protocol).")
    } else if s.contains("_hap") {
        ("Apple HomeKit Accessory", "Controls smart-home state via Apple HomeKit Accessory Protocol.")
    } else if s.contains("_companion-link") {
        ("Apple Companion Link", "Handles Continuity, Handoff, and remote control between Apple devices.")
    } else if s.contains("_googlecast") {
        ("Google Cast / Chromecast", "Receives media casting sessions and playback commands on the LAN.")
    } else if s.contains("_esphomelib") {
        ("ESPHome Native API", "Streams microcontroller sensor telemetry and Home Assistant automation controls.")
    } else if s.contains("_home-assistant") {
        ("Home Assistant Hub", "Serves smart-home automation dashboards and local IoT integrations.")
    } else if s.contains("_spotify-connect") {
        ("Spotify Connect Endpoint", "Allows LAN handoff of Spotify playback onto this speaker or receiver.")
    } else if s.contains("_ipp") || s.contains("_printer") || s.contains("_pdl-datastream") {
        ("mDNS Network Printer", "Accepts network print jobs and advertises printer capabilities.")
    } else if s.contains("_smb") || s.contains("_afpovertcp") {
        ("LAN File Sharing", "Serves shared folders and backups over SMB/AFP.")
    } else if s.contains("_http") || s.contains("_https") {
        ("Advertised Web Service", "Exposes a local HTTP/HTTPS web interface discovered via mDNS.")
    } else if s.contains("_ssh") || s.contains("_sftp") {
        ("SSH / SFTP Server", "Provides encrypted remote shell login and secure file transfers.")
    } else {
        ("mDNS-Advertised Service", "Locally announced Bonjour/ZeroConf network endpoint.")
    }
}

struct PortContext<'a> {
    vendor_lower: String,
    os_lower: String,
    port_set: HashSet<u16>,
    upnp_ports: HashMap<u16, &'static str>,
    wsd_ports: HashSet<u16>,
    req: &'a DeepInvestigationRequest,
    http_by_port: HashMap<u16, &'a HttpDeepFingerprint>,
    smb: Option<&'a SmbInfo>,
}

fn identify_from_live_evidence(
    p: &PortInfo,
    ctx: &PortContext<'_>,
) -> Option<(String, String, u8, String, Vec<String>)> {
    let mut evidence = Vec::new();

    // 1a. Exact mDNS port match (handles dynamic ephemeral ports)
    if let Some(svc) = ctx.req.mdns_services.iter().find(|s| s.port == p.port) {
        let (guess, usage) = friendly_mdns_usage(&svc.service_type);
        evidence.push(format!(
            "mDNS announced {}:{} ({})",
            svc.instance_name, svc.port, svc.service_type
        ));
        return Some((
            guess.to_string(),
            usage.to_string(),
            94,
            "mdns_match".to_string(),
            evidence,
        ));
    }

    // 1b. UPnP or WS-Discovery advertised URL port
    if let Some(kind) = ctx.upnp_ports.get(&p.port) {
        evidence.push(format!("UPnP SSDP advertised this port as {kind}"));
        let title_suffix = p
            .http_title
            .as_deref()
            .map(|t| format!(" (title: {t})"))
            .unwrap_or_default();
        return Some((
            format!("UPnP {kind}"),
            format!(
                "Serves UPnP / DLNA device metadata or configuration UI{title_suffix}."
            ),
            92,
            "upnp_match".to_string(),
            evidence,
        ));
    }
    if ctx.wsd_ports.contains(&p.port) {
        evidence.push("WS-Discovery / ONVIF XAddrs explicitly advertises this port".to_string());
        return Some((
            "ONVIF / WS-Discovery Device API".to_string(),
            "Handles IP camera video configuration, PTZ, and ONVIF profile management."
                .to_string(),
            93,
            "upnp_match".to_string(),
            evidence,
        ));
    }

    // 1c. Live SMB2 handshake
    if p.port == 445 {
        if let Some(smb) = ctx.smb {
            evidence.push(format!("SMB2 handshake succeeded ({})", smb.dialect));
            return Some((
                format!("SMB File Server ({})", smb.dialect),
                "Provides Windows/Samba shared folders, printers, and named-pipe IPC on the LAN."
                    .to_string(),
                96,
                "live_probe".to_string(),
                evidence,
            ));
        }
    }

    // 1d. HTTP deep fingerprint / HTTP title / Server header
    let fp = ctx.http_by_port.get(&p.port).copied();
    let http_server = fp.and_then(|f| f.server.as_deref()).or(p.http_server.as_deref());
    let http_title = fp.and_then(|f| f.title.as_deref()).or(p.http_title.as_deref());
    let generator = fp.and_then(|f| f.generator.as_deref());
    let www_auth = fp.and_then(|f| f.www_authenticate.as_deref());
    let has_http = p.http_status.is_some() || fp.and_then(|f| f.status).is_some();

    if has_http || p.tls.is_some() {
        let combined = format!(
            "{} {} {} {} {}",
            http_title.unwrap_or(""),
            http_server.unwrap_or(""),
            generator.unwrap_or(""),
            www_auth.unwrap_or(""),
            p.tls
                .as_ref()
                .and_then(|t| t.subject_org.as_deref().or(t.subject_cn.as_deref()))
                .unwrap_or("")
        )
        .to_ascii_lowercase();

        let (guess, usage, conf): (Option<&str>, Option<&str>, u8) = if combined.contains("home assistant") {
            (Some("Home Assistant Web UI"), Some("Primary smart-home automation control dashboard and REST/WebSocket API."), 95)
        } else if combined.contains("proxmox") {
            (Some("Proxmox VE Console"), Some("Virtualization hypervisor web administration console for VMs and LXC containers."), 95)
        } else if combined.contains("synology") || combined.contains("diskstation") {
            (Some("Synology DSM Web UI"), Some("NAS operating system administration interface, file station, and backup manager."), 95)
        } else if combined.contains("truenas") || combined.contains("freenas") {
            (Some("TrueNAS Storage UI"), Some("ZFS storage appliance web administration dashboard."), 94)
        } else if combined.contains("unifi") {
            (Some("Ubiquiti UniFi Controller"), Some("Manages UniFi access points, switches, and gateway firewall rules."), 94)
        } else if combined.contains("fritz!box") || combined.contains("avm") {
            (Some("AVM FRITZ!Box Admin UI"), Some("Router/gateway configuration portal for Wi-Fi, DSL/fiber WAN, and DECT telephony."), 94)
        } else if combined.contains("pi-hole") || combined.contains("pihole") {
            (Some("Pi-hole Admin Console"), Some("Network-wide DNS ad-blocker dashboard and query log interface."), 94)
        } else if combined.contains("hikvision") || combined.contains("dahua") || combined.contains("reolink") || combined.contains("axis") || combined.contains("ipcam") {
            (Some("IP Camera Web Dashboard"), Some("Serves live camera preview, RTSP stream settings, and motion/recording configuration."), 93)
        } else if combined.contains("plex") {
            (Some("Plex Media Server Web API"), Some("Streams indexed movies/music and serves Plex client metadata."), 94)
        } else if combined.contains("jellyfin") || combined.contains("emby") {
            (Some("Jellyfin / Emby Media UI"), Some("Self-hosted media library web interface and streaming API."), 94)
        } else if combined.contains("cups") {
            (Some("CUPS Printing Web Interface"), Some("Manages print queues, driver configuration, and IPP jobs."), 93)
        } else if combined.contains("grafana") {
            (Some("Grafana Monitoring UI"), Some("Visualizes time-series metrics and system telemetry dashboards."), 93)
        } else if combined.contains("portainer") {
            (Some("Portainer Container UI"), Some("Manages Docker containers, stacks, and volumes via web GUI."), 93)
        } else if combined.contains("sonos") {
            (Some("Sonos Speaker Control HTTP"), Some("Handles Sonos UPnP/SOAP playback grouping, queue control, and diagnostics."), 92)
        } else {
            (None, None, 0)
        };

        if let (Some(g), Some(u)) = (guess, usage) {
            if let Some(t) = http_title {
                evidence.push(format!("HTTP <title>: \"{t}\""));
            }
            if let Some(s) = http_server {
                evidence.push(format!("HTTP Server header: {s}"));
            }
            return Some((g.to_string(), u.to_string(), conf, "live_probe".to_string(), evidence));
        }

        // Generic live HTTP / TLS port with real response headers or title
        if let Some(t) = http_title {
            evidence.push(format!("HTTP <title>: \"{t}\""));
        }
        if let Some(s) = http_server {
            evidence.push(format!("HTTP Server: {s}"));
        }
        if let Some(auth) = www_auth {
            evidence.push(format!("WWW-Authenticate: {auth}"));
        }
        if let Some(tls) = &p.tls {
            if let Some(cn) = tls.subject_cn.as_deref() {
                evidence.push(format!("TLS CN: {cn}"));
            }
        }
        if !evidence.is_empty() {
            let scheme = if p.tls.is_some() { "HTTPS" } else { "HTTP" };
            let guess_name = if let Some(t) = http_title {
                format!("{scheme} App ({t})")
            } else if let Some(s) = http_server {
                format!("{scheme} Server ({s})")
            } else {
                format!("{scheme} TLS Endpoint")
            };
            return Some((
                guess_name,
                format!(
                    "Responded to live {scheme} probe on port {}; likely a web UI, management console, or REST API.",
                    p.port
                ),
                89,
                "live_probe".to_string(),
                evidence,
            ));
        }
    }

    // 1e. Live raw socket banner detection
    if let Some(banner) = p.banner.as_deref() {
        let bl = banner.to_ascii_lowercase();
        evidence.push(format!("Socket banner: {banner}"));
        if banner.starts_with("SSH-") {
            return Some((
                format!("SSH Server ({banner})"),
                "Provides encrypted remote shell login, SFTP file transfer, and port forwarding."
                    .to_string(),
                96,
                "live_probe".to_string(),
                evidence,
            ));
        }
        if banner.starts_with("RTSP/") {
            return Some((
                "RTSP Media Streamer".to_string(),
                "Streams live H.264/H.265 video/audio feeds (typical of IP cameras and NVRs)."
                    .to_string(),
                95,
                "live_probe".to_string(),
                evidence,
            ));
        }
        if banner.starts_with("RFB ") {
            return Some((
                format!("VNC Remote Desktop ({banner})"),
                "Exposes graphical screen sharing over the Remote Framebuffer protocol."
                    .to_string(),
                95,
                "live_probe".to_string(),
                evidence,
            ));
        }
        if bl.contains("mariadb") || bl.contains("mysql") {
            return Some((
                "MySQL / MariaDB Server".to_string(),
                "Relational database engine handling SQL queries from apps or local services."
                    .to_string(),
                93,
                "live_probe".to_string(),
                evidence,
            ));
        }
        if banner.starts_with("220 ") && (bl.contains("ftp") || p.port == 21) {
            return Some((
                "FTP File Server".to_string(),
                "Transfers files in cleartext (upgrade to SFTP/FTPS if used outside isolated devices)."
                    .to_string(),
                92,
                "live_probe".to_string(),
                evidence,
            ));
        }
        if banner.starts_with("220 ") && (bl.contains("smtp") || bl.contains("esmtp")) {
            return Some((
                "SMTP Mail Transfer Agent".to_string(),
                "Relays or receives email messages and alert notifications.".to_string(),
                92,
                "live_probe".to_string(),
                evidence,
            ));
        }
        return Some((
            format!("Bannered Service on :{}", p.port),
            format!("Service returned live banner '{banner}'."),
            86,
            "live_probe".to_string(),
            evidence,
        ));
    }

    None
}

fn curated_lan_guess(
    port: u16,
    ctx: &PortContext<'_>,
) -> Option<(&'static str, &'static str, u8, Vec<String>)> {
    let is_windows = ctx.os_lower.contains("windows")
        || ctx.port_set.contains(&135)
        || ctx.port_set.contains(&445)
        || ctx.port_set.contains(&3389);
    let is_apple = ctx.vendor_lower.contains("apple") || ctx.port_set.contains(&62078);
    let is_sonos = ctx.vendor_lower.contains("sonos");
    let is_synology = ctx.vendor_lower.contains("synology");
    let is_camera_vendor = ctx.vendor_lower.contains("hikvision")
        || ctx.vendor_lower.contains("dahua")
        || ctx.vendor_lower.contains("reolink")
        || ctx.vendor_lower.contains("axis")
        || ctx.vendor_lower.contains("amcrest")
        || !ctx.wsd_ports.is_empty();

    let mut ev = Vec::new();

    match port {
        20 | 21 => Some(("FTP File Transfer", "Legacy unencrypted file upload/download server.", 84, ev)),
        22 => Some(("SSH / SFTP Remote Shell", "Encrypted command-line administration, SCP/SFTP transfer, and SSH tunnels.", 86, ev)),
        23 => Some(("Telnet Remote Shell", "Unencrypted CLI shell (high security risk on modern LANs).", 85, ev)),
        25 => Some(("SMTP Mail Relay", "Outgoing or internal email relay server (often used for alerts on NAS/printers).", 83, ev)),
        49 => Some(("TACACS+ Auth Server", "Centralized network device authentication and command accounting.", 78, ev)),
        53 => Some(("DNS Resolver / Server", "Resolves domain names on the LAN (typical on routers, Pi-hole, or AD controllers).", 86, ev)),
        80 | 8080 | 8000 | 8081 => Some(("HTTP Web Server / Admin UI", "Serves device configuration pages, dashboards, or local REST APIs.", 80, ev)),
        88 => Some(("Kerberos Authentication", "Windows Active Directory / enterprise SSO ticket authentication.", 82, ev)),
        110 => Some(("POP3 Mail Retrieval", "Unencrypted mailbox download service.", 82, ev)),
        111 => Some(("ONC RPC / Portmapper", "Coordinates NFS file shares and Unix RPC services.", 80, ev)),
        135 => Some(("Windows MS-RPC Endpoint Mapper", "Directs Windows DCOM, WMI, and management RPC calls to dynamic ports.", 85, ev)),
        139 => Some(("NetBIOS Session Service", "Legacy Windows/Samba SMB over NetBIOS file and printer sharing.", 84, ev)),
        143 => Some(("IMAP Mail Access", "Unencrypted email folder synchronization.", 82, ev)),
        389 => Some(("LDAP Directory", "Queries Active Directory or OpenLDAP users, groups, and address books.", 82, ev)),
        443 | 8443 | 9443 | 4443 => Some(("HTTPS Encrypted Web UI / API", "TLS-encrypted management console, dashboard, or REST API.", 81, ev)),
        445 => Some(("SMB / CIFS File Sharing", "Shares folders, network drives, and printers on Windows, macOS, and NAS.", 85, ev)),
        465 | 587 => Some(("SMTP Mail Submission (TLS)", "Authenticated encrypted mail submission.", 82, ev)),
        515 => Some(("LPD Line Printer Daemon", "Legacy TCP print spooler used by network printers and print servers.", 83, ev)),
        548 => Some(("Apple Filing Protocol (AFP)", "Legacy macOS / Time Machine network file sharing.", 84, ev)),
        554 | 8554 => Some(("RTSP Video / Audio Stream", "Streams real-time H.264/H.265 video feeds from IP cameras, NVRs, or media servers.", 85, ev)),
        631 => Some(("IPP / CUPS Printing", "Internet Printing Protocol endpoint for AirPrint, driverless printing, and CUPS admin.", 86, ev)),
        636 => Some(("LDAPS Encrypted Directory", "TLS-secured LDAP authentication and directory queries.", 83, ev)),
        873 => Some(("rsync File Sync", "High-speed incremental file synchronization and NAS backup daemon.", 82, ev)),
        902 => Some(("VMware ESXi / Workstation Auth", "VMware hypervisor remote console and VM management transport.", 83, ev)),
        993 => Some(("IMAPS Encrypted Mail", "TLS-encrypted email synchronization.", 84, ev)),
        995 => Some(("POP3S Encrypted Mail", "TLS-encrypted POP3 mail download.", 84, ev)),
        1080 => Some(("SOCKS Proxy", "TCP/UDP traffic forwarding proxy.", 80, ev)),
        1400 => {
            if is_sonos || ctx.port_set.contains(&1443) {
                ev.push("Matches Sonos speaker ecosystem / HTTP port 1400".to_string());
                Some(("Sonos Speaker UPnP / HTTP API", "Primary Sonos device control, zone grouping, and media metadata interface.", 88, ev))
            } else {
                Some(("Sonos Speaker Control (or Legacy CAD)", "Almost always Sonos UPnP/HTTP on home LANs (IANA legacy listing: Cadkey).", 74, ev))
            }
        }
        1433 => Some(("Microsoft SQL Server", "TDS relational database listener.", 83, ev)),
        1521 => Some(("Oracle Database Listener", "Oracle RDBMS client connection broker.", 82, ev)),
        1716 => Some(("KDE Connect / GSConnect", "Pairs Linux/Android devices for clipboard sharing, notifications, and remote input.", 83, ev)),
        1723 => Some(("PPTP VPN Server", "Legacy Point-to-Point Tunneling Protocol VPN (weak encryption by modern standards).", 82, ev)),
        1883 => Some(("MQTT IoT Broker (Unencrypted)", "Publish-subscribe messaging bus for smart-home sensors and ESPHome/Tasmota devices.", 86, ev)),
        1900 => Some(("UPnP / SSDP Service Port", "Used by routers, smart TVs, and media boxes for device discovery and control.", 80, ev)),
        2049 => Some(("NFS Network File System", "Mounts shared Linux/NAS storage directories over the network.", 85, ev)),
        2181 => Some(("Apache ZooKeeper", "Distributed configuration and cluster coordination service.", 80, ev)),
        2375 => Some(("Docker Engine API (Unencrypted)", "Remote container management daemon — critical exposure if reachable without TLS.", 88, ev)),
        2376 => Some(("Docker Engine API (TLS)", "TLS-secured remote Docker daemon API.", 85, ev)),
        2869 => Some(("Windows ICSLAP / UPnP Eventing", "Microsoft SSDP/UPnP HTTP device eventing and media renderer control.", 82, ev)),
        3000 => Some(("Grafana / AdGuard / Dev Web UI", "Common web dashboard port for Grafana, AdGuard Home, or Node/Rails dev servers.", 76, ev)),
        3128 => Some(("Squid / HTTP Forward Proxy", "Caches or filters outbound HTTP/HTTPS web requests.", 80, ev)),
        3260 => Some(("iSCSI Block Storage Target", "Exposes SAN/NAS disk LUNs over TCP to hypervisors or servers.", 84, ev)),
        3268 => Some(("Active Directory Global Catalog", "Fast forest-wide LDAP directory searches on Windows domain controllers.", 84, ev)),
        3306 => Some(("MySQL / MariaDB Database", "Relational SQL database server for web apps and self-hosted stacks.", 85, ev)),
        3389 => Some(("Microsoft RDP Remote Desktop", "Graphical remote login to Windows or xrdp Linux hosts.", 87, ev)),
        3478 => Some(("STUN / TURN NAT Traversal", "Helps VoIP, UniFi Inform, or WebRTC peers discover public IP/port mappings.", 80, ev)),
        3689 => Some(("DAAP / iTunes / AirPlay Audio", "Streams local music libraries and AirPlay audio metadata.", 80, ev)),
        5000 => {
            if is_synology || ctx.port_set.contains(&5001) {
                ev.push("Paired with 5001 or Synology vendor".to_string());
                Some(("Synology DSM (HTTP)", "Synology NAS web interface and mobile app API.", 87, ev))
            } else if is_apple {
                ev.push("Apple vendor with AirPlay Receiver port 5000".to_string());
                Some(("Apple AirPlay Receiver", "macOS / Apple TV AirPlay streaming control channel (macOS Monterey+).", 84, ev))
            } else {
                Some(("UPnP / Synology DSM / AirPlay / Flask", "Shared default port for Synology DSM, macOS AirPlay receiver, UPnP, or Python dev APIs.", 74, ev))
            }
        }
        5001 => Some(("Synology DSM (HTTPS)", "Encrypted Synology NAS administration UI (or iperf3 bandwidth test server).", 82, ev)),
        5040 => {
            if is_windows {
                ev.push("Matches Windows host profile (Connected Devices Platform)".to_string());
            }
            Some(("Windows CDP User Service", "Microsoft Connected Devices Platform used for cross-device Nearby Share and Phone Link.", 82, ev))
        }
        5060 => Some(("SIP VoIP Signaling", "Establishes IP phone calls and intercom sessions.", 83, ev)),
        5222 => Some(("XMPP Chat / Device Signaling", "Extensible Messaging and Presence Protocol (chat, IoT cloud relays, push signaling).", 79, ev)),
        5357 => Some(("Windows WSDAPI (Web Services on Devices)", "Allows Windows to discover and inspect printers, scanners, and PCs over HTTP.", 85, ev)),
        5432 => Some(("PostgreSQL Database", "Relational SQL database engine used by apps, Home Assistant, or analytics tools.", 86, ev)),
        5555 => Some(("Android ADB over TCP", "Android Debug Bridge shell access (used on Fire TV, Shield, rooted phones, or dev boxes).", 84, ev)),
        5601 => Some(("Kibana Analytics Dashboard", "Web UI for exploring Elasticsearch logs and security events.", 83, ev)),
        5800 => Some(("VNC Java/Web Applet", "Serves VNC remote screen viewer over HTTP.", 80, ev)),
        5900 => Some(("VNC / Apple Screen Sharing", "Remote graphical desktop control via RFB protocol.", 85, ev)),
        5985 => Some(("Windows WinRM (HTTP)", "PowerShell remoting and Windows Remote Management API.", 85, ev)),
        5986 => Some(("Windows WinRM (HTTPS)", "Encrypted PowerShell remoting and management API.", 85, ev)),
        6053 => Some(("ESPHome Native API", "Direct protobuf telemetry and automation bridge between ESPHome microcontrollers and Home Assistant.", 86, ev)),
        6379 => Some(("Redis In-Memory Store", "Fast key-value cache and message broker.", 86, ev)),
        6443 => Some(("Kubernetes API Server", "Primary HTTPS control-plane API for k8s / k3s clusters.", 84, ev)),
        6668 => {
            if ctx.vendor_lower.contains("tuya") || ctx.vendor_lower.contains("espressif") || ctx.vendor_lower.contains("beken") {
                ev.push("Matches Wi-Fi smart plug/bulb MCU vendor".to_string());
                Some(("Tuya Smart IoT Local Protocol", "Encrypted local control socket for Tuya / Smart Life bulbs, plugs, and switches.", 86, ev))
            } else {
                Some(("Tuya Local IoT / IRC", "Used by Tuya smart-home devices on home Wi-Fi LANs (or legacy IRC).", 73, ev))
            }
        }
        7000 | 7100 => {
            if is_apple {
                ev.push("Apple vendor match".to_string());
                Some(("Apple AirPlay Streaming", "Receives AirPlay 2 screen mirroring and audio streams.", 87, ev))
            } else {
                Some(("AirPlay / Media Cast / Cassandra", "Commonly Apple AirPlay receiver or media streaming service on home LANs.", 74, ev))
            }
        }
        7070 => Some(("AnyDesk / RTSP Relay", "AnyDesk remote desktop listener or secondary RTSP streaming port.", 76, ev)),
        7680 => {
            if is_windows {
                ev.push("Matches Windows host profile (Delivery Optimization)".to_string());
            }
            Some(("Windows Delivery Optimization (WUDO)", "Peer-to-peer LAN caching for Windows Update packages and Microsoft Store apps.", 84, ev))
        }
        8006 => Some(("Proxmox VE Web Console", "Virtual machine and container hypervisor web administration interface.", 87, ev)),
        8008 => Some(("HTTP Alt / Google Cast Control", "Chromecast / Nest device setup and web diagnostics (or HTTP alternate).", 80, ev)),
        8009 => {
            if ctx.vendor_lower.contains("google") || ctx.port_set.contains(&8008) || ctx.port_set.contains(&8443) {
                ev.push("Paired with Google Cast port 8008 / Google vendor".to_string());
                Some(("Google Cast / Chromecast TLS", "Encrypted Cast v2 control channel for Chromecast, Nest Hub, and Google TV.", 87, ev))
            } else {
                Some(("Google Cast v2 / Apache AJP13", "Google Cast control channel on consumer LANs, or Tomcat AJP13 connector on Java servers.", 74, ev))
            }
        }
        8096 | 8920 => Some(("Jellyfin / Emby Media Server", "Streams local video/music libraries and serves client apps.", 84, ev)),
        8123 => Some(("Home Assistant Web / API", "Smart-home hub dashboard, automation engine, and REST/WebSocket gateway.", 86, ev)),
        8200 => Some(("MiniDLNA / HashiCorp Vault", "DLNA UPnP media server on NAS/routers, or Vault secrets API.", 76, ev)),
        8384 => Some(("Syncthing Web GUI", "Local configuration console for peer-to-peer file synchronization.", 83, ev)),
        8883 => Some(("MQTT over TLS", "Encrypted smart-home sensor and IoT broker communication.", 86, ev)),
        8899 => Some(("ONVIF Device Discovery / Control", "Secondary ONVIF web service port common on Chinese IP cameras and NVRs.", 80, ev)),
        9000 => Some(("Portainer / PHP-FPM / Squeezebox", "Container management UI, FastCGI backend, or Logitech Media Server.", 74, ev)),
        9090 => Some(("Cockpit / Prometheus / Router Admin", "Linux Cockpit web console, Prometheus metrics server, or embedded device admin UI.", 76, ev)),
        9100 => Some(("RAW Network Printing (JetDirect)", "Receives raw PostScript/PCL/PDF print jobs directly from computers.", 87, ev)),
        9200 => Some(("Elasticsearch REST API", "Full-text search and log indexing HTTP interface.", 84, ev)),
        9999 => Some(("TP-Link Kasa Local Control", "Local LAN JSON protocol for TP-Link Kasa smart plugs and bulbs (or custom Telnet/admin).", 76, ev)),
        10000 => Some(("Webmin / NDMP", "Linux Webmin admin panel or enterprise NAS backup data protocol.", 78, ev)),
        10243 => Some(("Windows Media Player Network Sharing", "Serves Windows DLNA audio/video libraries to TVs and speakers.", 83, ev)),
        19132 => Some(("Minecraft Bedrock Server", "Local multiplayer game server for Bedrock/mobile/console clients.", 80, ev)),
        22000 => Some(("Syncthing Sync Protocol", "Encrypted peer-to-peer block transfer between Syncthing nodes.", 85, ev)),
        25565 => Some(("Minecraft Java Server", "Multiplayer world listener for Minecraft Java Edition.", 85, ev)),
        27015 | 27036 => Some(("Steam In-Home Streaming / Source", "Valve Steam Remote Play / LAN game discovery and streaming.", 82, ev)),
        27017 => Some(("MongoDB Database", "NoSQL document database listener.", 86, ev)),
        32400 => Some(("Plex Media Server", "Primary HTTP/HTTPS API and streaming engine for Plex clients.", 88, ev)),
        34567 => Some(("XMeye / Sofia DVR Camera Protocol", "Proprietary binary remote viewing & admin protocol used by Xiongmai OEM CCTV DVRs/cameras.", 85, ev)),
        37777 => {
            if is_camera_vendor {
                ev.push("Confirmed by camera/NVR host profile".to_string());
            }
            Some(("Dahua IP Camera / NVR Protocol", "Dahua Technology private TCP service for live video, playback, and mobile P2P/NVR control.", 86, ev))
        }
        51820 => Some(("WireGuard VPN", "Fast modern kernel VPN tunnel (typically UDP, occasionally TCP relay).", 78, ev)),
        55443 => Some(("Yeelight Smart Bulb LAN Control", "JSON-over-TCP local LAN control API for Xiaomi/Yeelight smart lighting.", 84, ev)),
        62078 => Some(("Apple iDevice Sync (lockdownd)", "Apple MobileDevice daemon handling Finder/iTunes Wi-Fi Sync, backups, and pairing.", 88, ev)),
        _ => None,
    }
}

fn is_relevant_port_intel(item: &WebIntelItem, port: u16, vendor_lower: &str) -> bool {
    let text = format!("{} {}", item.title, item.snippet).to_ascii_lowercase();
    let port_str = port.to_string();
    let keywords = [
        "tcp",
        "udp",
        "port ",
        "ports",
        "protocol",
        "service",
        "daemon",
        "server",
        "network",
        "socket",
        "iana",
        "camera",
        "nvr",
        "dahua",
        "hikvision",
        "synology",
        "sonos",
        "tuya",
        "apple",
        "windows",
        "streaming",
        "software",
    ];
    let has_port_num = text.contains(&port_str);
    let has_net_kw = keywords.iter().any(|k| text.contains(k));
    let has_vendor = !vendor_lower.is_empty() && text.contains(vendor_lower);
    has_port_num && (has_net_kw || has_vendor)
}

pub async fn analyze_open_ports(
    req: &DeepInvestigationRequest,
    open_ports: &[PortInfo],
    http_fingerprints: &[HttpDeepFingerprint],
    smb: Option<&SmbInfo>,
    ws_discovery: Option<&WsDiscoveryInfo>,
    os_hint: Option<&str>,
    mac_lookup: Option<&OnlineMacLookup>,
) -> (Vec<PortInsight>, Vec<String>) {
    let mut notes = Vec::new();
    if open_ports.is_empty() {
        return (Vec::new(), notes);
    }

    let client = match Client::builder()
        .user_agent("HomeSOC/0.1 (LAN Security Monitor)")
        .timeout(Duration::from_secs(6))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            notes.push(format!("Port intelligence HTTP client error: {e}"));
            return (Vec::new(), notes);
        }
    };

    let registries = get_or_fetch_registries(&client, &mut notes).await;

    let vendor_raw = mac_lookup
        .and_then(|m| m.company.as_deref())
        .or(req.vendor.as_deref())
        .unwrap_or("")
        .trim();
    let vendor_short = vendor_raw
        .split([',', '('])
        .next()
        .unwrap_or(vendor_raw)
        .trim();
    let vendor_lower = vendor_short.to_ascii_lowercase();
    let os_lower = os_hint.unwrap_or("").to_ascii_lowercase();

    let mut upnp_ports: HashMap<u16, &'static str> = HashMap::new();
    if let Some(u) = &req.upnp {
        if let Some(loc) = u.location.as_deref() {
            if let Some(p) = extract_port_from_url(loc) {
                upnp_ports.insert(p, "Device Description XML");
            }
        }
        if let Some(pres) = u.presentation_url.as_deref() {
            if let Some(p) = extract_port_from_url(pres) {
                upnp_ports.entry(p).or_insert("Web Presentation UI");
            }
        }
    }
    let mut wsd_ports = HashSet::new();
    if let Some(wsd) = ws_discovery {
        for xaddr in &wsd.xaddrs {
            if let Some(p) = extract_port_from_url(xaddr) {
                wsd_ports.insert(p);
            }
        }
    }

    let ctx = PortContext {
        vendor_lower: vendor_lower.clone(),
        os_lower,
        port_set: open_ports.iter().map(|p| p.port).collect(),
        upnp_ports,
        wsd_ports,
        req,
        http_by_port: http_fingerprints.iter().map(|f| (f.port, f)).collect(),
        smb,
    };

    let mut insights: Vec<PortInsight> = Vec::with_capacity(open_ports.len());
    let mut unresolved_indices: Vec<usize> = Vec::new();

    for p in open_ports {
        let iana_entry = registries.iana_tcp.get(&p.port);
        let nmap_entry = registries.nmap_tcp.get(&p.port);
        let iana_service = iana_entry.map(|(s, _)| s.clone());
        let iana_description = iana_entry.map(|(_, d)| d.clone());
        let nmap_service = nmap_entry.map(|(s, _)| s.clone());

        if let Some((guess, usage, conf, source, ev)) = identify_from_live_evidence(p, &ctx) {
            insights.push(PortInsight {
                port: p.port,
                protocol: p.protocol.clone(),
                best_guess: guess,
                likely_usage: usage,
                confidence: conf,
                source,
                iana_service,
                iana_description,
                nmap_service,
                evidence: ev,
                web_sources: Vec::new(),
            });
            continue;
        }

        if let Some((guess, usage, conf, mut ev)) = curated_lan_guess(p.port, &ctx) {
            if let Some(iana_s) = &iana_service {
                ev.push(format!("IANA: {iana_s}"));
            }
            insights.push(PortInsight {
                port: p.port,
                protocol: p.protocol.clone(),
                best_guess: guess.to_string(),
                likely_usage: usage.to_string(),
                confidence: conf,
                source: "curated_lan".to_string(),
                iana_service,
                iana_description,
                nmap_service,
                evidence: ev,
                web_sources: Vec::new(),
            });
            continue;
        }

        if let Some((nmap_s, nmap_comment)) = nmap_entry {
            let mut ev = vec![format!("Nmap service signature: {nmap_s}/tcp")];
            if let Some(iana_s) = &iana_service {
                ev.push(format!("IANA assignment: {iana_s}"));
            }
            let usage = nmap_comment
                .clone()
                .or_else(|| iana_description.clone())
                .unwrap_or_else(|| {
                    format!("Registered in Nmap services database under '{nmap_s}'.")
                });
            insights.push(PortInsight {
                port: p.port,
                protocol: p.protocol.clone(),
                best_guess: nmap_s.clone(),
                likely_usage: usage,
                confidence: 68,
                source: "nmap".to_string(),
                iana_service,
                iana_description,
                nmap_service,
                evidence: ev,
                web_sources: Vec::new(),
            });
            continue;
        }

        if let Some((iana_s, iana_d)) = iana_entry {
            insights.push(PortInsight {
                port: p.port,
                protocol: p.protocol.clone(),
                best_guess: iana_s.clone(),
                likely_usage: format!("IANA registered port: {iana_d}."),
                confidence: 64,
                source: "iana".to_string(),
                iana_service,
                iana_description,
                nmap_service,
                evidence: vec![format!("Official IANA assignment: {iana_s}")],
                web_sources: Vec::new(),
            });
            continue;
        }

        // Unresolved so far — queue for targeted internet lookup & heuristic fallback
        let idx = insights.len();
        unresolved_indices.push(idx);
        insights.push(PortInsight {
            port: p.port,
            protocol: p.protocol.clone(),
            best_guess: String::new(),
            likely_usage: String::new(),
            confidence: 0,
            source: "heuristic".to_string(),
            iana_service,
            iana_description,
            nmap_service,
            evidence: Vec::new(),
            web_sources: Vec::new(),
        });
    }

    // Layer 4: Targeted internet search for up to 6 still-unknown ports
    let web_targets: Vec<(usize, u16)> = unresolved_indices
        .iter()
        .copied()
        .take(6)
        .map(|idx| (idx, insights[idx].port))
        .collect();

    if !web_targets.is_empty() {
        let mut handles = Vec::with_capacity(web_targets.len());
        for (idx, port) in &web_targets {
            let c = client.clone();
            let v_short = vendor_short.to_string();
            let v_low = vendor_lower.clone();
            let p_num = *port;
            let i_num = *idx;
            let has_vendor = !v_short.is_empty() && v_low != "private / randomized";
            handles.push(tokio::spawn(async move {
                let q1 = format!("TCP port {p_num}");
                let q2 = format!("\"port {p_num}\"");
                let (ddg1, wp1) = tokio::join!(
                    fetch_duckduckgo(&c, &q1),
                    fetch_wikipedia(&c, &q2)
                );
                let mut combined = ddg1;
                combined.extend(wp1);
                if has_vendor {
                    let qv = format!("{v_short} port {p_num}");
                    let ddgv = fetch_duckduckgo(&c, &qv).await;
                    combined.extend(ddgv);
                }
                let relevant: Vec<WebIntelItem> = combined
                    .into_iter()
                    .filter(|item| is_relevant_port_intel(item, p_num, &v_low))
                    .take(3)
                    .collect();
                (i_num, relevant)
            }));
        }

        for h in handles {
            if let Ok((idx, hits)) = h.await {
                if !hits.is_empty() {
                    let first = &hits[0];
                    insights[idx].best_guess = first.title.clone();
                    insights[idx].likely_usage = first.snippet.clone();
                    insights[idx].confidence = 58;
                    insights[idx].source = "web_search".to_string();
                    insights[idx].evidence.push(format!(
                        "Online search match via {} ('{}')",
                        first.source, first.query
                    ));
                    insights[idx].web_sources = hits;
                }
            }
        }
    }

    // Layer 5: Context-aware heuristic fallback for any remaining unresolved ports
    for idx in unresolved_indices {
        if !insights[idx].best_guess.is_empty() {
            continue;
        }
        let port = insights[idx].port;
        let (guess, usage, conf, ev) = heuristic_fallback(port, &ctx);
        insights[idx].best_guess = guess;
        insights[idx].likely_usage = usage;
        insights[idx].confidence = conf;
        insights[idx].source = "heuristic".to_string();
        insights[idx].evidence.extend(ev);
    }

    (insights, notes)
}

fn heuristic_fallback(port: u16, ctx: &PortContext<'_>) -> (String, String, u8, Vec<String>) {
    let is_windows = ctx.os_lower.contains("windows")
        || ctx.port_set.contains(&135)
        || ctx.port_set.contains(&445);
    let is_apple = ctx.vendor_lower.contains("apple") || ctx.port_set.contains(&62078);
    let is_upnp_host = ctx.req.upnp.is_some() || ctx.port_set.contains(&1900);

    if port >= 49152 {
        if is_windows {
            return (
                "Windows Dynamic RPC / System Endpoint".to_string(),
                format!(
                    "Port {port} sits in the IANA dynamic/ephemeral range (49152–65535); on Windows hosts this is typically allocated by MS-RPC (paired with port 135), Hyper-V, or WinRM."
                ),
                48,
                vec!["Ephemeral range 49152-65535 on Windows host".to_string()],
            );
        }
        if is_apple {
            return (
                "Apple Ephemeral Continuity / AirPlay Port".to_string(),
                format!(
                    "Port {port} is in the dynamic ephemeral range on an Apple device; macOS/iOS routinely allocates dynamic high ports for AirPlay, Rapport, or AirDrop."
                ),
                45,
                vec!["Ephemeral range 49152-65535 on Apple hardware".to_string()],
            );
        }
        if is_upnp_host {
            return (
                "Dynamic UPnP / Ephemeral Device Port".to_string(),
                format!(
                    "Port {port} sits in the ephemeral range on a UPnP-capable device; often used by embedded UPnP control URLs, DLNA, or temporary RPC listeners."
                ),
                44,
                vec!["Ephemeral range 49152-65535 on UPnP device".to_string()],
            );
        }
        return (
            "Dynamic / Private Ephemeral Port".to_string(),
            format!(
                "Port {port} is unassigned in IANA (49152–65535 dynamic range) and returned no service banner or HTTP header."
            ),
            35,
            vec!["Unassigned ephemeral TCP range (49152-65535)".to_string()],
        );
    }

    (
        "Unregistered Vendor / Custom Service".to_string(),
        format!(
            "No IANA, Nmap, or web signature found for TCP port {port}. Likely a proprietary vendor protocol or custom local application."
        ),
        32,
        vec!["No standard registry or banner signature".to_string()],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{MdnsService, TrustStatus, UpnpInfo};

    #[test]
    fn parses_iana_csv_and_nmap_services() {
        let csv = "\
Service Name,Port Number,Transport Protocol,Description,Assignee
,0,tcp,Reserved,
plex,32400,tcp,\"Plex, Inc. multimedia server\",[Plex]
,32401,tcp,Unassigned,
echo,7,udp,Echo Protocol,
";
        let iana = parse_iana_csv(csv);
        assert_eq!(iana.len(), 1);
        let (svc, descr) = iana.get(&32400).expect("port 32400 parsed");
        assert_eq!(svc, "plex");
        assert_eq!(descr, "Plex, Inc. multimedia server");
        assert!(!iana.contains_key(&7));
        assert!(!iana.contains_key(&32401));

        let nmap_text = "\
# comment
ajp13\t8009/tcp\t0.004642\t# Apache JServ Protocol 1.3
unknown\t37777/tcp\t0.000076
iphone-sync\t62078/tcp\t0.000304\t# Apparently used by iPhone while syncing - http://example.com
echo\t7/udp\t0.01
";
        let nmap = parse_nmap_services(nmap_text);
        assert_eq!(nmap.len(), 2);
        assert_eq!(nmap.get(&8009).unwrap().0, "ajp13");
        assert_eq!(
            nmap.get(&62078).unwrap().1.as_deref(),
            Some("Apparently used by iPhone while syncing")
        );
        assert!(!nmap.contains_key(&37777));
    }

    #[test]
    fn identifies_ephemeral_port_via_mdns_and_upnp() {
        let req = DeepInvestigationRequest {
            device_id: "aa:bb:cc:dd:ee:ff".into(),
            ip: "192.168.1.40".into(),
            mac: Some("AA:BB:CC:DD:EE:FF".into()),
            vendor: Some("Apple".into()),
            hostname: None,
            display_name: None,
            os_hint: None,
            is_gateway: false,
            is_randomized_mac: false,
            trust_status: TrustStatus::Unknown,
            upnp: Some(UpnpInfo {
                location: Some("http://192.168.1.40:54321/rootDesc.xml".into()),
                ..Default::default()
            }),
            netbios: None,
            mdns_services: vec![MdnsService {
                service_type: "_companion-link._tcp.local.".into(),
                instance_name: "Living Room Apple TV".into(),
                hostname: None,
                port: 55111,
                txt: Vec::new(),
            }],
            gateway_ip: None,
        };

        let ctx = PortContext {
            vendor_lower: "apple".into(),
            os_lower: "".into(),
            port_set: [55111, 54321].into_iter().collect(),
            upnp_ports: [(54321, "Device Description XML")].into_iter().collect(),
            wsd_ports: HashSet::new(),
            req: &req,
            http_by_port: HashMap::new(),
            smb: None,
        };

        let mk_port = |port: u16| PortInfo {
            port,
            protocol: "tcp".into(),
            service: "TCP Service".into(),
            banner: None,
            http_status: None,
            http_server: None,
            http_title: None,
            tls: None,
            risk_note: None,
        };

        let (g1, _, c1, s1, _) = identify_from_live_evidence(&mk_port(55111), &ctx).unwrap();
        assert_eq!(g1, "Apple Companion Link");
        assert_eq!(s1, "mdns_match");
        assert!(c1 >= 90);

        let (g2, _, c2, s2, _) = identify_from_live_evidence(&mk_port(54321), &ctx).unwrap();
        assert_eq!(g2, "UPnP Device Description XML");
        assert_eq!(s2, "upnp_match");
        assert!(c2 >= 90);
    }

    #[test]
    fn disambiguates_context_aware_lan_ports() {
        let empty_req = DeepInvestigationRequest {
            device_id: "1".into(),
            ip: "192.168.1.99".into(),
            mac: None,
            vendor: Some("Google".into()),
            hostname: None,
            display_name: None,
            os_hint: None,
            is_gateway: false,
            is_randomized_mac: false,
            trust_status: TrustStatus::Unknown,
            upnp: None,
            netbios: None,
            mdns_services: Vec::new(),
            gateway_ip: None,
        };
        let google_ctx = PortContext {
            vendor_lower: "google".into(),
            os_lower: "".into(),
            port_set: [8008, 8009].into_iter().collect(),
            upnp_ports: HashMap::new(),
            wsd_ports: HashSet::new(),
            req: &empty_req,
            http_by_port: HashMap::new(),
            smb: None,
        };
        let (guess, _, conf, _) = curated_lan_guess(8009, &google_ctx).unwrap();
        assert!(guess.contains("Google Cast"));
        assert!(conf >= 85);

        let win_ctx = PortContext {
            vendor_lower: "dell".into(),
            os_lower: "windows".into(),
            port_set: [135, 445, 55000].into_iter().collect(),
            upnp_ports: HashMap::new(),
            wsd_ports: HashSet::new(),
            req: &empty_req,
            http_by_port: HashMap::new(),
            smb: None,
        };
        let (fb_guess, _, fb_conf, _) = heuristic_fallback(55000, &win_ctx);
        assert!(fb_guess.contains("Windows Dynamic RPC"));
        assert_eq!(fb_conf, 48);
    }
}
