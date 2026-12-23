use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use sha2::{Digest, Sha256};

use crate::models::{
    ArpDuplicateMac, ArpNeighborEntry, DnsCheckItem, DnsVerifyResult, HostsFileEntry,
};
use crate::scanner::interfaces::is_virtual_adapter_name;
use crate::scanner::oui::lookup_mac;

const MAX_HOSTS_BYTES: u64 = 2 * 1024 * 1024;
const IF_TYPE_ETHERNET: u32 = 6;
const IF_TYPE_WIFI: u32 = 71;
const IF_TYPE_LOOPBACK: u32 = 24;
const IF_TYPE_TUNNEL: u32 = 131;

const HIGH_VALUE_DOMAINS: &[&str] = &[
    "microsoft.com",
    "windowsupdate.com",
    "update.microsoft.com",
    "login.live.com",
    "login.microsoftonline.com",
    "google.com",
    "accounts.google.com",
    "apple.com",
    "icloud.com",
    "github.com",
    "cloudflare.com",
    "virustotal.com",
    "paypal.com",
];

#[derive(Debug, Clone)]
pub struct LocalAdapterSnapshot {
    pub if_index: u32,
    pub friendly_name: String,
    pub description: String,
    pub ip: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub dns_servers: Vec<String>,
    pub dhcp_server: Option<String>,
    pub is_up: bool,
    pub is_virtual: bool,
    pub if_type: u32,
}

#[derive(Debug, Clone)]
pub struct LocalHostProbe {
    pub checked_at: String,
    pub active_adapter: Option<LocalAdapterSnapshot>,
    pub vpn_active: bool,
    pub vpn_interfaces: Vec<String>,
    pub neighbors: Vec<ArpNeighborEntry>,
    pub gateway_mac: Option<String>,
    pub duplicate_macs: Vec<ArpDuplicateMac>,
    pub hosts_path: String,
    pub hosts_sha256: Option<String>,
    pub hosts_entries: Vec<HostsFileEntry>,
}

fn is_vpn_name(name: &str, description: &str, if_type: u32) -> bool {
    if if_type == IF_TYPE_TUNNEL {
        return true;
    }
    let combined = format!("{name} {description}").to_ascii_lowercase();
    const VPN_KEYWORDS: &[&str] = &[
        "wireguard",
        "tailscale",
        "openvpn",
        "nordlynx",
        "surfshark",
        "protonvpn",
        "mullvad",
        "zerotier",
        "wintun",
        "tap-windows",
        "cisco anyconnect",
        "globalprotect",
        "fortissl",
        "vpn",
    ];
    VPN_KEYWORDS.iter().any(|k| combined.contains(k))
}

#[cfg(target_os = "windows")]
unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 1024 && *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(target_os = "windows")]
unsafe fn sock_addr_to_ipv4(
    addr: &windows_sys::Win32::Networking::WinSock::SOCKET_ADDRESS,
) -> Option<Ipv4Addr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
    if addr.lpSockaddr.is_null() || (addr.iSockaddrLength as usize) < std::mem::size_of::<SOCKADDR_IN>()
    {
        return None;
    }
    let family = (*addr.lpSockaddr).sa_family;
    if family != AF_INET {
        return None;
    }
    let sin = &*(addr.lpSockaddr as *const SOCKADDR_IN);
    let octets = sin.sin_addr.S_un.S_addr.to_ne_bytes();
    let ip = Ipv4Addr::from(octets);
    if ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

#[cfg(target_os = "windows")]
pub fn enumerate_windows_adapters() -> Vec<LocalAdapterSnapshot> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
    let mut buf_bytes: u32 = 32 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;

    for _ in 0..4 {
        let u64_len = (buf_bytes as usize).div_ceil(8).max(1);
        buf.resize(u64_len, 0u64);
        buf_bytes = (buf.len() * 8) as u32;
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_bytes,
            )
        };
        if rc == NO_ERROR {
            ok = true;
            break;
        } else if rc == ERROR_BUFFER_OVERFLOW {
            buf_bytes = buf_bytes.saturating_add(8192);
        } else {
            return Vec::new();
        }
    }

    if !ok {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut curr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    let mut guard = 0usize;

    while !curr.is_null() && guard < 256 {
        guard += 1;
        unsafe {
            let a = &*curr;
            let if_index = a.Anonymous1.Anonymous.IfIndex;
            let friendly_name = wide_ptr_to_string(a.FriendlyName);
            let description = wide_ptr_to_string(a.Description);
            let is_up = a.OperStatus == IfOperStatusUp;
            let if_type = a.IfType;

            let mut ip: Option<Ipv4Addr> = None;
            let mut u = a.FirstUnicastAddress;
            let mut u_guard = 0usize;
            while !u.is_null() && u_guard < 32 {
                u_guard += 1;
                if let Some(v4) = sock_addr_to_ipv4(&(*u).Address) {
                    if !v4.is_loopback() {
                        ip = Some(v4);
                        break;
                    }
                }
                u = (*u).Next;
            }

            let mut gateway: Option<Ipv4Addr> = None;
            let mut g = a.FirstGatewayAddress;
            let mut g_guard = 0usize;
            while !g.is_null() && g_guard < 16 {
                g_guard += 1;
                if let Some(v4) = sock_addr_to_ipv4(&(*g).Address) {
                    if !v4.is_unspecified() && !v4.is_loopback() {
                        gateway = Some(v4);
                        break;
                    }
                }
                g = (*g).Next;
            }

            let mut dns_servers = Vec::new();
            let mut d = a.FirstDnsServerAddress;
            let mut d_guard = 0usize;
            while !d.is_null() && d_guard < 16 {
                d_guard += 1;
                if let Some(v4) = sock_addr_to_ipv4(&(*d).Address) {
                    let s = v4.to_string();
                    if !dns_servers.contains(&s) {
                        dns_servers.push(s);
                    }
                }
                d = (*d).Next;
            }

            let dhcp_server = sock_addr_to_ipv4(&a.Dhcpv4Server).map(|ip| ip.to_string());
            let ip_for_check = ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
            let is_virtual = matches!(if_type, IF_TYPE_LOOPBACK | IF_TYPE_TUNNEL)
                || is_virtual_adapter_name(&friendly_name, &description, ip_for_check);

            out.push(LocalAdapterSnapshot {
                if_index,
                friendly_name,
                description,
                ip,
                gateway,
                dns_servers,
                dhcp_server,
                is_up,
                is_virtual,
                if_type,
            });
            curr = a.Next;
        }
    }

    out
}

#[cfg(not(target_os = "windows"))]
pub fn enumerate_windows_adapters() -> Vec<LocalAdapterSnapshot> {
    Vec::new()
}

pub fn pick_primary_physical_adapter(adapters: &[LocalAdapterSnapshot]) -> (Option<LocalAdapterSnapshot>, Vec<String>) {
    let mut vpn_interfaces = Vec::new();
    let mut best: Option<(i32, &LocalAdapterSnapshot)> = None;

    for a in adapters {
        if a.is_up && is_vpn_name(&a.friendly_name, &a.description, a.if_type) {
            vpn_interfaces.push(a.friendly_name.clone());
        }
        if !a.is_up || a.is_virtual || a.ip.is_none() {
            continue;
        }
        let ip = a.ip.unwrap();
        let mut score = 0i32;
        if a.gateway.is_some() {
            score += 100;
        }
        if ip.is_private() {
            score += 40;
        }
        if a.if_type == IF_TYPE_ETHERNET {
            score += 20;
        } else if a.if_type == IF_TYPE_WIFI {
            score += 15;
        }
        if !a.dns_servers.is_empty() {
            score += 5;
        }
        if best.is_none_or(|(bs, _)| score > bs) {
            best = Some((score, a));
        }
    }

    (best.map(|(_, a)| a.clone()), vpn_interfaces)
}

#[cfg(target_os = "windows")]
pub fn read_arp_neighbors(if_index: u32, gateway_ip: Option<Ipv4Addr>) -> Vec<ArpNeighborEntry> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpNetTable2, MIB_IPNET_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::{
        NlnsDelay, NlnsPermanent, NlnsProbe, NlnsReachable, NlnsStale, AF_INET,
    };

    let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    let rc = unsafe { GetIpNetTable2(AF_INET, &mut table) };
    if rc != NO_ERROR || table.is_null() {
        return Vec::new();
    }

    let mut entries = Vec::new();
    unsafe {
        let count = (*table).NumEntries as usize;
        if count > 0 && count <= 16_384 {
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
            for row in rows {
                if row.InterfaceIndex != if_index {
                    continue;
                }
                let state_str = match row.State {
                    s if s == NlnsReachable => "reachable",
                    s if s == NlnsStale => "stale",
                    s if s == NlnsDelay => "delay",
                    s if s == NlnsProbe => "probe",
                    s if s == NlnsPermanent => "permanent",
                    _ => continue,
                };
                if row.PhysicalAddressLength != 6 {
                    continue;
                }
                let mac_bytes = &row.PhysicalAddress[..6];
                // Skip zero, broadcast, and multicast MACs
                if mac_bytes.iter().all(|&b| b == 0)
                    || mac_bytes.iter().all(|&b| b == 0xFF)
                    || (mac_bytes[0] & 0x01) != 0
                {
                    continue;
                }
                let family = row.Address.si_family;
                if family != AF_INET {
                    continue;
                }
                let octets = row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                let ip = Ipv4Addr::from(octets);
                if ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                {
                    continue;
                }
                let mac = format!(
                    "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                    mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3], mac_bytes[4], mac_bytes[5]
                );
                let is_gateway = gateway_ip.is_some_and(|gw| gw == ip);
                let vendor = lookup_mac(&mac).0;
                entries.push(ArpNeighborEntry {
                    ip: ip.to_string(),
                    mac,
                    state: state_str.to_string(),
                    is_gateway,
                    interface_index: row.InterfaceIndex,
                    vendor,
                    display_name: None,
                    dhcp_host: None,
                    is_randomized_mac: false,
                });
            }
        }
        FreeMibTable(table as *const core::ffi::c_void);
    }

    entries.sort_by(|a, b| {
        b.is_gateway.cmp(&a.is_gateway).then_with(|| {
            let ai: Ipv4Addr = a.ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
            let bi: Ipv4Addr = b.ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
            ai.cmp(&bi)
        })
    });
    entries
}

#[cfg(not(target_os = "windows"))]
pub fn read_arp_neighbors(_if_index: u32, _gateway_ip: Option<Ipv4Addr>) -> Vec<ArpNeighborEntry> {
    Vec::new()
}

pub fn detect_duplicate_macs(neighbors: &[ArpNeighborEntry]) -> Vec<ArpDuplicateMac> {
    let mut by_mac: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut vendor_map: BTreeMap<String, Option<String>> = BTreeMap::new();

    for n in neighbors {
        let mac = n.mac.to_ascii_uppercase();
        let list = by_mac.entry(mac.clone()).or_default();
        if !list.contains(&n.ip) {
            list.push(n.ip.clone());
        }
        vendor_map.entry(mac).or_insert_with(|| n.vendor.clone());
    }

    let mut dups = Vec::new();
    for (mac, mut ips) in by_mac {
        if ips.len() >= 2 {
            ips.sort_by(|a, b| {
                let ai: Ipv4Addr = a.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
                let bi: Ipv4Addr = b.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
                ai.cmp(&bi)
            });
            dups.push(ArpDuplicateMac {
                vendor: vendor_map.get(&mac).cloned().flatten(),
                mac,
                ips,
            });
        }
    }
    dups
}

pub fn hosts_file_path() -> PathBuf {
    if let Ok(root) = std::env::var("SystemRoot") {
        let trimmed = root.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("System32")
                .join("drivers")
                .join("etc")
                .join("hosts");
        }
    }
    PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
}

fn is_local_or_sinkhole_ip(ip_str: &str) -> bool {
    match ip_str.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_unspecified(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback() || v6.is_unspecified(),
        Err(_) => false,
    }
}

fn is_localhost_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "localhost"
        || lower == "localhost.localdomain"
        || lower == "ip6-localhost"
        || lower == "ip6-loopback"
        || lower.ends_with(".localhost")
}

fn matches_high_value_domain(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    HIGH_VALUE_DOMAINS
        .iter()
        .any(|d| lower == *d || lower.ends_with(&format!(".{d}")))
}

pub fn parse_hosts_content(raw: &str) -> Vec<HostsFileEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let mut parts = stripped.split_whitespace();
        let Some(ip) = parts.next() else {
            continue;
        };
        if ip.parse::<IpAddr>().is_err() {
            continue;
        }
        let hostnames: Vec<String> = parts
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .take(32)
            .collect();
        if hostnames.is_empty() {
            continue;
        }

        let is_local_ip = is_local_or_sinkhole_ip(ip);
        let all_localhost_names = hostnames.iter().all(|h| is_localhost_name(h));
        let hv_hit = hostnames.iter().find(|h| matches_high_value_domain(h));

        let (suspicious, reason) = if let Some(hv) = hv_hit {
            (
                true,
                Some(format!("Redirects high-value domain '{hv}' to {ip}")),
            )
        } else if !is_local_ip && !all_localhost_names {
            (
                true,
                Some(format!("Maps domain to non-loopback IP {ip}")),
            )
        } else {
            (false, None)
        };

        entries.push(HostsFileEntry {
            ip: ip.to_string(),
            hostnames,
            suspicious,
            reason,
        });
    }
    entries
}

pub fn inspect_hosts_file() -> (String, Option<String>, Vec<HostsFileEntry>) {
    let path = hosts_file_path();
    let path_str = path.display().to_string();
    let Ok(meta) = fs::metadata(&path) else {
        return (path_str, None, Vec::new());
    };
    if meta.len() > MAX_HOSTS_BYTES {
        return (path_str, None, Vec::new());
    }
    let Ok(bytes) = fs::read(&path) else {
        return (path_str, None, Vec::new());
    };
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = format!("{:x}", hasher.finalize());
    let text = String::from_utf8_lossy(&bytes);
    let entries = parse_hosts_content(&text);
    (path_str, Some(digest), entries)
}

pub fn collect_local_host_probe() -> LocalHostProbe {
    let adapters = enumerate_windows_adapters();
    let (active_adapter, vpn_interfaces) = pick_primary_physical_adapter(&adapters);
    let vpn_active = !vpn_interfaces.is_empty();

    let (neighbors, gateway_mac, duplicate_macs) = if let Some(ref a) = active_adapter {
        let list = read_arp_neighbors(a.if_index, a.gateway);
        let gw_mac = list
            .iter()
            .find(|n| n.is_gateway)
            .map(|n| n.mac.clone());
        let dups = detect_duplicate_macs(&list);
        (list, gw_mac, dups)
    } else {
        (Vec::new(), None, Vec::new())
    };

    let (hosts_path, hosts_sha256, hosts_entries) = inspect_hosts_file();

    LocalHostProbe {
        checked_at: Utc::now().to_rfc3339(),
        active_adapter,
        vpn_active,
        vpn_interfaces,
        neighbors,
        gateway_mac,
        duplicate_macs,
        hosts_path,
        hosts_sha256,
        hosts_entries,
    }
}

fn is_bogon_or_private_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT
}

#[derive(serde::Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    rtype: u16,
    data: String,
}

#[derive(serde::Deserialize)]
struct DohResponse {
    #[serde(rename = "Status")]
    status: u32,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

async fn query_doh_a(
    client: &reqwest::Client,
    domain: &str,
) -> Result<(&'static str, u32, Vec<String>), String> {
    let providers = [
        ("Cloudflare DoH", format!("https://cloudflare-dns.com/dns-query?name={domain}&type=A")),
        ("Quad9 DoH", format!("https://dns.quad9.net:5053/dns-query?name={domain}&type=A")),
    ];

    let mut last_err = String::new();
    for (name, url) in providers {
        match client
            .get(&url)
            .header("Accept", "application/dns-json")
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(parsed) = resp.json::<DohResponse>().await {
                    let ips: Vec<String> = parsed
                        .answer
                        .into_iter()
                        .filter(|a| a.rtype == 1)
                        .filter_map(|a| a.data.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string()))
                        .collect();
                    return Ok((name, parsed.status, ips));
                }
                last_err = format!("{name} returned invalid JSON");
            }
            Ok(resp) => {
                last_err = format!("{name} returned HTTP {}", resp.status());
            }
            Err(e) => {
                last_err = format!("{name} request failed: {e}");
            }
        }
    }
    Err(if last_err.is_empty() {
        "All DoH providers unreachable".to_string()
    } else {
        last_err
    })
}

fn random_nx_token() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    let mixed = nanos ^ (pid << 32) ^ 0x4853_4F43_5F4E_58u128;
    format!("{:012x}", mixed & 0xFFFF_FFFF_FFFF)
}

pub async fn verify_dns_online() -> Result<DnsVerifyResult, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("HomeSOC/0.1")
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))?;

    let canaries: &[(&str, bool)] = &[
        ("one.one.one.one", true),
        ("dns.quad9.net", true),
        ("example.com", false),
    ];

    let mut checks = Vec::new();
    let mut doh_provider = "Cloudflare DoH".to_string();
    let mut any_mismatch = false;

    for &(domain, strict_exact) in canaries {
        let domain_owned = domain.to_string();
        let local_ips_fut = tokio::task::spawn_blocking(move || {
            dns_lookup::lookup_host(&domain_owned)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(v4.to_string()),
                    IpAddr::V6(_) => None,
                })
                .collect::<Vec<String>>()
        });

        let (doh_res, local_res) = tokio::join!(query_doh_a(&client, domain), local_ips_fut);
        let mut local_ips = local_res.unwrap_or_default();
        local_ips.sort();
        local_ips.dedup();

        let (provider, _status, mut doh_ips) = match doh_res {
            Ok(v) => v,
            Err(e) => {
                checks.push(DnsCheckItem {
                    domain: domain.to_string(),
                    local_ips,
                    doh_ips: Vec::new(),
                    doh_provider: doh_provider.clone(),
                    matched: false,
                    note: format!("DoH lookup unavailable: {e}"),
                });
                continue;
            }
        };
        doh_provider = provider.to_string();
        doh_ips.sort();
        doh_ips.dedup();

        let doh_set: HashSet<&String> = doh_ips.iter().collect();
        let local_has_bogon = local_ips.iter().any(|s| {
            s.parse::<Ipv4Addr>()
                .is_ok_and(is_bogon_or_private_ipv4)
        });
        let doh_all_public = !doh_ips.is_empty()
            && doh_ips.iter().all(|s| {
                s.parse::<Ipv4Addr>()
                    .is_ok_and(|ip| !is_bogon_or_private_ipv4(ip))
            });
        let overlaps = local_ips.iter().any(|ip| doh_set.contains(ip));

        let (matched, note) = if local_ips.is_empty() {
            (true, "Local resolver returned no IPv4 record".to_string())
        } else if local_has_bogon && doh_all_public {
            any_mismatch = true;
            (
                false,
                "HIJACK WARNING: Local DNS returned a private/loopback/bogon IP for a public domain".to_string(),
            )
        } else if strict_exact && !doh_ips.is_empty() && !overlaps {
            any_mismatch = true;
            (
                false,
                "MISMATCH: Fixed-IP canary answer does not match DoH reference".to_string(),
            )
        } else if overlaps {
            (true, "Matches DoH reference".to_string())
        } else {
            (
                true,
                "Public IP differs (likely CDN geo-routing; no hijack signal)".to_string(),
            )
        };

        checks.push(DnsCheckItem {
            domain: domain.to_string(),
            local_ips,
            doh_ips,
            doh_provider: provider.to_string(),
            matched,
            note,
        });
    }

    // NXDOMAIN hijack check
    let nx_domain = format!("homesoc-nx-{}.com", random_nx_token());
    let nx_domain_local = nx_domain.clone();
    let nx_local_fut = tokio::task::spawn_blocking(move || {
        dns_lookup::lookup_host(&nx_domain_local)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(v4.to_string()),
                IpAddr::V6(_) => None,
            })
            .collect::<Vec<String>>()
    });
    let (nx_doh, nx_local) = tokio::join!(query_doh_a(&client, &nx_domain), nx_local_fut);
    let nx_local_ips = nx_local.unwrap_or_default();
    let doh_confirms_nxdomain = matches!(nx_doh, Ok((_, 3, _)));
    let nxdomain_hijacked = doh_confirms_nxdomain && !nx_local_ips.is_empty();

    let status = if nxdomain_hijacked || any_mismatch {
        "alert"
    } else if checks.iter().all(|c| c.doh_ips.is_empty()) {
        "error"
    } else {
        "ok"
    };

    let summary = if nxdomain_hijacked && any_mismatch {
        format!("DNS hijack suspected: canary mismatch AND NXDOMAIN redirected to {}", nx_local_ips.join(", "))
    } else if nxdomain_hijacked {
        format!("NXDOMAIN hijacking detected: nonexistent domain resolved to {}", nx_local_ips.join(", "))
    } else if any_mismatch {
        "DNS mismatch detected against DoH reference — check DNS settings".to_string()
    } else if status == "error" {
        "Could not reach Cloudflare or Quad9 DoH endpoints".to_string()
    } else {
        format!("System DNS matches {doh_provider} reference with no NXDOMAIN hijacking")
    };

    Ok(DnsVerifyResult {
        checked_at: Utc::now().to_rfc3339(),
        doh_provider,
        nxdomain_hijacked,
        nxdomain_ips: if nxdomain_hijacked { nx_local_ips } else { Vec::new() },
        checks,
        summary,
        status: status.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_duplicate_mac_claiming_multiple_ips() {
        let neighbors = vec![
            ArpNeighborEntry {
                ip: "192.168.1.1".to_string(),
                mac: "AA:BB:CC:DD:EE:01".to_string(),
                state: "reachable".to_string(),
                is_gateway: true,
                interface_index: 1,
                vendor: None,
                display_name: None,
                dhcp_host: None,
                is_randomized_mac: false,
            },
            ArpNeighborEntry {
                ip: "192.168.1.50".to_string(),
                mac: "AA:BB:CC:DD:EE:01".to_string(),
                state: "reachable".to_string(),
                is_gateway: false,
                interface_index: 1,
                vendor: None,
                display_name: None,
                dhcp_host: None,
                is_randomized_mac: false,
            },
            ArpNeighborEntry {
                ip: "192.168.1.10".to_string(),
                mac: "02:11:22:33:44:55".to_string(),
                state: "stale".to_string(),
                is_gateway: false,
                interface_index: 1,
                vendor: None,
                display_name: None,
                dhcp_host: None,
                is_randomized_mac: false,
            },
        ];

        let dups = detect_duplicate_macs(&neighbors);
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].mac, "AA:BB:CC:DD:EE:01");
        assert_eq!(dups[0].ips, vec!["192.168.1.1", "192.168.1.50"]);
    }

    #[test]
    fn parses_hosts_file_and_flags_suspicious_redirects() {
        let sample = "\
# Standard comments
127.0.0.1 localhost
::1 ip6-localhost
0.0.0.0 ads.tracker.example
192.168.1.250 login.microsoftonline.com
203.0.113.99 internal-portal.local
";
        let entries = parse_hosts_content(sample);
        assert_eq!(entries.len(), 5);
        assert!(!entries[0].suspicious);
        assert!(!entries[1].suspicious);
        assert!(!entries[2].suspicious);
        assert!(entries[3].suspicious);
        assert!(entries[3].reason.as_deref().unwrap().contains("high-value"));
        assert!(entries[4].suspicious);
        assert!(entries[4].reason.as_deref().unwrap().contains("non-loopback"));
    }
}
