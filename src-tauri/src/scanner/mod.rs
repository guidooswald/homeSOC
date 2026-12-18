pub mod arp;
pub mod interfaces;
pub mod mdns;
pub mod mobile_id;
pub mod netbios;
pub mod oui;
pub mod ports;
pub mod ssdp;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::Semaphore;

use crate::dhcp_sniffer::DhcpMonitor;
use crate::models::{
    DeviceInfo, DhcpFingerprint, MdnsService, NetbiosInfo, PortInfo, ScanProgress, ScanRequest,
    ScanResult, SecurityFinding, TrustStatus, UnicastMdnsProbe, UpnpInfo,
};
use crate::store::InventoryStore;

fn subnet_contains(cidr: &str, ip: Ipv4Addr) -> bool {
    let Some((net_str, prefix_str)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(net_ip) = net_str.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u8>() else {
        return false;
    };
    if prefix == 0 {
        return true;
    }
    if prefix > 32 {
        return false;
    }
    let mask = if prefix == 32 {
        u32::MAX
    } else {
        !((1u32 << (32 - prefix)) - 1)
    };
    (u32::from(net_ip) & mask) == (u32::from(ip) & mask)
}

pub fn infer_device_category(
    is_gateway: bool,
    vendor: Option<&str>,
    os_hint: Option<&str>,
    is_randomized_mac: bool,
    open_ports: &[PortInfo],
    mdns_services: &[MdnsService],
    upnp: Option<&UpnpInfo>,
    netbios: Option<&NetbiosInfo>,
) -> String {
    if is_gateway {
        return "Router / Gateway".to_string();
    }

    let mut signals = String::new();
    if let Some(v) = vendor {
        signals.push_str(&v.to_ascii_lowercase());
        signals.push(' ');
    }
    if let Some(u) = upnp {
        for field in [
            u.device_type.as_deref(),
            u.friendly_name.as_deref(),
            u.manufacturer.as_deref(),
            u.model_name.as_deref(),
            u.server.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            signals.push_str(&field.to_ascii_lowercase());
            signals.push(' ');
        }
    }
    for svc in mdns_services {
        signals.push_str(&svc.service_type.to_ascii_lowercase());
        signals.push(' ');
        signals.push_str(&svc.instance_name.to_ascii_lowercase());
        signals.push(' ');
    }
    if let Some(nb) = netbios {
        if let Some(cn) = nb.computer_name.as_deref() {
            signals.push_str(&cn.to_ascii_lowercase());
            signals.push(' ');
        }
    }
    for p in open_ports {
        if let Some(title) = p.http_title.as_deref() {
            signals.push_str(&title.to_ascii_lowercase());
            signals.push(' ');
        }
        if let Some(server) = p.http_server.as_deref() {
            signals.push_str(&server.to_ascii_lowercase());
            signals.push(' ');
        }
    }

    let has_port = |port: u16| open_ports.iter().any(|p| p.port == port);

    if has_port(8123)
        || has_port(1883)
        || has_port(8883)
        || signals.contains("netatmo")
        || signals.contains("espressif")
        || signals.contains("tuya")
        || signals.contains("shelly")
        || signals.contains("philips lighting")
        || signals.contains("signify")
        || signals.contains("sonoff")
        || signals.contains("nanoleaf")
        || signals.contains("zendure")
        || signals.contains("_hap")
        || signals.contains("home assistant")
        || signals.contains("homekit")
    {
        return "Smart Home / IoT".to_string();
    }

    if signals.contains("ubiquiti")
        || signals.contains("unifi")
        || signals.contains("mikrotik")
        || signals.contains("cisco")
        || signals.contains("netgear")
        || signals.contains("tp-link")
        || signals.contains("avm")
        || signals.contains("fritz")
        || signals.contains("rt-ax")
        || signals.contains("rt-ac")
        || signals.contains("rt-n")
        || signals.contains("internetgatewaydevice")
        || signals.contains("sagemcom")
    {
        return "Network Device".to_string();
    }

    if has_port(631)
        || has_port(9100)
        || has_port(515)
        || signals.contains("_ipp")
        || signals.contains("_printer")
        || signals.contains("brother")
        || signals.contains("epson")
        || signals.contains("hewlett")
        || signals.contains("canon")
        || signals.contains("lexmark")
    {
        return "Printer".to_string();
    }

    if signals.contains("synology")
        || signals.contains("qnap")
        || signals.contains("truenas")
        || signals.contains("freenas")
        || signals.contains("diskstation")
        || has_port(548)
        || has_port(2049)
        || has_port(873)
    {
        return "NAS / Storage".to_string();
    }

    if has_port(554)
        || signals.contains("hikvision")
        || signals.contains("dahua")
        || signals.contains("reolink")
        || signals.contains("axis")
        || signals.contains("amcrest")
        || signals.contains("camera")
    {
        return "Camera / NVR".to_string();
    }

    if signals.contains("_googlecast")
        || signals.contains("_sonos")
        || signals.contains("marantz")
        || signals.contains("denon")
        || signals.contains("roku")
        || signals.contains("chromecast")
        || signals.contains("appletv")
        || signals.contains("mediarenderer")
        || signals.contains("bravia")
        || signals.contains("webos")
        || signals.contains("tizen")
        || has_port(32400)
        || has_port(8096)
    {
        return "Media / TV".to_string();
    }

    if netbios.is_some()
        || has_port(135)
        || has_port(3389)
        || has_port(5985)
        || has_port(5357)
        || os_hint.is_some_and(|h| h.contains("Windows"))
    {
        return "Windows PC".to_string();
    }

    if signals.contains("apple")
        || signals.contains("_airplay")
        || signals.contains("_raop")
        || signals.contains("_companion-link")
        || has_port(62078)
        || os_hint.is_some_and(|h| h.contains("iOS") || h.contains("iPadOS") || h.contains("Apple"))
    {
        return "Apple Device".to_string();
    }

    if os_hint.is_some_and(|h| h.contains("Android")) {
        return "Mobile / Randomized".to_string();
    }

    if has_port(22) || has_port(2375) || has_port(2376) || signals.contains("raspberry") {
        return "Linux / Server".to_string();
    }

    if is_randomized_mac {
        return "Mobile / Randomized".to_string();
    }

    "Unknown".to_string()
}

pub fn build_findings(
    is_gateway: bool,
    is_randomized_mac: bool,
    trust_status: TrustStatus,
    open_ports: &[PortInfo],
) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();

    if matches!(trust_status, TrustStatus::Unknown) && !is_gateway {
        findings.push(SecurityFinding {
            severity: "info".to_string(),
            title: "Unclassified device".to_string(),
            detail: "Device has not been marked as Safe, Suspicious, or Untrusted yet.".to_string(),
        });
    } else if matches!(trust_status, TrustStatus::Suspicious | TrustStatus::Untrusted) {
        findings.push(SecurityFinding {
            severity: "high".to_string(),
            title: "Flagged by operator".to_string(),
            detail: format!("Device is currently marked as {trust_status:?}."),
        });
    }

    if is_randomized_mac {
        findings.push(SecurityFinding {
            severity: "info".to_string(),
            title: "Randomized / locally administered MAC".to_string(),
            detail: "MAC has the LAA bit set (common on modern iOS/Android/Windows Wi-Fi privacy or VMs/containers).".to_string(),
        });
    }

    for p in open_ports {
        if let Some(note) = &p.risk_note {
            let severity = if matches!(p.port, 23 | 2375 | 5555 | 6379) {
                "high"
            } else {
                "warning"
            };
            findings.push(SecurityFinding {
                severity: severity.to_string(),
                title: format!("Exposed port {} ({})", p.port, p.service),
                detail: note.clone(),
            });
        }
        if let Some(tls) = &p.tls {
            if tls.is_expired {
                findings.push(SecurityFinding {
                    severity: "warning".to_string(),
                    title: format!("Expired TLS certificate on port {}", p.port),
                    detail: format!("Certificate expired on {}", tls.not_after),
                });
            }
        }
    }

    findings
}

pub fn choose_display_name(
    custom_name: Option<&str>,
    upnp: Option<&UpnpInfo>,
    mdns_hostname: Option<&str>,
    netbios: Option<&NetbiosInfo>,
    hostname: Option<&str>,
    vendor: Option<&str>,
    ip: &str,
) -> String {
    if let Some(c) = custom_name.map(str::trim).filter(|s| !s.is_empty()) {
        return c.to_string();
    }
    if let Some(u) = upnp {
        if let Some(fnm) = u.friendly_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return fnm.to_string();
        }
    }
    if let Some(m) = mdns_hostname.map(str::trim).filter(|s| !s.is_empty()) {
        return m.trim_end_matches(".local").to_string();
    }
    if let Some(nb) = netbios {
        if let Some(cn) = nb.computer_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return cn.to_string();
        }
    }
    if let Some(hn) = hostname.map(str::trim).filter(|s| !s.is_empty()) {
        return hn.to_string();
    }
    if let Some(v) = vendor.map(str::trim).filter(|s| !s.is_empty()) {
        return format!("{v} ({ip})");
    }
    ip.to_string()
}

pub async fn run_network_scan<F>(
    request: ScanRequest,
    cancel: Arc<AtomicBool>,
    store: &mut InventoryStore,
    dhcp_monitor: Option<Arc<DhcpMonitor>>,
    on_progress: F,
) -> Result<ScanResult, String>
where
    F: Fn(ScanProgress) + Send + Sync + 'static,
{
    let started_at = Utc::now().to_rfc3339();
    let timer = Instant::now();
    let hosts = interfaces::expand_cidr(&request.cidr)?;
    let total_hosts = hosts.len();
    let src_ip = request
        .interface_ip
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok());
    let gateway_ip = request
        .gateway_ip
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok());
    let port_list = ports::ports_for_profile(&request.profile);
    let port_timeout_ms = request.timeout_ms.unwrap_or(350).clamp(100, 3000);

    on_progress(ScanProgress {
        stage: "discovery".to_string(),
        message: format!("Scanning {total_hosts} addresses via ARP, mDNS, and SSDP..."),
        percent: 8,
        hosts_found: 0,
        hosts_enriched: 0,
    });

    // Stage 1: Run ARP sweep, mDNS browse, and SSDP multicast concurrently
    let cancel_mdns = cancel.clone();
    let mdns_handle = tokio::task::spawn_blocking(move || {
        mdns::discover_mdns(Duration::from_millis(2200), &cancel_mdns)
    });

    let cancel_ssdp = cancel.clone();
    let ssdp_handle = tokio::task::spawn_blocking(move || {
        ssdp::discover_ssdp_raw(Duration::from_millis(2200), &cancel_ssdp)
    });

    let arp_sem = Arc::new(Semaphore::new(64));
    let mut arp_tasks = Vec::with_capacity(hosts.len());
    for host in hosts {
        let sem = arp_sem.clone();
        let c = cancel.clone();
        arp_tasks.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return None;
            };
            if c.load(Ordering::Relaxed) {
                return None;
            }
            tokio::task::spawn_blocking(move || arp::send_arp(host, src_ip))
                .await
                .ok()
                .flatten()
        }));
    }

    let mut live_macs: BTreeMap<Ipv4Addr, (Option<String>, Option<u32>)> = BTreeMap::new();
    for t in arp_tasks {
        if let Ok(Some(hit)) = t.await {
            live_macs.insert(hit.ip, (Some(hit.mac), Some(hit.rtt_ms)));
        }
    }

    if let Some(local_ip) = src_ip {
        if subnet_contains(&request.cidr, local_ip) {
            live_macs
                .entry(local_ip)
                .or_insert_with(|| (request.local_mac.clone(), Some(0)));
        }
    }

    let mdns_map = mdns_handle.await.unwrap_or_default();
    let ssdp_raw = ssdp_handle.await.unwrap_or_default();

    for ip in mdns_map.hostnames.keys().chain(mdns_map.services.keys()) {
        if subnet_contains(&request.cidr, *ip) {
            live_macs.entry(*ip).or_insert((None, None));
        }
    }
    for ip in ssdp_raw.keys() {
        if subnet_contains(&request.cidr, *ip) {
            live_macs.entry(*ip).or_insert((None, None));
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return Err("Scan cancelled by user".to_string());
    }

    let hosts_found = live_macs.len();
    on_progress(ScanProgress {
        stage: "enrich".to_string(),
        message: format!(
            "Found {hosts_found} active host(s). Resolving vendors, ICMP TTL, NetBIOS, UPnP, and open ports..."
        ),
        percent: 38,
        hosts_found,
        hosts_enriched: 0,
    });

    // Fetch UPnP XML descriptors for SSDP hits
    let ssdp_enriched = ssdp::enrich_ssdp_hits(ssdp_raw).await;

    // Stage 2: Enrich each live host concurrently
    let port_sem = Arc::new(Semaphore::new(256));
    let completed_counter = Arc::new(AtomicUsize::new(0));
    let progress_cb = Arc::new(on_progress);

    let mut host_tasks = Vec::with_capacity(hosts_found);

    for (ip, (mac_opt, arp_rtt)) in live_macs {
        let port_list = port_list.clone();
        let port_sem = port_sem.clone();
        let cancel_flag = cancel.clone();
        let mdns_hostname = mdns_map.hostnames.get(&ip).cloned();
        let mdns_services = mdns_map.services.get(&ip).cloned().unwrap_or_default();
        let upnp = ssdp_enriched.get(&ip).cloned();
        let is_gateway = gateway_ip.is_some_and(|gw| gw == ip);
        let is_local_host = src_ip.is_some_and(|lip| lip == ip);
        let local_mac = request.local_mac.clone();
        let dhcp_monitor = dhcp_monitor.clone();
        let completed_counter = completed_counter.clone();
        let progress_cb = progress_cb.clone();

        host_tasks.push(tokio::spawn(async move {
            let mac = mac_opt.or_else(|| if is_local_host { local_mac } else { None });
            let (vendor, is_randomized_mac) = match mac.as_deref() {
                Some(m) => oui::lookup_mac(m),
                None => (None, false),
            };

            let ping_fut = tokio::task::spawn_blocking(move || arp::icmp_ping(ip, 600));
            let ptr_fut =
                tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok());
            let nb_fut = tokio::task::spawn_blocking(move || netbios::query_netbios(ip));
            let ports_fut = ports::scan_host_ports(
                ip,
                &port_list,
                port_timeout_ms,
                port_sem,
                cancel_flag.clone(),
            );

            let (ping_res, ptr_res, nb_res, open_ports) =
                tokio::join!(ping_fut, ptr_fut, nb_fut, ports_fut);

            let ping = ping_res.ok().flatten();
            let mut hostname = ptr_res
                .ok()
                .flatten()
                .filter(|h| h != &ip.to_string() && !h.is_empty());
            let mut mdns_hostname = mdns_hostname;
            let netbios = nb_res.ok().flatten();

            let latency_ms = ping.as_ref().map(|p| p.rtt_ms).or(arp_rtt);
            let ttl = ping.as_ref().map(|p| p.ttl);
            let mut os_hint = ttl.map(|t| arp::infer_os_from_ttl(t).to_string());

            let mut dhcp = None;
            let mut unicast_mdns = None;

            if !cancel_flag.load(Ordering::Relaxed)
                && mobile_id::needs_mobile_identity_probe(
                    is_gateway,
                    is_randomized_mac,
                    hostname.as_deref(),
                    mdns_hostname.as_deref(),
                    netbios.as_ref(),
                    upnp.as_ref(),
                    &open_ports,
                    os_hint.as_deref(),
                    ttl,
                    &mdns_services,
                )
            {
                let need_gw_ptr = hostname.is_none();
                let (gw_ptr, umdns) = tokio::join!(
                    async {
                        if need_gw_ptr {
                            if let Some(gw) = gateway_ip {
                                mobile_id::query_gateway_ptr(gw, ip).await
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    },
                    mobile_id::probe_unicast_mdns(ip)
                );

                dhcp = dhcp_monitor
                    .as_ref()
                    .and_then(|m| m.lookup(mac.as_deref(), Some(&ip.to_string())));

                if hostname.is_none() {
                    hostname = gw_ptr.or_else(|| dhcp.as_ref().and_then(|d| d.hostname.clone()));
                }
                if mdns_hostname.is_none() {
                    mdns_hostname = umdns.as_ref().and_then(|u| u.hostname.clone());
                }
                if let Some(specific_os) = umdns
                    .as_ref()
                    .and_then(|u| u.os_guess.clone())
                    .or_else(|| dhcp.as_ref().and_then(|d| d.os_guess.clone()))
                {
                    os_hint = Some(specific_os);
                }
                unicast_mdns = umdns;
            }

            let done = completed_counter.fetch_add(1, Ordering::Relaxed) + 1;
            let pct = if hosts_found == 0 {
                95
            } else {
                38 + ((done * 57) / hosts_found).min(57) as u8
            };
            progress_cb(ScanProgress {
                stage: "ports".to_string(),
                message: format!("Inspected {ip} ({done}/{hosts_found})"),
                percent: pct,
                hosts_found,
                hosts_enriched: done,
            });

            RawDiscoveredHost {
                ip,
                mac,
                vendor,
                is_randomized_mac,
                is_gateway,
                is_local_host,
                hostname,
                os_hint,
                latency_ms,
                ttl,
                open_ports,
                mdns_hostname,
                mdns_services,
                upnp,
                netbios,
                dhcp,
                unicast_mdns,
            }
        }));
    }

    let mut raw_hosts = Vec::with_capacity(hosts_found);
    for task in host_tasks {
        if let Ok(h) = task.await {
            raw_hosts.push(h);
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return Err("Scan cancelled by user".to_string());
    }

    raw_hosts.sort_by_key(|h| u32::from(h.ip));
    let now = Utc::now().to_rfc3339();
    let mut devices = Vec::with_capacity(raw_hosts.len());

    for raw in raw_hosts {
        let ip_str = raw.ip.to_string();
        let id = raw.mac.clone().unwrap_or_else(|| ip_str.clone());

        let existing = store.get(&id).cloned();
        let trust_status = existing
            .as_ref()
            .map(|r| r.trust_status)
            .unwrap_or_else(|| {
                if raw.is_local_host {
                    TrustStatus::Safe
                } else {
                    TrustStatus::Unknown
                }
            });
        let custom_name = existing.as_ref().and_then(|r| r.custom_name.clone());
        let custom_category = existing.as_ref().and_then(|r| r.custom_category.clone());
        let notes = existing.as_ref().and_then(|r| r.notes.clone());
        let first_seen = existing
            .as_ref()
            .map(|r| r.first_seen.clone())
            .unwrap_or_else(|| now.clone());

        let display_name = choose_display_name(
            custom_name.as_deref(),
            raw.upnp.as_ref(),
            raw.mdns_hostname.as_deref().or_else(|| {
                raw.unicast_mdns
                    .as_ref()
                    .and_then(|u| u.friendly_name.as_deref())
            }),
            raw.netbios.as_ref(),
            raw.hostname
                .as_deref()
                .or_else(|| raw.dhcp.as_ref().and_then(|d| d.hostname.as_deref())),
            raw.vendor.as_deref(),
            &ip_str,
        );

        let inferred_category = infer_device_category(
            raw.is_gateway,
            raw.vendor.as_deref(),
            raw.os_hint.as_deref(),
            raw.is_randomized_mac,
            &raw.open_ports,
            &raw.mdns_services,
            raw.upnp.as_ref(),
            raw.netbios.as_ref(),
        );
        let device_category = custom_category.clone().unwrap_or(inferred_category);

        let findings = build_findings(
            raw.is_gateway,
            raw.is_randomized_mac,
            trust_status,
            &raw.open_ports,
        );

        store.upsert(crate::models::StoredDeviceRecord {
            id: id.clone(),
            trust_status,
            custom_name: custom_name.clone(),
            custom_category: custom_category.clone(),
            notes: notes.clone(),
            first_seen: first_seen.clone(),
            last_seen: now.clone(),
            last_ip: Some(ip_str.clone()),
            last_mac: raw.mac.clone(),
            last_vendor: raw.vendor.clone(),
            last_display_name: Some(display_name.clone()),
        });

        devices.push(DeviceInfo {
            id,
            ip: ip_str,
            mac: raw.mac,
            vendor: raw.vendor,
            is_randomized_mac: raw.is_randomized_mac,
            is_gateway: raw.is_gateway,
            is_local_host: raw.is_local_host,
            hostname: raw.hostname,
            display_name,
            device_category,
            os_hint: raw.os_hint,
            latency_ms: raw.latency_ms,
            ttl: raw.ttl,
            open_ports: raw.open_ports,
            mdns_hostname: raw.mdns_hostname,
            mdns_services: raw.mdns_services,
            upnp: raw.upnp,
            netbios: raw.netbios,
            dhcp: raw.dhcp,
            unicast_mdns: raw.unicast_mdns,
            findings,
            trust_status,
            custom_name,
            custom_category,
            notes,
            first_seen,
            last_seen: now.clone(),
            online: true,
        });
    }

    let _ = store.save();

    let finished_at = Utc::now().to_rfc3339();
    let duration_ms = timer.elapsed().as_millis() as u64;

    progress_cb(ScanProgress {
        stage: "complete".to_string(),
        message: format!(
            "Scan complete: {} device(s) discovered in {:.1}s",
            devices.len(),
            duration_ms as f64 / 1000.0
        ),
        percent: 100,
        hosts_found: devices.len(),
        hosts_enriched: devices.len(),
    });

    Ok(ScanResult {
        cidr: request.cidr,
        started_at,
        finished_at,
        duration_ms,
        devices,
        drift: None,
    })
}

struct RawDiscoveredHost {
    ip: Ipv4Addr,
    mac: Option<String>,
    vendor: Option<String>,
    is_randomized_mac: bool,
    is_gateway: bool,
    is_local_host: bool,
    hostname: Option<String>,
    os_hint: Option<String>,
    latency_ms: Option<u32>,
    ttl: Option<u8>,
    open_ports: Vec<PortInfo>,
    mdns_hostname: Option<String>,
    mdns_services: Vec<MdnsService>,
    upnp: Option<UpnpInfo>,
    netbios: Option<NetbiosInfo>,
    dhcp: Option<DhcpFingerprint>,
    unicast_mdns: Option<UnicastMdnsProbe>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categorizes_and_flags_devices() {
        let printer_ports = vec![PortInfo {
            port: 631,
            protocol: "tcp".to_string(),
            service: "IPP / CUPS".to_string(),
            banner: None,
            http_status: None,
            http_server: None,
            http_title: None,
            tls: None,
            risk_note: None,
        }];
        let cat = infer_device_category(
            false,
            Some("Brother Industries"),
            Some("Linux / macOS"),
            false,
            &printer_ports,
            &[],
            None,
            None,
        );
        assert_eq!(cat, "Printer");

        let risky_ports = vec![PortInfo {
            port: 23,
            protocol: "tcp".to_string(),
            service: "Telnet".to_string(),
            banner: Some("login:".to_string()),
            http_status: None,
            http_server: None,
            http_title: None,
            tls: None,
            risk_note: Some("Unencrypted Telnet".to_string()),
        }];
        let findings = build_findings(false, true, TrustStatus::Unknown, &risky_ports);
        assert!(findings.iter().any(|f| f.severity == "high"));
        assert!(findings.iter().any(|f| f.title.contains("Randomized")));
    }

    #[tokio::test]
    #[ignore]
    #[allow(deprecated)]
    async fn live_lan_scan_smoke_test() {
        use crate::models::ScanProfile;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ifaces = interfaces::list_network_interfaces().expect("interfaces");
        let target = ifaces
            .iter()
            .find(|i| i.is_default_recommended)
            .or_else(|| ifaces.first())
            .expect("at least one interface");

        println!(
            "Using interface: {} ({}) gateway={:?}",
            target.name, target.cidr, target.gateway
        );

        let temp_dir = std::env::temp_dir().join("homesoc_smoke_test");
        let mut store = InventoryStore::load_from_dir(&temp_dir).expect("temp store");
        let cancel = Arc::new(AtomicBool::new(false));
        let req = ScanRequest {
            cidr: target.cidr.clone(),
            interface_ip: Some(target.ip.clone()),
            gateway_ip: target.gateway.clone(),
            local_mac: target.mac.clone(),
            profile: ScanProfile::Quick,
            timeout_ms: Some(300),
        };

        let result = run_network_scan(req, cancel, &mut store, None, |p| {
            println!("[{}% {}] {}", p.percent, p.stage, p.message);
        })
        .await
        .expect("live scan succeeds");

        println!(
            "Discovered {} devices in {} ms:",
            result.devices.len(),
            result.duration_ms
        );
        for d in &result.devices {
            let ports_str: Vec<String> = d
                .open_ports
                .iter()
                .map(|p| format!("{}/{}", p.port, p.service))
                .collect();
            println!(
                "  {} | MAC={} | Vendor={:?} | Name={} | Cat={} | Ports=[{}]",
                d.ip,
                d.mac.as_deref().unwrap_or("-"),
                d.vendor.as_deref().unwrap_or("-"),
                d.display_name,
                d.device_category,
                ports_str.join(", ")
            );
        }
        assert!(!result.devices.is_empty(), "expected at least local host or gateway");
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
