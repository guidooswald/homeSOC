pub mod arp_dns;
pub mod dhcp_probe;
pub mod toast;
pub mod upnp_igd;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::baseline;
use crate::dhcp_sniffer::DhcpMonitor;
use crate::models::{
    ArpGuardState, DeleteUpnpMappingRequest, DhcpGuardState, DhcpProbeResult, DnsGuardState,
    DnsVerifyResult, ObservedDhcpServer, TrustStatus, UpnpIgdState, UpnpMappingKey, WatchdogAlert,
    WatchdogBaselineSnapshot, WatchdogHostContext, WatchdogIgnoreRule, WatchdogSettings,
    WatchdogSnapshot,
};
use crate::scanner::oui::lookup_mac;
use crate::store::InventoryStore;

const ALERTS_FILENAME: &str = "watchdog_alerts.json";
const MAX_ALERTS: usize = 200;
const TOAST_COOLDOWN: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedWatchdogState {
    #[serde(default)]
    alerts: Vec<WatchdogAlert>,
    #[serde(default)]
    ignore_rules: Vec<WatchdogIgnoreRule>,
    #[serde(default)]
    settings: WatchdogSettings,
}

#[derive(Clone)]
struct PendingAlert {
    fingerprint: String,
    category: String,
    severity: String,
    title: String,
    detail: String,
    hosts: Vec<WatchdogHostContext>,
    likely_causes: Vec<String>,
}

struct WatchdogInner {
    running: bool,
    bootstrapped: bool,
    saved_baseline: Option<WatchdogBaselineSnapshot>,
    session_baseline: Option<WatchdogBaselineSnapshot>,
    baseline_source: String,
    last_fast_tick: Option<String>,
    last_upnp_tick: Option<String>,
    arp: ArpGuardState,
    upnp: UpnpIgdState,
    dns: DnsGuardState,
    dhcp: DhcpGuardState,
    alerts: Vec<WatchdogAlert>,
    ignore_rules: Vec<WatchdogIgnoreRule>,
    settings: WatchdogSettings,
    last_toast_by_fp: HashMap<String, Instant>,
    next_alert_seq: u64,
    cached_hosts_mtime: Option<(Option<SystemTime>, Option<SystemTime>)>,
    hosts_by_mac: HashMap<String, WatchdogHostContext>,
    hosts_by_ip: HashMap<String, WatchdogHostContext>,
}

pub struct WatchdogEngine {
    data_dir: PathBuf,
    dhcp_monitor: Arc<DhcpMonitor>,
    inner: RwLock<WatchdogInner>,
}

fn alerts_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ALERTS_FILENAME)
}

fn load_persisted(data_dir: &Path) -> PersistedWatchdogState {
    let path = alerts_file_path(data_dir);
    let Ok(raw) = fs::read_to_string(&path) else {
        return PersistedWatchdogState::default();
    };
    serde_json::from_str::<PersistedWatchdogState>(&raw).unwrap_or_default()
}

fn save_persisted(data_dir: &Path, alerts: &[WatchdogAlert], ignore_rules: &[WatchdogIgnoreRule], settings: &WatchdogSettings) {
    let _ = fs::create_dir_all(data_dir);
    let path = alerts_file_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    let payload = PersistedWatchdogState {
        alerts: alerts.to_vec(),
        ignore_rules: ignore_rules.to_vec(),
        settings: settings.clone(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&payload) {
        if fs::write(&tmp, json.as_bytes()).is_ok() {
            if path.exists() {
                let _ = fs::remove_file(&path);
            }
            let _ = fs::rename(&tmp, &path);
        }
    }
}

fn sev_rank(sev: &str) -> u8 {
    match sev {
        "high" => 0,
        "warning" => 1,
        _ => 2,
    }
}

fn normalize_mac(raw: &str) -> String {
    raw.trim().replace('-', ":").to_ascii_uppercase()
}

fn trust_status_label(status: TrustStatus) -> String {
    match status {
        TrustStatus::Safe => "safe",
        TrustStatus::Unknown => "unknown",
        TrustStatus::Suspicious => "suspicious",
        TrustStatus::Untrusted => "untrusted",
    }
    .to_string()
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

fn load_host_maps(data_dir: &Path) -> (HashMap<String, WatchdogHostContext>, HashMap<String, WatchdogHostContext>) {
    let mut by_mac: HashMap<String, WatchdogHostContext> = HashMap::new();
    let mut by_ip: HashMap<String, WatchdogHostContext> = HashMap::new();

    if let Ok(store) = InventoryStore::load_from_dir(data_dir) {
        for rec in store.all_records() {
            let mac = rec
                .last_mac
                .as_deref()
                .map(normalize_mac)
                .filter(|s| !s.is_empty());
            let (vendor, is_laa) = mac
                .as_deref()
                .map(lookup_mac)
                .unwrap_or((None, false));
            let ctx = WatchdogHostContext {
                ip: rec.last_ip.clone(),
                mac: mac.clone(),
                display_name: rec.custom_name.clone().or_else(|| rec.last_display_name.clone()),
                custom_name: rec.custom_name.clone(),
                dhcp_host: None,
                hostname: None,
                vendor: rec.last_vendor.clone().or(vendor),
                category: rec.custom_category.clone(),
                trust_status: Some(trust_status_label(rec.trust_status)),
                is_randomized_mac: is_laa,
            };
            if let Some(m) = mac {
                by_mac.insert(m, ctx.clone());
            }
            if let Some(ip) = rec.last_ip.clone().filter(|s| !s.trim().is_empty()) {
                by_ip.insert(ip, ctx);
            }
        }

        if let Ok(Some(scan)) = InventoryStore::load_last_scan(data_dir, &store) {
            for d in scan.devices {
                let mac = d
                    .mac
                    .as_deref()
                    .map(normalize_mac)
                    .filter(|s| !s.is_empty());
                let dhcp_host = d
                    .dhcp
                    .as_ref()
                    .and_then(|f| f.hostname.clone())
                    .filter(|s| !s.trim().is_empty());
                let ctx = WatchdogHostContext {
                    ip: Some(d.ip.clone()),
                    mac: mac.clone(),
                    display_name: Some(d.display_name.clone()).filter(|s| !s.trim().is_empty()),
                    custom_name: d.custom_name.clone().filter(|s| !s.trim().is_empty()),
                    dhcp_host,
                    hostname: d
                        .hostname
                        .clone()
                        .or_else(|| d.mdns_hostname.clone())
                        .or_else(|| d.netbios.as_ref().and_then(|n| n.computer_name.clone())),
                    vendor: d.vendor.clone(),
                    category: Some(d.device_category.clone()).filter(|s| !s.trim().is_empty()),
                    trust_status: Some(trust_status_label(d.trust_status)),
                    is_randomized_mac: d.is_randomized_mac,
                };
                if let Some(m) = mac {
                    by_mac.insert(m, ctx.clone());
                }
                if !d.ip.trim().is_empty() {
                    by_ip.insert(d.ip, ctx);
                }
            }
        }
    }

    (by_mac, by_ip)
}

fn has_useful_host_info(ctx: &WatchdogHostContext) -> bool {
    ctx.display_name.is_some()
        || ctx.custom_name.is_some()
        || ctx.dhcp_host.is_some()
        || ctx.hostname.is_some()
        || ctx.vendor.is_some()
        || ctx.category.is_some()
        || ctx.trust_status.is_some()
        || ctx.is_randomized_mac
}

fn format_host_summary(ctx: &WatchdogHostContext) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(name) = ctx.custom_name.as_deref().or(ctx.display_name.as_deref()) {
        if !name.trim().is_empty() {
            parts.push(name.to_string());
        }
    }
    if let Some(dhcp) = ctx.dhcp_host.as_deref() {
        if !dhcp.trim().is_empty() {
            parts.push(format!("DHCP_Host: {dhcp}"));
        }
    } else if let Some(hn) = ctx.hostname.as_deref() {
        if !hn.trim().is_empty() && ctx.display_name.as_deref() != Some(hn) {
            parts.push(format!("Host: {hn}"));
        }
    }
    if ctx.is_randomized_mac {
        parts.push("LAA/Randomized MAC".to_string());
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

fn ipv4_slash24_prefix(ip_str: &str) -> Option<[u8; 3]> {
    let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
    let o = ip.octets();
    Some([o[0], o[1], o[2]])
}

pub fn dup_mac_likely_causes(
    ips: &[String],
    touches_gw: bool,
    is_laa: bool,
    host_name: Option<&str>,
) -> Vec<String> {
    if touches_gw {
        return vec![
            "Possible ARP spoofing / MITM attack: a device is claiming both your gateway IP and another LAN address.".to_string(),
            "Benign possibility: a dual-IP router, mesh node, or VRRP/HSRP virtual IP legitimately owns multiple addresses on one MAC.".to_string(),
        ];
    }

    let prefixes: HashSet<[u8; 3]> = ips.iter().filter_map(|ip| ipv4_slash24_prefix(ip)).collect();
    let cross_subnet = prefixes.len() >= 2;
    let has_docker_or_172 = ips.iter().any(|ip| {
        ip.parse::<Ipv4Addr>()
            .is_ok_and(|v4| v4.octets()[0] == 172 && (16..=31).contains(&v4.octets()[1]))
    });

    if cross_subnet {
        let mut causes = Vec::new();
        let who = host_name.unwrap_or("this device");
        causes.push(format!(
            "On-device VPN / local ad-blocker tunnel (e.g. AdGuard for Android, WireGuard, Tailscale) or Work Profile on {who} exposing a secondary private IP alongside its Wi-Fi LAN IP."
        ));
        causes.push(
            "Stale ARP cache after roaming: the device previously held an IP on another subnet and Windows still holds that old entry beside the current LAN IP."
                .to_string(),
        );
        if is_laa {
            causes.push(
                "Randomized (LAA) MAC confirms this is likely a mobile phone/tablet. Regular 4G/5G cellular data does NOT use Wi-Fi ARP, though Wi-Fi Calling, VPN tunnels, or hotspot handoffs can leave a secondary private IP."
                    .to_string(),
            );
        }
        if has_docker_or_172 {
            causes.push(
                "172.16–172.31.x.x is commonly used by Docker/container bridges, mobile carrier NAT/VPN tunnels, or local proxy apps — if this is your trusted phone/host, verify the ARP state or click [IGNORE]."
                    .to_string(),
            );
        } else {
            causes.push(
                "Proxy ARP on a router/extender or a dual-homed host/VM forwarding traffic for multiple subnets behind a single MAC."
                    .to_string(),
            );
        }
        causes
    } else {
        vec![
            "Recent DHCP lease renewal: Windows kept a STALE ARP entry for the device's previous IP on the same subnet alongside its new IP.".to_string(),
            "VM, Docker bridge, or dual-IP network interface legitimately sharing one MAC address.".to_string(),
            "If this host is unknown or untrusted, investigate for potential ARP spoofing impersonating another LAN device.".to_string(),
        ]
    }
}

fn empty_arp() -> ArpGuardState {
    ArpGuardState {
        checked_at: Utc::now().to_rfc3339(),
        interface_name: None,
        local_ip: None,
        gateway_ip: None,
        gateway_mac: None,
        expected_gateway_mac: None,
        baseline_source: "none".to_string(),
        neighbor_count: 0,
        duplicate_macs: Vec::new(),
        neighbors: Vec::new(),
        status: "ok".to_string(),
    }
}

fn empty_upnp() -> UpnpIgdState {
    UpnpIgdState {
        checked_at: None,
        gateway_ip: None,
        gateway_name: None,
        external_ip: None,
        control_url: None,
        service_type: None,
        available: false,
        status_message: "Waiting for initial UPnP IGD router audit...".to_string(),
        mappings: Vec::new(),
    }
}

fn empty_dns() -> DnsGuardState {
    DnsGuardState {
        checked_at: Utc::now().to_rfc3339(),
        interface_name: None,
        dns_servers: Vec::new(),
        expected_dns_servers: Vec::new(),
        vpn_active: false,
        vpn_interfaces: Vec::new(),
        hosts_path: arp_dns::hosts_file_path().display().to_string(),
        hosts_sha256: None,
        expected_hosts_sha256: None,
        hosts_entry_count: 0,
        hosts_entries: Vec::new(),
        last_verify: None,
        status: "ok".to_string(),
    }
}

fn empty_dhcp(monitor: &DhcpMonitor) -> DhcpGuardState {
    DhcpGuardState {
        checked_at: Utc::now().to_rfc3339(),
        adapter_dhcp_server: None,
        expected_dhcp_server: None,
        passive_listener_active: monitor.is_active(),
        passive_listener_status: monitor.status(),
        observed_servers: Vec::new(),
        last_probe: None,
        status: "ok".to_string(),
    }
}

impl WatchdogEngine {
    pub fn new(data_dir: PathBuf, dhcp_monitor: Arc<DhcpMonitor>) -> Arc<Self> {
        let persisted = load_persisted(&data_dir);
        let saved_baseline = baseline::load_baseline(&data_dir)
            .ok()
            .flatten()
            .and_then(|b| b.watchdog);
        let baseline_source = if saved_baseline.is_some() {
            "baseline".to_string()
        } else {
            "none".to_string()
        };
        let mut alerts = persisted.alerts;
        // On fresh startup, previous session alerts start inactive until re-observed
        for a in &mut alerts {
            a.active = false;
        }
        let next_alert_seq = (alerts.len() as u64) + 1;

        Arc::new(Self {
            data_dir,
            dhcp_monitor: dhcp_monitor.clone(),
            inner: RwLock::new(WatchdogInner {
                running: false,
                bootstrapped: false,
                saved_baseline,
                session_baseline: None,
                baseline_source,
                last_fast_tick: None,
                last_upnp_tick: None,
                arp: empty_arp(),
                upnp: empty_upnp(),
                dns: empty_dns(),
                dhcp: empty_dhcp(&dhcp_monitor),
                alerts,
                ignore_rules: persisted.ignore_rules,
                settings: persisted.settings,
                last_toast_by_fp: HashMap::new(),
                next_alert_seq,
                cached_hosts_mtime: None,
                hosts_by_mac: HashMap::new(),
                hosts_by_ip: HashMap::new(),
            }),
        })
    }

    pub fn invalidate_host_cache(&self) {
        if let Ok(mut inner) = self.inner.write() {
            inner.cached_hosts_mtime = None;
        }
    }

    fn ensure_host_cache_fresh(&self, inner: &mut WatchdogInner) {
        let inv_mtime = file_mtime(&self.data_dir.join("inventory.json"));
        let scan_mtime = file_mtime(&self.data_dir.join("last_scan.json"));
        let key = (inv_mtime, scan_mtime);
        if inner.cached_hosts_mtime == Some(key) {
            return;
        }
        let (by_mac, by_ip) = load_host_maps(&self.data_dir);
        inner.hosts_by_mac = by_mac;
        inner.hosts_by_ip = by_ip;
        inner.cached_hosts_mtime = Some(key);
    }

    fn resolve_host_context(
        &self,
        inner: &WatchdogInner,
        mac: Option<&str>,
        ip: Option<&str>,
    ) -> WatchdogHostContext {
        let norm_mac = mac.map(normalize_mac).filter(|s| !s.is_empty());
        let mut ctx = norm_mac
            .as_deref()
            .and_then(|m| inner.hosts_by_mac.get(m))
            .or_else(|| ip.and_then(|i| inner.hosts_by_ip.get(i)))
            .cloned()
            .unwrap_or_default();

        if ctx.ip.is_none() {
            ctx.ip = ip.map(str::to_string);
        }
        if ctx.mac.is_none() {
            ctx.mac = norm_mac.clone();
        }
        if let Some(m) = norm_mac.as_deref() {
            let (vendor, is_laa) = lookup_mac(m);
            if ctx.vendor.is_none() {
                ctx.vendor = vendor;
            }
            if is_laa {
                ctx.is_randomized_mac = true;
            }
        }
        if let Some(dhcp) = self.dhcp_monitor.lookup(norm_mac.as_deref(), ip) {
            if ctx.dhcp_host.is_none() {
                ctx.dhcp_host = dhcp.hostname.filter(|s| !s.trim().is_empty());
            }
            if ctx.display_name.is_none() {
                ctx.display_name = dhcp.device_guess.filter(|s| !s.trim().is_empty());
            }
        }
        ctx
    }

    pub fn sync_baseline_from_disk(&self) {
        let loaded = baseline::load_baseline(&self.data_dir)
            .ok()
            .flatten()
            .and_then(|b| b.watchdog);
        if let Ok(mut inner) = self.inner.write() {
            if let Some(wb) = loaded {
                inner.saved_baseline = Some(wb);
                inner.baseline_source = "baseline".to_string();
            } else {
                inner.saved_baseline = None;
                inner.baseline_source = if inner.session_baseline.is_some() {
                    "auto_learned".to_string()
                } else {
                    "none".to_string()
                };
            }
        }
    }

    pub fn current_baseline_snapshot(&self) -> WatchdogBaselineSnapshot {
        let Ok(inner) = self.inner.read() else {
            return WatchdogBaselineSnapshot::default();
        };
        let upnp_mappings: Vec<UpnpMappingKey> = inner
            .upnp
            .mappings
            .iter()
            .map(|m| UpnpMappingKey {
                protocol: m.protocol.clone(),
                external_port: m.external_port,
                internal_client: m.internal_client.clone(),
                internal_port: m.internal_port,
            })
            .collect();
        WatchdogBaselineSnapshot {
            saved_at: Utc::now().to_rfc3339(),
            interface_name: inner.arp.interface_name.clone(),
            gateway_ip: inner.arp.gateway_ip.clone(),
            gateway_mac: inner.arp.gateway_mac.clone(),
            dhcp_server: inner.dhcp.adapter_dhcp_server.clone(),
            dns_servers: inner.dns.dns_servers.clone(),
            hosts_sha256: inner.dns.hosts_sha256.clone(),
            hosts_entries: inner.dns.hosts_entries.clone(),
            upnp_mappings,
        }
    }

    fn effective_baseline(inner: &WatchdogInner) -> (Option<&WatchdogBaselineSnapshot>, String) {
        if let Some(ref b) = inner.saved_baseline {
            (Some(b), "baseline".to_string())
        } else if let Some(ref s) = inner.session_baseline {
            (Some(s), "auto_learned".to_string())
        } else {
            (None, "none".to_string())
        }
    }

    fn reconcile_category_alerts(
        inner: &mut WatchdogInner,
        categories: &[&str],
        pending: Vec<PendingAlert>,
        allow_toast: bool,
    ) -> (bool, Vec<(String, String)>) {
        let now = Utc::now().to_rfc3339();
        let ignored_fps: HashSet<String> = inner
            .ignore_rules
            .iter()
            .map(|r| r.fingerprint.clone())
            .collect();
        let active_fps: HashSet<String> = pending.iter().map(|p| p.fingerprint.clone()).collect();
        let mut dirty = false;
        let mut toasts_to_send = Vec::new();

        for alert in &mut inner.alerts {
            if categories.contains(&alert.category.as_str())
                && alert.active
                && !active_fps.contains(&alert.fingerprint)
            {
                alert.active = false;
                dirty = true;
            }
            let is_ignored = ignored_fps.contains(&alert.fingerprint);
            if alert.ignored != is_ignored {
                alert.ignored = is_ignored;
                dirty = true;
            }
        }

        for p in pending {
            let is_ignored = ignored_fps.contains(&p.fingerprint);
            if let Some(existing) = inner.alerts.iter_mut().find(|a| a.fingerprint == p.fingerprint) {
                let was_active = existing.active;
                existing.severity = p.severity.clone();
                existing.title = p.title.clone();
                existing.detail = p.detail.clone();
                if existing.hosts != p.hosts {
                    existing.hosts = p.hosts.clone();
                    dirty = true;
                }
                if existing.likely_causes != p.likely_causes {
                    existing.likely_causes = p.likely_causes.clone();
                    dirty = true;
                }
                existing.last_seen = now.clone();
                existing.occurrences = existing.occurrences.saturating_add(1);
                existing.active = true;
                existing.ignored = is_ignored;
                if !was_active {
                    existing.acknowledged = false;
                    dirty = true;
                    if allow_toast
                        && inner.settings.toast_enabled
                        && p.severity == "high"
                        && !is_ignored
                    {
                        let cooled_down = inner
                            .last_toast_by_fp
                            .get(&p.fingerprint)
                            .is_none_or(|t| t.elapsed() >= TOAST_COOLDOWN);
                        if cooled_down {
                            inner.last_toast_by_fp.insert(p.fingerprint.clone(), Instant::now());
                            toasts_to_send.push((p.title, p.detail));
                        }
                    }
                }
            } else {
                let id = format!("wd-{}-{}", inner.next_alert_seq, Utc::now().timestamp_millis());
                inner.next_alert_seq = inner.next_alert_seq.saturating_add(1);
                inner.alerts.push(WatchdogAlert {
                    id,
                    fingerprint: p.fingerprint.clone(),
                    category: p.category,
                    severity: p.severity.clone(),
                    title: p.title.clone(),
                    detail: p.detail.clone(),
                    first_seen: now.clone(),
                    last_seen: now.clone(),
                    occurrences: 1,
                    acknowledged: false,
                    ignored: is_ignored,
                    active: true,
                    hosts: p.hosts,
                    likely_causes: p.likely_causes,
                });
                dirty = true;
                if allow_toast
                    && inner.settings.toast_enabled
                    && p.severity == "high"
                    && !is_ignored
                {
                    inner.last_toast_by_fp.insert(p.fingerprint.clone(), Instant::now());
                    toasts_to_send.push((p.title, p.detail));
                }
            }
        }

        // Keep newest MAX_ALERTS alerts sorted with active high-severity first
        inner.alerts.sort_by(|a, b| {
            b.active
                .cmp(&a.active)
                .then_with(|| a.ignored.cmp(&b.ignored))
                .then_with(|| sev_rank(&a.severity).cmp(&sev_rank(&b.severity)))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
        });
        if inner.alerts.len() > MAX_ALERTS {
            inner.alerts.truncate(MAX_ALERTS);
            dirty = true;
        }

        (dirty, toasts_to_send)
    }

    pub async fn trigger_fast_check(&self) -> WatchdogSnapshot {
        let probe = tokio::task::spawn_blocking(arp_dns::collect_local_host_probe)
            .await
            .ok();
        let observed_passive = self.dhcp_monitor.observed_dhcp_servers();
        let passive_active = self.dhcp_monitor.is_active();
        let passive_status = self.dhcp_monitor.status();

        if let Some(probe) = probe {
            let (to_persist, toasts) = {
                let Ok(mut inner) = self.inner.write() else {
                    return self.snapshot();
                };
                let allow_toast = inner.bootstrapped;
                inner.last_fast_tick = Some(probe.checked_at.clone());
                self.ensure_host_cache_fresh(&mut inner);

                // Auto-learn initial baseline if no saved baseline exists yet
                if inner.saved_baseline.is_none() && inner.session_baseline.is_none() {
                    inner.session_baseline = Some(WatchdogBaselineSnapshot {
                        saved_at: probe.checked_at.clone(),
                        interface_name: probe.active_adapter.as_ref().map(|a| a.friendly_name.clone()),
                        gateway_ip: probe
                            .active_adapter
                            .as_ref()
                            .and_then(|a| a.gateway.map(|g| g.to_string())),
                        gateway_mac: probe.gateway_mac.clone(),
                        dhcp_server: probe
                            .active_adapter
                            .as_ref()
                            .and_then(|a| a.dhcp_server.clone()),
                        dns_servers: probe
                            .active_adapter
                            .as_ref()
                            .map(|a| a.dns_servers.clone())
                            .unwrap_or_default(),
                        hosts_sha256: probe.hosts_sha256.clone(),
                        hosts_entries: probe.hosts_entries.clone(),
                        upnp_mappings: Vec::new(),
                    });
                    inner.baseline_source = "auto_learned".to_string();
                } else if inner.saved_baseline.is_none() {
                    // Fill missing gateway_mac/dhcp_server on auto-learned baseline once first seen
                    if let Some(ref mut sb) = inner.session_baseline {
                        if sb.gateway_mac.is_none() && probe.gateway_mac.is_some() {
                            sb.gateway_mac = probe.gateway_mac.clone();
                        }
                        if sb.dhcp_server.is_none() {
                            sb.dhcp_server = probe
                                .active_adapter
                                .as_ref()
                                .and_then(|a| a.dhcp_server.clone());
                        }
                        if sb.dns_servers.is_empty() {
                            sb.dns_servers = probe
                                .active_adapter
                                .as_ref()
                                .map(|a| a.dns_servers.clone())
                                .unwrap_or_default();
                        }
                    }
                }

                let (base_opt, base_src) = Self::effective_baseline(&inner);
                let exp_gw_ip = base_opt.and_then(|b| b.gateway_ip.clone());
                let exp_gw_mac = base_opt.and_then(|b| b.gateway_mac.clone());
                let exp_dns = base_opt.map(|b| b.dns_servers.clone()).unwrap_or_default();
                let exp_hosts_sha = base_opt.and_then(|b| b.hosts_sha256.clone());
                let exp_dhcp = base_opt
                    .and_then(|b| b.dhcp_server.clone())
                    .or_else(|| {
                        probe
                            .active_adapter
                            .as_ref()
                            .and_then(|a| a.dhcp_server.clone())
                    });
                inner.baseline_source = base_src.clone();

                let cur_iface = probe.active_adapter.as_ref().map(|a| a.friendly_name.clone());
                let cur_ip = probe.active_adapter.as_ref().and_then(|a| a.ip.map(|ip| ip.to_string()));
                let cur_gw_ip = probe
                    .active_adapter
                    .as_ref()
                    .and_then(|a| a.gateway.map(|g| g.to_string()));
                let cur_dns = probe
                    .active_adapter
                    .as_ref()
                    .map(|a| a.dns_servers.clone())
                    .unwrap_or_default();
                let cur_dhcp = probe
                    .active_adapter
                    .as_ref()
                    .and_then(|a| a.dhcp_server.clone());

                let mut pending = Vec::new();
                let mut arp_status = "ok";

                // 1. Gateway MAC change check (only when comparing same gateway IP)
                if let (Some(ref gw_ip), Some(ref cur_mac), Some(ref exp_mac)) =
                    (&cur_gw_ip, &probe.gateway_mac, &exp_gw_mac)
                {
                    let same_gw = exp_gw_ip.as_deref().is_none_or(|e| e == gw_ip);
                    if same_gw && !cur_mac.eq_ignore_ascii_case(exp_mac) {
                        arp_status = "alert";
                        let ctx = self.resolve_host_context(&inner, Some(cur_mac), Some(gw_ip));
                        let host_note = format_host_summary(&ctx)
                            .map(|s| format!(" Matched host: {s}."))
                            .unwrap_or_default();
                        let hosts = has_useful_host_info(&ctx).then_some(ctx).into_iter().collect();
                        pending.push(PendingAlert {
                            fingerprint: format!("arp:gateway_mac:{gw_ip}"),
                            category: "arp".to_string(),
                            severity: "high".to_string(),
                            title: format!("Gateway MAC changed on {gw_ip}"),
                            detail: format!(
                                "Expected {exp_mac}, now seeing {cur_mac}. Possible ARP spoofing / MITM attack on the LAN.{host_note}"
                            ),
                            hosts,
                            likely_causes: vec![
                                "ARP spoofing / man-in-the-middle attack impersonating your router on the LAN.".to_string(),
                                "Router replacement, firmware MAC randomization, or mesh AP failover.".to_string(),
                                "You connected to a different Wi-Fi/LAN that uses the same gateway IP (click [=] SET_BASELINE if expected).".to_string(),
                            ],
                        });
                    }
                }

                // 2. Duplicate MAC claiming multiple IPs
                for dup in &probe.duplicate_macs {
                    let touches_gw = cur_gw_ip
                        .as_deref()
                        .is_some_and(|gw| dup.ips.iter().any(|ip| ip == gw));
                    if touches_gw {
                        arp_status = "alert";
                    } else if arp_status == "ok" {
                        arp_status = "warning";
                    }
                    let mut ctx = self.resolve_host_context(
                        &inner,
                        Some(&dup.mac),
                        dup.ips.first().map(String::as_str),
                    );
                    if !has_useful_host_info(&ctx) {
                        for ip_cand in &dup.ips {
                            let alt = self.resolve_host_context(&inner, Some(&dup.mac), Some(ip_cand));
                            if has_useful_host_info(&alt) {
                                ctx = alt;
                                break;
                            }
                        }
                    }
                    let host_summary = format_host_summary(&ctx);
                    let display_for_cause = ctx
                        .custom_name
                        .as_deref()
                        .or(ctx.display_name.as_deref())
                        .or(ctx.dhcp_host.as_deref());
                    let likely_causes = dup_mac_likely_causes(
                        &dup.ips,
                        touches_gw,
                        ctx.is_randomized_mac,
                        display_for_cause,
                    );
                    let detail_suffix = host_summary
                        .as_deref()
                        .map(|s| format!(" Host: {s}."))
                        .unwrap_or_default();
                    let hosts = has_useful_host_info(&ctx).then_some(ctx).into_iter().collect();
                    pending.push(PendingAlert {
                        fingerprint: format!("arp:dup_mac:{}", dup.mac),
                        category: "arp".to_string(),
                        severity: if touches_gw { "high" } else { "warning" }.to_string(),
                        title: if touches_gw {
                            format!("ARP spoof risk: {} claims gateway + other IP", dup.mac)
                        } else {
                            format!("Duplicate MAC {} claims {} IPs", dup.mac, dup.ips.len())
                        },
                        detail: format!(
                            "MAC {} ({}) is mapped to multiple IPv4 addresses: {}.{}",
                            dup.mac,
                            dup.vendor.as_deref().unwrap_or("Unknown vendor"),
                            dup.ips.join(", "),
                            detail_suffix
                        ),
                        hosts,
                        likely_causes,
                    });
                }

                // 3. DNS server drift (VPN-aware)
                let mut dns_status = "ok";
                let mut cur_dns_sorted = cur_dns.clone();
                cur_dns_sorted.sort();
                let mut exp_dns_sorted = exp_dns.clone();
                exp_dns_sorted.sort();
                if !exp_dns_sorted.is_empty()
                    && !cur_dns_sorted.is_empty()
                    && cur_dns_sorted != exp_dns_sorted
                {
                    let iface_label = cur_iface.as_deref().unwrap_or("primary");
                    let dns_hosts: Vec<WatchdogHostContext> = cur_dns
                        .iter()
                        .filter_map(|ip| {
                            let c = self.resolve_host_context(&inner, None, Some(ip));
                            has_useful_host_info(&c).then_some(c)
                        })
                        .collect();
                    if probe.vpn_active {
                        pending.push(PendingAlert {
                            fingerprint: format!("dns:servers_changed:{iface_label}"),
                            category: "dns".to_string(),
                            severity: "info".to_string(),
                            title: format!("DNS changed while VPN active ({iface_label})"),
                            detail: format!(
                                "DNS shifted from [{}] to [{}] while VPN interface ({}) is active.",
                                exp_dns.join(", "),
                                cur_dns.join(", "),
                                probe.vpn_interfaces.join(", ")
                            ),
                            hosts: dns_hosts,
                            likely_causes: vec![
                                "VPN client (e.g. WireGuard, OpenVPN, Tailscale) redirected DNS to its private resolver.".to_string(),
                            ],
                        });
                    } else {
                        dns_status = "alert";
                        pending.push(PendingAlert {
                            fingerprint: format!("dns:servers_changed:{iface_label}"),
                            category: "dns".to_string(),
                            severity: "high".to_string(),
                            title: format!("Unexpected DNS server change on {iface_label}"),
                            detail: format!(
                                "DNS servers changed from [{}] to [{}] with no VPN tunnel detected.",
                                exp_dns.join(", "),
                                cur_dns.join(", ")
                            ),
                            hosts: dns_hosts,
                            likely_causes: vec![
                                "Router/ISP updated DHCP DNS settings or you switched to a different network.".to_string(),
                                "A local DNS proxy/ad-blocker or VPN client changed adapter DNS without a tunnel adapter.".to_string(),
                                "Possible DNS hijacking — click [VERIFY DNS] to compare against Cloudflare/Quad9 DoH.".to_string(),
                            ],
                        });
                    }
                }

                // 4. Windows hosts file hash drift & suspicious entries
                if let (Some(ref cur_sha), Some(ref exp_sha)) = (&probe.hosts_sha256, &exp_hosts_sha) {
                    if cur_sha != exp_sha {
                        if dns_status == "ok" {
                            dns_status = "warning";
                        }
                        pending.push(PendingAlert {
                            fingerprint: "hosts:modified".to_string(),
                            category: "dns".to_string(),
                            severity: "warning".to_string(),
                            title: "Windows hosts file modified".to_string(),
                            detail: format!(
                                "SHA-256 changed from {}… to {}… ({} entries).",
                                &exp_sha[..exp_sha.len().min(12)],
                                &cur_sha[..cur_sha.len().min(12)],
                                probe.hosts_entries.len()
                            ),
                            hosts: Vec::new(),
                            likely_causes: vec![
                                "Local developer tools (Docker Desktop, WSL, Local/Valet) or system-level ad blockers updated hosts entries.".to_string(),
                                "Malware or unwanted software adding static domain overrides — inspect the entries in [+] SHOW HOSTS.".to_string(),
                            ],
                        });
                    }
                }
                for entry in probe.hosts_entries.iter().filter(|e| e.suspicious) {
                    dns_status = "alert";
                    let hosts_joined = entry.hostnames.join(", ");
                    pending.push(PendingAlert {
                        fingerprint: format!("hosts:suspicious:{}:{}", entry.ip, hosts_joined),
                        category: "dns".to_string(),
                        severity: "high".to_string(),
                        title: format!("Suspicious hosts entry: {hosts_joined}"),
                        detail: format!(
                            "{} → {} ({}).",
                            hosts_joined,
                            entry.ip,
                            entry.reason.as_deref().unwrap_or("Unexpected redirect")
                        ),
                        hosts: Vec::new(),
                        likely_causes: vec![
                            "Possible phishing/update-blocking redirect tampering with Windows name resolution.".to_string(),
                            "Intentional manual override or local proxy test — click [IGNORE] only if you recognize the target IP.".to_string(),
                        ],
                    });
                }

                // 5. DHCP server drift + rogue Option 54 / active probe servers
                let mut dhcp_status = "ok";
                if let (Some(ref cur_s), Some(ref exp_s)) = (&cur_dhcp, &exp_dhcp) {
                    if cur_s != exp_s {
                        dhcp_status = "alert";
                        let iface_label = cur_iface.as_deref().unwrap_or("primary");
                        let ctx = self.resolve_host_context(&inner, None, Some(cur_s));
                        let hosts = has_useful_host_info(&ctx).then_some(ctx).into_iter().collect();
                        pending.push(PendingAlert {
                            fingerprint: format!("dhcp:adapter_changed:{iface_label}"),
                            category: "dhcp".to_string(),
                            severity: "high".to_string(),
                            title: format!("DHCP server changed on {iface_label}"),
                            detail: format!(
                                "Adapter DHCPv4 server changed from {exp_s} to {cur_s}. Possible rogue DHCP server."
                            ),
                            hosts,
                            likely_causes: vec![
                                "A second router, Wi-Fi extender, NAS, or Pi-hole/AdGuard Home enabled DHCP on the same subnet.".to_string(),
                                "Possible rogue DHCP server attack attempting to hand out a malicious gateway or DNS.".to_string(),
                            ],
                        });
                    }
                }

                let mut merged_servers: HashMap<String, ObservedDhcpServer> = HashMap::new();
                if let Some(ref s) = cur_dhcp {
                    merged_servers.insert(
                        s.clone(),
                        ObservedDhcpServer {
                            server_ip: s.clone(),
                            source: "adapter_lease".to_string(),
                            first_seen: probe.checked_at.clone(),
                            last_seen: probe.checked_at.clone(),
                            lease_count: 1,
                            offered_gateway: cur_gw_ip.clone(),
                            offered_dns: cur_dns.clone(),
                            expected: exp_dhcp.as_deref().is_none_or(|e| e == s),
                        },
                    );
                }
                for mut obs in observed_passive {
                    obs.expected = exp_dhcp.as_deref().is_none_or(|e| e == obs.server_ip);
                    merged_servers.entry(obs.server_ip.clone()).or_insert(obs);
                }
                if let Some(ref last_probe) = inner.dhcp.last_probe {
                    for mut off in last_probe.offers.clone() {
                        off.expected = exp_dhcp.as_deref().is_none_or(|e| e == off.server_ip);
                        merged_servers.entry(off.server_ip.clone()).or_insert(off);
                    }
                }
                let mut observed_list: Vec<ObservedDhcpServer> =
                    merged_servers.into_values().collect();
                observed_list.sort_by(|a, b| a.expected.cmp(&b.expected).then_with(|| a.server_ip.cmp(&b.server_ip)));

                for srv in observed_list.iter().filter(|s| !s.expected) {
                    dhcp_status = "alert";
                    let ctx = self.resolve_host_context(&inner, None, Some(&srv.server_ip));
                    let host_note = format_host_summary(&ctx)
                        .map(|s| format!(" Host: {s}."))
                        .unwrap_or_default();
                    let hosts = has_useful_host_info(&ctx).then_some(ctx).into_iter().collect();
                    pending.push(PendingAlert {
                        fingerprint: format!("dhcp:rogue_server:{}", srv.server_ip),
                        category: "dhcp".to_string(),
                        severity: "high".to_string(),
                        title: format!("Rogue DHCP server detected: {}", srv.server_ip),
                        detail: format!(
                            "Observed unauthorized DHCP server {} via {} (expected {}).{}",
                            srv.server_ip,
                            srv.source,
                            exp_dhcp.as_deref().unwrap_or("none"),
                            host_note
                        ),
                        hosts,
                        likely_causes: vec![
                            "Another router, access point, mesh node, or NAS/Pi-hole on your LAN has DHCP accidentally enabled.".to_string(),
                            "Potential rogue DHCP attack attempting to hijack network leases/DNS.".to_string(),
                        ],
                    });
                }

                // Enrich ARP neighbor rows with host list / DHCP metadata
                let mut enriched_neighbors = probe.neighbors;
                for n in &mut enriched_neighbors {
                    let ctx = self.resolve_host_context(&inner, Some(&n.mac), Some(&n.ip));
                    n.display_name = ctx.custom_name.or(ctx.display_name);
                    n.dhcp_host = ctx.dhcp_host;
                    n.is_randomized_mac = ctx.is_randomized_mac;
                    if n.vendor.is_none() {
                        n.vendor = ctx.vendor;
                    }
                }

                // Update module states
                inner.arp = ArpGuardState {
                    checked_at: probe.checked_at.clone(),
                    interface_name: cur_iface.clone(),
                    local_ip: cur_ip,
                    gateway_ip: cur_gw_ip,
                    gateway_mac: probe.gateway_mac,
                    expected_gateway_mac: exp_gw_mac,
                    baseline_source: base_src,
                    neighbor_count: enriched_neighbors.len(),
                    duplicate_macs: probe.duplicate_macs,
                    neighbors: enriched_neighbors,
                    status: arp_status.to_string(),
                };

                inner.dns = DnsGuardState {
                    checked_at: probe.checked_at.clone(),
                    interface_name: cur_iface,
                    dns_servers: cur_dns,
                    expected_dns_servers: exp_dns,
                    vpn_active: probe.vpn_active,
                    vpn_interfaces: probe.vpn_interfaces,
                    hosts_path: probe.hosts_path,
                    hosts_sha256: probe.hosts_sha256,
                    expected_hosts_sha256: exp_hosts_sha,
                    hosts_entry_count: probe.hosts_entries.len(),
                    hosts_entries: probe.hosts_entries,
                    last_verify: inner.dns.last_verify.clone(),
                    status: dns_status.to_string(),
                };

                inner.dhcp = DhcpGuardState {
                    checked_at: probe.checked_at,
                    adapter_dhcp_server: cur_dhcp,
                    expected_dhcp_server: exp_dhcp,
                    passive_listener_active: passive_active,
                    passive_listener_status: passive_status,
                    observed_servers: observed_list,
                    last_probe: inner.dhcp.last_probe.clone(),
                    status: dhcp_status.to_string(),
                };

                let (dirty, toasts) = Self::reconcile_category_alerts(
                    &mut inner,
                    &["arp", "dns", "dhcp"],
                    pending,
                    allow_toast,
                );
                inner.bootstrapped = true;

                let persist = dirty.then(|| {
                    (
                        inner.alerts.clone(),
                        inner.ignore_rules.clone(),
                        inner.settings.clone(),
                    )
                });
                (persist, toasts)
            };

            if let Some((alerts, rules, settings)) = to_persist {
                save_persisted(&self.data_dir, &alerts, &rules, &settings);
            }
            for (title, body) in toasts {
                toast::send_windows_toast(&format!("HomeSOC Alert: {title}"), &body);
            }
        }

        self.snapshot()
    }

    pub async fn trigger_upnp_refresh(&self) -> WatchdogSnapshot {
        let gw_ip: Option<Ipv4Addr> = self
            .inner
            .read()
            .ok()
            .and_then(|i| i.arp.gateway_ip.as_deref().and_then(|s| s.parse().ok()));

        let mut upnp_state = upnp_igd::audit_upnp_igd(gw_ip).await;

        let (to_persist, toasts) = {
            let Ok(mut inner) = self.inner.write() else {
                return self.snapshot();
            };
            inner.last_upnp_tick = upnp_state.checked_at.clone();

            // Record initial UPnP mappings in session baseline if running auto-learned
            if inner.saved_baseline.is_none() {
                if let Some(ref mut sb) = inner.session_baseline {
                    if sb.upnp_mappings.is_empty() && !upnp_state.mappings.is_empty() {
                        sb.upnp_mappings = upnp_state
                            .mappings
                            .iter()
                            .map(|m| UpnpMappingKey {
                                protocol: m.protocol.clone(),
                                external_port: m.external_port,
                                internal_client: m.internal_client.clone(),
                                internal_port: m.internal_port,
                            })
                            .collect();
                    }
                }
            }

            let base_keys: HashSet<UpnpMappingKey> = Self::effective_baseline(&inner)
                .0
                .map(|b| b.upnp_mappings.iter().cloned().collect())
                .unwrap_or_default();
            let has_baseline = Self::effective_baseline(&inner).0.is_some();

            let mut pending = Vec::new();
            self.ensure_host_cache_fresh(&mut inner);
            for m in &mut upnp_state.mappings {
                let key = UpnpMappingKey {
                    protocol: m.protocol.clone(),
                    external_port: m.external_port,
                    internal_client: m.internal_client.clone(),
                    internal_port: m.internal_port,
                };
                m.is_new_vs_baseline = has_baseline && !base_keys.contains(&key);

                let ctx = self.resolve_host_context(&inner, None, Some(&m.internal_client));
                let host_note = format_host_summary(&ctx)
                    .map(|s| format!(" Target host: {s}."))
                    .unwrap_or_default();
                let hosts: Vec<WatchdogHostContext> =
                    has_useful_host_info(&ctx).then_some(ctx).into_iter().collect();

                if m.is_new_vs_baseline {
                    pending.push(PendingAlert {
                        fingerprint: format!("upnp:new_mapping:{}", m.id),
                        category: "upnp".to_string(),
                        severity: if m.is_risky_port { "high" } else { "warning" }.to_string(),
                        title: format!(
                            "New UPnP port forward: {} :{} → {}:{}",
                            m.protocol, m.external_port, m.internal_client, m.internal_port
                        ),
                        detail: format!(
                            "Description: '{}' (lease {}s). {}{}",
                            if m.description.is_empty() { "unnamed" } else { &m.description },
                            m.lease_duration_secs,
                            m.risk_reason.as_deref().unwrap_or("Not present in saved baseline."),
                            host_note
                        ),
                        hosts,
                        likely_causes: vec![
                            "A game console, P2P/BitTorrent client, media server (Plex/Jellyfin), or smart-home app requested inbound access via UPnP.".to_string(),
                            "Unauthorized IoT device or malware exposing an internal port to the internet — click [DELETE] if unrecognized.".to_string(),
                        ],
                    });
                } else if m.is_risky_port {
                    pending.push(PendingAlert {
                        fingerprint: format!("upnp:risky_mapping:{}", m.id),
                        category: "upnp".to_string(),
                        severity: "warning".to_string(),
                        title: format!(
                            "Risky UPnP forward: {} :{} → {}:{}",
                            m.protocol, m.external_port, m.internal_client, m.internal_port
                        ),
                        detail: format!(
                            "{}{}",
                            m.risk_reason
                                .clone()
                                .unwrap_or_else(|| "Exposes a sensitive port to the internet.".to_string()),
                            host_note
                        ),
                        hosts,
                        likely_causes: vec![
                            "Sensitive remote-admin or database service is reachable from the public internet through UPnP.".to_string(),
                            "Consider disabling UPnP on your router or clicking [DELETE] to remove this rule.".to_string(),
                        ],
                    });
                }
            }

            inner.upnp = upnp_state;
            let allow_toast = inner.bootstrapped;
            let (dirty, toasts) = Self::reconcile_category_alerts(
                &mut inner,
                &["upnp"],
                pending,
                allow_toast,
            );
            let persist = dirty.then(|| {
                (
                    inner.alerts.clone(),
                    inner.ignore_rules.clone(),
                    inner.settings.clone(),
                )
            });
            (persist, toasts)
        };

        if let Some((alerts, rules, settings)) = to_persist {
            save_persisted(&self.data_dir, &alerts, &rules, &settings);
        }
        for (title, body) in toasts {
            toast::send_windows_toast(&format!("HomeSOC Alert: {title}"), &body);
        }

        self.snapshot()
    }

    pub async fn delete_upnp_mapping(
        &self,
        req: DeleteUpnpMappingRequest,
    ) -> Result<WatchdogSnapshot, String> {
        upnp_igd::delete_upnp_port_mapping(&req).await?;
        Ok(self.trigger_upnp_refresh().await)
    }

    pub async fn verify_dns_online(&self) -> Result<DnsVerifyResult, String> {
        let res = arp_dns::verify_dns_online().await?;

        let (to_persist, toasts) = {
            let Ok(mut inner) = self.inner.write() else {
                return Ok(res);
            };
            inner.dns.last_verify = Some(res.clone());
            if res.status == "alert" {
                inner.dns.status = "alert".to_string();
            }

            let mut pending = Vec::new();
            if res.nxdomain_hijacked {
                pending.push(PendingAlert {
                    fingerprint: "dns:nxdomain_hijack".to_string(),
                    category: "dns_verify".to_string(),
                    severity: "high".to_string(),
                    title: "DNS NXDOMAIN hijacking detected".to_string(),
                    detail: format!(
                        "Nonexistent domain resolved locally to {} while {} returned NXDOMAIN.",
                        res.nxdomain_ips.join(", "),
                        res.doh_provider
                    ),
                    hosts: Vec::new(),
                    likely_causes: vec![
                        "Captive portal (hotel/public Wi-Fi), ISP search-redirect DNS, or a local DNS sinkhole.".to_string(),
                        "Active UDP/53 DNS hijacking — consider enabling DNS-over-HTTPS (DoH) in Windows settings.".to_string(),
                    ],
                });
            }
            for item in res.checks.iter().filter(|c| !c.matched && !c.doh_ips.is_empty()) {
                pending.push(PendingAlert {
                    fingerprint: format!("dns:verify_hijack:{}", item.domain),
                    category: "dns_verify".to_string(),
                    severity: "high".to_string(),
                    title: format!("DNS hijack mismatch on {}", item.domain),
                    detail: format!(
                        "Local [{}] vs {} [{}]. {}",
                        item.local_ips.join(", "),
                        item.doh_provider,
                        item.doh_ips.join(", "),
                        item.note
                    ),
                    hosts: Vec::new(),
                    likely_causes: vec![
                        "Local DNS filter (Pi-hole / AdGuard Home) or ISP transparently intercepting DNS responses.".to_string(),
                        "Captive portal or active DNS spoofing/hijacking on the path — try enabling encrypted DoH.".to_string(),
                    ],
                });
            }

            let (dirty, toasts) = Self::reconcile_category_alerts(
                &mut inner,
                &["dns_verify"],
                pending,
                true,
            );
            let persist = dirty.then(|| {
                (
                    inner.alerts.clone(),
                    inner.ignore_rules.clone(),
                    inner.settings.clone(),
                )
            });
            (persist, toasts)
        };

        if let Some((alerts, rules, settings)) = to_persist {
            save_persisted(&self.data_dir, &alerts, &rules, &settings);
        }
        for (title, body) in toasts {
            toast::send_windows_toast(&format!("HomeSOC Alert: {title}"), &body);
        }

        Ok(res)
    }

    pub async fn probe_dhcp_online(&self) -> DhcpProbeResult {
        let expected = self
            .inner
            .read()
            .ok()
            .and_then(|i| i.dhcp.expected_dhcp_server.clone());
        let res = tokio::task::spawn_blocking(move || {
            dhcp_probe::probe_dhcp_servers(expected.as_deref())
        })
        .await
        .unwrap_or_else(|e| DhcpProbeResult {
            probed_at: Utc::now().to_rfc3339(),
            offers: Vec::new(),
            status: "unavailable".to_string(),
            message: format!("DHCP probe task failed: {e}"),
        });

        if let Ok(mut inner) = self.inner.write() {
            inner.dhcp.last_probe = Some(res.clone());
        }
        let _ = self.trigger_fast_check().await;
        res
    }

    pub fn ack_alert(&self, id: &str) -> WatchdogSnapshot {
        let to_persist = {
            let Ok(mut inner) = self.inner.write() else {
                return self.snapshot();
            };
            if let Some(a) = inner.alerts.iter_mut().find(|a| a.id == id) {
                a.acknowledged = true;
                Some((
                    inner.alerts.clone(),
                    inner.ignore_rules.clone(),
                    inner.settings.clone(),
                ))
            } else {
                None
            }
        };
        if let Some((alerts, rules, settings)) = to_persist {
            save_persisted(&self.data_dir, &alerts, &rules, &settings);
        }
        self.snapshot()
    }

    pub fn ignore_alert(&self, id: &str) -> WatchdogSnapshot {
        let to_persist = {
            let Ok(mut inner) = self.inner.write() else {
                return self.snapshot();
            };
            let target = inner
                .alerts
                .iter()
                .find(|a| a.id == id)
                .map(|a| (a.fingerprint.clone(), a.category.clone(), a.title.clone()));
            if let Some((fp, cat, title)) = target {
                if !inner.ignore_rules.iter().any(|r| r.fingerprint == fp) {
                    inner.ignore_rules.push(WatchdogIgnoreRule {
                        fingerprint: fp.clone(),
                        category: cat,
                        label: title,
                        created_at: Utc::now().to_rfc3339(),
                    });
                }
                for a in &mut inner.alerts {
                    if a.fingerprint == fp {
                        a.ignored = true;
                        a.acknowledged = true;
                    }
                }
                Some((
                    inner.alerts.clone(),
                    inner.ignore_rules.clone(),
                    inner.settings.clone(),
                ))
            } else {
                None
            }
        };
        if let Some((alerts, rules, settings)) = to_persist {
            save_persisted(&self.data_dir, &alerts, &rules, &settings);
        }
        self.snapshot()
    }

    pub fn remove_ignore_rule(&self, fingerprint: &str) -> WatchdogSnapshot {
        let to_persist = {
            let Ok(mut inner) = self.inner.write() else {
                return self.snapshot();
            };
            let before = inner.ignore_rules.len();
            inner.ignore_rules.retain(|r| r.fingerprint != fingerprint);
            for a in &mut inner.alerts {
                if a.fingerprint == fingerprint {
                    a.ignored = false;
                }
            }
            (inner.ignore_rules.len() != before).then(|| {
                (
                    inner.alerts.clone(),
                    inner.ignore_rules.clone(),
                    inner.settings.clone(),
                )
            })
        };
        if let Some((alerts, rules, settings)) = to_persist {
            save_persisted(&self.data_dir, &alerts, &rules, &settings);
        }
        self.snapshot()
    }

    pub fn clear_acknowledged_alerts(&self) -> WatchdogSnapshot {
        let to_persist = {
            let Ok(mut inner) = self.inner.write() else {
                return self.snapshot();
            };
            inner.alerts.retain(|a| !a.acknowledged || a.active);
            (
                inner.alerts.clone(),
                inner.ignore_rules.clone(),
                inner.settings.clone(),
            )
        };
        save_persisted(&self.data_dir, &to_persist.0, &to_persist.1, &to_persist.2);
        self.snapshot()
    }

    pub fn set_toast_enabled(&self, enabled: bool) -> WatchdogSnapshot {
        let to_persist = {
            let Ok(mut inner) = self.inner.write() else {
                return self.snapshot();
            };
            inner.settings.toast_enabled = enabled;
            (
                inner.alerts.clone(),
                inner.ignore_rules.clone(),
                inner.settings.clone(),
            )
        };
        save_persisted(&self.data_dir, &to_persist.0, &to_persist.1, &to_persist.2);
        self.snapshot()
    }

    pub fn snapshot(&self) -> WatchdogSnapshot {
        let Ok(inner) = self.inner.read() else {
            return WatchdogSnapshot {
                running: false,
                baseline_source: "none".to_string(),
                baseline_saved_at: None,
                last_fast_tick: None,
                last_upnp_tick: None,
                active_high_count: 0,
                active_warning_count: 0,
                unacked_count: 0,
                arp: empty_arp(),
                upnp: empty_upnp(),
                dns: empty_dns(),
                dhcp: empty_dhcp(&self.dhcp_monitor),
                alerts: Vec::new(),
                ignore_rules: Vec::new(),
                settings: WatchdogSettings::default(),
            };
        };

        let active_high_count = inner
            .alerts
            .iter()
            .filter(|a| a.active && !a.ignored && a.severity == "high")
            .count();
        let active_warning_count = inner
            .alerts
            .iter()
            .filter(|a| a.active && !a.ignored && a.severity == "warning")
            .count();
        let unacked_count = inner
            .alerts
            .iter()
            .filter(|a| a.active && !a.ignored && !a.acknowledged && a.severity != "info")
            .count();
        let baseline_saved_at = Self::effective_baseline(&inner)
            .0
            .map(|b| b.saved_at.clone());

        WatchdogSnapshot {
            running: inner.running,
            baseline_source: inner.baseline_source.clone(),
            baseline_saved_at,
            last_fast_tick: inner.last_fast_tick.clone(),
            last_upnp_tick: inner.last_upnp_tick.clone(),
            active_high_count,
            active_warning_count,
            unacked_count,
            arp: inner.arp.clone(),
            upnp: inner.upnp.clone(),
            dns: inner.dns.clone(),
            dhcp: inner.dhcp.clone(),
            alerts: inner.alerts.clone(),
            ignore_rules: inner.ignore_rules.clone(),
            settings: inner.settings.clone(),
        }
    }
}

pub fn start_watchdog_monitor(engine: Arc<WatchdogEngine>) {
    if let Ok(mut inner) = engine.inner.write() {
        inner.running = true;
    }

    let fast_engine = engine.clone();
    tokio::spawn(async move {
        fast_engine.trigger_fast_check().await;
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.tick().await;
        loop {
            interval.tick().await;
            fast_engine.trigger_fast_check().await;
        }
    });

    let upnp_engine = engine;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        upnp_engine.trigger_upnp_refresh().await;
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            upnp_engine.trigger_upnp_refresh().await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_cross_subnet_dup_mac_causes_with_adguard_and_laa() {
        let ips = vec!["172.18.11.218".to_string(), "192.168.1.222".to_string()];
        let causes = dup_mac_likely_causes(&ips, false, true, Some("Pixel 8 Pro"));
        let joined = causes.join(" ");
        assert!(joined.contains("AdGuard"), "expected AdGuard explanation: {joined}");
        assert!(joined.contains("Pixel 8 Pro"), "expected device name: {joined}");
        assert!(joined.contains("4G/5G"), "expected cellular clarification: {joined}");
        assert!(joined.contains("172.16–172.31"), "expected 172.x note: {joined}");
    }

    #[test]
    fn deserializes_legacy_watchdog_alert_without_hosts_or_causes() {
        let raw = r#"{
            "id": "wd-1",
            "fingerprint": "arp:dup_mac:62:9D:A2:EC:CA:C5",
            "category": "arp",
            "severity": "warning",
            "title": "Duplicate MAC",
            "detail": "test",
            "first_seen": "2026-12-22T17:00:00Z",
            "last_seen": "2026-12-22T18:00:00Z",
            "occurrences": 3,
            "acknowledged": false,
            "ignored": false,
            "active": true
        }"#;
        let parsed: WatchdogAlert = serde_json::from_str(raw).expect("legacy alert should load");
        assert!(parsed.hosts.is_empty());
        assert!(parsed.likely_causes.is_empty());
    }
}
