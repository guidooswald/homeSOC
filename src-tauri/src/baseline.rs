use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;

use crate::models::{
    BaselineDeviceSnapshot, BaselineInfo, BaselineTlsSnapshot, DriftChange, DriftReport,
    NetworkBaseline, ScanResult, SecurityFinding, TrustStatus, WatchdogBaselineSnapshot,
};

const BASELINE_FILENAME: &str = "baseline.json";

const HIGH_RISK_DRIFT_PORTS: &[u16] = &[21, 22, 23, 445, 2375, 3389, 5555, 5900, 6379];

fn baseline_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join(BASELINE_FILENAME)
}

pub fn baseline_from_scan(scan: &ScanResult) -> NetworkBaseline {
    baseline_from_scan_with_watchdog(scan, None)
}

pub fn baseline_from_scan_with_watchdog(
    scan: &ScanResult,
    watchdog: Option<WatchdogBaselineSnapshot>,
) -> NetworkBaseline {
    let mut devices: Vec<BaselineDeviceSnapshot> = scan
        .devices
        .iter()
        .map(|d| {
            let mut ports: Vec<u16> = d.open_ports.iter().map(|p| p.port).collect();
            ports.sort_unstable();
            ports.dedup();

            let mut tls_certs: Vec<BaselineTlsSnapshot> = d
                .open_ports
                .iter()
                .filter_map(|p| {
                    p.tls.as_ref().map(|t| BaselineTlsSnapshot {
                        port: p.port,
                        subject_cn: t.subject_cn.clone(),
                        issuer_cn: t.issuer_cn.clone(),
                        not_after: t.not_after.clone(),
                    })
                })
                .collect();
            tls_certs.sort_by_key(|c| c.port);

            BaselineDeviceSnapshot {
                id: d.id.clone(),
                ip: d.ip.clone(),
                mac: d.mac.clone(),
                vendor: d.vendor.clone(),
                display_name: d.display_name.clone(),
                hostname: d.hostname.clone(),
                mdns_hostname: d.mdns_hostname.clone(),
                netbios_name: d.netbios.as_ref().and_then(|n| n.computer_name.clone()),
                trust_status: d.trust_status,
                is_gateway: d.is_gateway,
                open_ports: ports,
                tls_certs,
            }
        })
        .collect();

    devices.sort_by(|a, b| a.id.cmp(&b.id));

    NetworkBaseline {
        saved_at: Utc::now().to_rfc3339(),
        cidr: scan.cidr.clone(),
        devices,
        watchdog,
    }
}

pub fn save_watchdog_baseline_only(
    app_data_dir: &Path,
    watchdog: WatchdogBaselineSnapshot,
    fallback_cidr: &str,
) -> Result<BaselineInfo, String> {
    let mut existing = load_baseline(app_data_dir)?.unwrap_or_else(|| NetworkBaseline {
        saved_at: Utc::now().to_rfc3339(),
        cidr: fallback_cidr.to_string(),
        devices: Vec::new(),
        watchdog: None,
    });
    existing.saved_at = Utc::now().to_rfc3339();
    existing.watchdog = Some(watchdog);
    save_baseline(app_data_dir, &existing)
}

pub fn save_baseline(app_data_dir: &Path, baseline: &NetworkBaseline) -> Result<BaselineInfo, String> {
    fs::create_dir_all(app_data_dir)
        .map_err(|e| format!("Failed to create app data directory: {e}"))?;
    let path = baseline_path(app_data_dir);
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_string_pretty(baseline)
        .map_err(|e| format!("Failed to serialize baseline: {e}"))?;
    fs::write(&tmp, body.as_bytes())
        .map_err(|e| format!("Failed to write temporary baseline file: {e}"))?;
    if path.exists() {
        let _ = fs::remove_file(&path);
    }
    fs::rename(&tmp, &path)
        .map_err(|e| format!("Failed to finalize baseline file: {e}"))?;

    Ok(BaselineInfo {
        saved_at: baseline.saved_at.clone(),
        cidr: baseline.cidr.clone(),
        device_count: baseline.devices.len(),
    })
}

pub fn load_baseline(app_data_dir: &Path) -> Result<Option<NetworkBaseline>, String> {
    let path = baseline_path(app_data_dir);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Failed to read baseline file: {e}"))?;
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let parsed = serde_json::from_str::<NetworkBaseline>(&raw)
        .map_err(|e| format!("Failed to parse baseline JSON: {e}"))?;
    Ok(Some(parsed))
}

pub fn get_baseline_info(app_data_dir: &Path) -> Result<Option<BaselineInfo>, String> {
    Ok(load_baseline(app_data_dir)?.map(|b| BaselineInfo {
        saved_at: b.saved_at,
        cidr: b.cidr,
        device_count: b.devices.len(),
    }))
}

pub fn clear_baseline(app_data_dir: &Path) -> Result<bool, String> {
    let path = baseline_path(app_data_dir);
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(&path)
        .map_err(|e| format!("Failed to remove baseline file: {e}"))?;
    Ok(true)
}

fn sev_rank(sev: &str) -> u8 {
    match sev {
        "high" => 0,
        "warning" => 1,
        _ => 2,
    }
}

fn format_ports_list(ports: &[u16]) -> String {
    const LIMIT: usize = 8;
    let shown: Vec<String> = ports.iter().take(LIMIT).map(|p| p.to_string()).collect();
    if ports.len() > LIMIT {
        format!("{} (+{} more)", shown.join(", "), ports.len() - LIMIT)
    } else {
        shown.join(", ")
    }
}

pub fn evaluate_drift(
    current: &ScanResult,
    reference: Option<(&NetworkBaseline, &str)>,
) -> DriftReport {
    let compared_at = Utc::now().to_rfc3339();
    let Some((baseline, source)) = reference else {
        return DriftReport {
            source: "none".to_string(),
            baseline_saved_at: None,
            baseline_cidr: None,
            compared_at,
            total_changes: 0,
            high_count: 0,
            warning_count: 0,
            info_count: 0,
            new_devices: 0,
            missing_devices: 0,
            changed_devices: 0,
            changes: Vec::new(),
        };
    };

    let mut by_id: HashMap<String, &BaselineDeviceSnapshot> = HashMap::new();
    let mut by_ip: HashMap<String, &BaselineDeviceSnapshot> = HashMap::new();
    for bdev in &baseline.devices {
        by_id.insert(bdev.id.to_ascii_uppercase(), bdev);
        if !bdev.ip.trim().is_empty() && bdev.ip != "—" {
            by_ip.insert(bdev.ip.clone(), bdev);
        }
    }

    let mut changes: Vec<DriftChange> = Vec::new();
    let mut seen_baseline_ids: HashSet<String> = HashSet::new();
    let mut new_devices_count = 0usize;
    let mut changed_device_ids: HashSet<String> = HashSet::new();

    for cur in &current.devices {
        let norm_id = cur.id.to_ascii_uppercase();

        // Check IP -> MAC takeover / spoofing before regular diff
        if let Some(ip_owner) = by_ip.get(&cur.ip) {
            let cur_mac_norm = cur.mac.as_deref().map(str::to_ascii_uppercase);
            let owner_mac_norm = ip_owner.mac.as_deref().map(str::to_ascii_uppercase);
            if let (Some(cm), Some(om)) = (&cur_mac_norm, &owner_mac_norm) {
                if cm != om {
                    let is_gw = cur.is_gateway || ip_owner.is_gateway;
                    let kind = if is_gw {
                        "gateway_mac_changed"
                    } else {
                        "ip_mac_conflict"
                    };
                    let title = if is_gw {
                        "Drift: Gateway MAC address changed"
                    } else {
                        "Drift: IP claimed by different MAC"
                    };
                    changed_device_ids.insert(cur.id.clone());
                    changes.push(DriftChange {
                        device_id: cur.id.clone(),
                        device_name: cur.display_name.clone(),
                        ip: cur.ip.clone(),
                        mac: cur.mac.clone(),
                        kind: kind.to_string(),
                        severity: "high".to_string(),
                        title: title.to_string(),
                        detail: format!(
                            "IP {} was previously mapped to MAC {} ({}), now responding with MAC {} ({}). Potential ARP spoofing or hardware swap.",
                            cur.ip,
                            om,
                            ip_owner.vendor.as_deref().unwrap_or("Unknown vendor"),
                            cm,
                            cur.vendor.as_deref().unwrap_or("Unknown vendor")
                        ),
                    });
                }
            }
        }

        let Some(ref_dev) = by_id.get(&norm_id).copied() else {
            new_devices_count += 1;
            let severity = if matches!(cur.trust_status, TrustStatus::Suspicious | TrustStatus::Untrusted) {
                "high"
            } else if matches!(cur.trust_status, TrustStatus::Unknown) || cur.is_randomized_mac {
                "warning"
            } else {
                "info"
            };
            let title = if cur.is_randomized_mac {
                "Drift: New device joined (randomized MAC)"
            } else {
                "Drift: New device joined LAN"
            };
            changes.push(DriftChange {
                device_id: cur.id.clone(),
                device_name: cur.display_name.clone(),
                ip: cur.ip.clone(),
                mac: cur.mac.clone(),
                kind: "new_device".to_string(),
                severity: severity.to_string(),
                title: title.to_string(),
                detail: format!(
                    "Host {} ({}) at {} was not present in baseline.",
                    cur.display_name,
                    cur.vendor.as_deref().unwrap_or("Unknown vendor"),
                    cur.ip
                ),
            });
            continue;
        };

        seen_baseline_ids.insert(ref_dev.id.to_ascii_uppercase());

        // 1. IP address changed
        if !ref_dev.ip.is_empty() && ref_dev.ip != cur.ip {
            changed_device_ids.insert(cur.id.clone());
            changes.push(DriftChange {
                device_id: cur.id.clone(),
                device_name: cur.display_name.clone(),
                ip: cur.ip.clone(),
                mac: cur.mac.clone(),
                kind: "ip_changed".to_string(),
                severity: if ref_dev.is_gateway || cur.is_gateway {
                    "warning"
                } else {
                    "info"
                }
                .to_string(),
                title: "Drift: Device IP address changed".to_string(),
                detail: format!("IP moved from {} to {}.", ref_dev.ip, cur.ip),
            });
        }

        // 2. Port surface diff
        let ref_ports: BTreeSet<u16> = ref_dev.open_ports.iter().copied().collect();
        let cur_ports: BTreeSet<u16> = cur.open_ports.iter().map(|p| p.port).collect();

        let added_ports: Vec<u16> = cur_ports.difference(&ref_ports).copied().collect();
        if !added_ports.is_empty() {
            let has_high_risk_port = added_ports
                .iter()
                .any(|p| HIGH_RISK_DRIFT_PORTS.contains(p));
            let severity = if has_high_risk_port || cur.trust_status == TrustStatus::Safe {
                "high"
            } else {
                "warning"
            };
            changed_device_ids.insert(cur.id.clone());
            changes.push(DriftChange {
                device_id: cur.id.clone(),
                device_name: cur.display_name.clone(),
                ip: cur.ip.clone(),
                mac: cur.mac.clone(),
                kind: "new_ports".to_string(),
                severity: severity.to_string(),
                title: format!(
                    "Drift: {} newly opened port(s)",
                    added_ports.len()
                ),
                detail: format!(
                    "New open TCP port(s) not in baseline: {}.",
                    format_ports_list(&added_ports)
                ),
            });
        }

        let removed_ports: Vec<u16> = ref_ports.difference(&cur_ports).copied().collect();
        if !removed_ports.is_empty() {
            changed_device_ids.insert(cur.id.clone());
            changes.push(DriftChange {
                device_id: cur.id.clone(),
                device_name: cur.display_name.clone(),
                ip: cur.ip.clone(),
                mac: cur.mac.clone(),
                kind: "closed_ports".to_string(),
                severity: "info".to_string(),
                title: format!("Drift: {} port(s) closed", removed_ports.len()),
                detail: format!(
                    "Previously open port(s) no longer responding: {}.",
                    format_ports_list(&removed_ports)
                ),
            });
        }

        // 3. TLS certificate changes on matching ports
        let ref_tls: HashMap<u16, &BaselineTlsSnapshot> =
            ref_dev.tls_certs.iter().map(|t| (t.port, t)).collect();
        for port_info in &cur.open_ports {
            if let (Some(base_cert), Some(cur_cert)) = (ref_tls.get(&port_info.port), &port_info.tls) {
                let changed = base_cert.subject_cn != cur_cert.subject_cn
                    || base_cert.issuer_cn != cur_cert.issuer_cn
                    || base_cert.not_after != cur_cert.not_after;
                if changed {
                    changed_device_ids.insert(cur.id.clone());
                    changes.push(DriftChange {
                        device_id: cur.id.clone(),
                        device_name: cur.display_name.clone(),
                        ip: cur.ip.clone(),
                        mac: cur.mac.clone(),
                        kind: "tls_cert_changed".to_string(),
                        severity: "high".to_string(),
                        title: format!("Drift: TLS certificate changed on port {}", port_info.port),
                        detail: format!(
                            "Port {} cert changed from subject='{}' (exp {}) to subject='{}' (exp {}).",
                            port_info.port,
                            base_cert.subject_cn.as_deref().unwrap_or("?"),
                            base_cert.not_after,
                            cur_cert.subject_cn.as_deref().unwrap_or("?"),
                            cur_cert.not_after
                        ),
                    });
                }
            }
        }

        // 4. Identity / hostname / NetBIOS / vendor drift
        let mut id_diffs = Vec::new();
        if let (Some(old), Some(new)) = (&ref_dev.hostname, &cur.hostname) {
            if !old.eq_ignore_ascii_case(new) {
                id_diffs.push(format!("hostname '{old}' -> '{new}'"));
            }
        }
        if let (Some(old), Some(new)) = (&ref_dev.mdns_hostname, &cur.mdns_hostname) {
            if !old.eq_ignore_ascii_case(new) {
                id_diffs.push(format!("mDNS '{old}' -> '{new}'"));
            }
        }
        let cur_nb = cur.netbios.as_ref().and_then(|n| n.computer_name.as_ref());
        if let (Some(old), Some(new)) = (&ref_dev.netbios_name, cur_nb) {
            if !old.eq_ignore_ascii_case(new) {
                id_diffs.push(format!("NetBIOS '{old}' -> '{new}'"));
            }
        }
        if let (Some(old), Some(new)) = (&ref_dev.vendor, &cur.vendor) {
            if !old.eq_ignore_ascii_case(new) {
                id_diffs.push(format!("vendor '{old}' -> '{new}'"));
            }
        }
        if !id_diffs.is_empty() {
            changed_device_ids.insert(cur.id.clone());
            changes.push(DriftChange {
                device_id: cur.id.clone(),
                device_name: cur.display_name.clone(),
                ip: cur.ip.clone(),
                mac: cur.mac.clone(),
                kind: "identity_changed".to_string(),
                severity: "warning".to_string(),
                title: "Drift: Device identity metadata changed".to_string(),
                detail: id_diffs.join("; "),
            });
        }
    }

    // Missing baseline devices
    let mut missing_devices_count = 0usize;
    for bdev in &baseline.devices {
        if !seen_baseline_ids.contains(&bdev.id.to_ascii_uppercase()) {
            missing_devices_count += 1;
            let severity = if bdev.is_gateway || bdev.trust_status == TrustStatus::Safe {
                "warning"
            } else {
                "info"
            };
            changes.push(DriftChange {
                device_id: bdev.id.clone(),
                device_name: bdev.display_name.clone(),
                ip: bdev.ip.clone(),
                mac: bdev.mac.clone(),
                kind: "missing_device".to_string(),
                severity: severity.to_string(),
                title: "Drift: Baseline device offline / missing".to_string(),
                detail: format!(
                    "Trusted/known host '{}' (last seen at {}) did not respond in this scan.",
                    bdev.display_name, bdev.ip
                ),
            });
        }
    }

    changes.sort_by(|a, b| {
        sev_rank(&a.severity)
            .cmp(&sev_rank(&b.severity))
            .then_with(|| a.device_name.to_ascii_lowercase().cmp(&b.device_name.to_ascii_lowercase()))
            .then_with(|| a.kind.cmp(&b.kind))
    });

    let high_count = changes.iter().filter(|c| c.severity == "high").count();
    let warning_count = changes.iter().filter(|c| c.severity == "warning").count();
    let info_count = changes.iter().filter(|c| c.severity == "info").count();

    DriftReport {
        source: source.to_string(),
        baseline_saved_at: Some(baseline.saved_at.clone()),
        baseline_cidr: Some(baseline.cidr.clone()),
        compared_at,
        total_changes: changes.len(),
        high_count,
        warning_count,
        info_count,
        new_devices: new_devices_count,
        missing_devices: missing_devices_count,
        changed_devices: changed_device_ids.len(),
        changes,
    }
}

pub fn attach_drift_findings_to_devices(scan: &mut ScanResult, report: &DriftReport) {
    for dev in &mut scan.devices {
        dev.findings.retain(|f| !f.title.starts_with("Drift:"));
    }
    let mut by_dev: HashMap<String, Vec<SecurityFinding>> = HashMap::new();
    for ch in &report.changes {
        if ch.kind == "missing_device" {
            continue;
        }
        by_dev
            .entry(ch.device_id.to_ascii_uppercase())
            .or_default()
            .push(SecurityFinding {
                severity: ch.severity.clone(),
                title: ch.title.clone(),
                detail: ch.detail.clone(),
            });
    }
    for dev in &mut scan.devices {
        if let Some(extra) = by_dev.remove(&dev.id.to_ascii_uppercase()) {
            dev.findings.extend(extra);
        }
    }
}

pub fn apply_drift_to_scan(scan: &mut ScanResult, report: DriftReport) {
    attach_drift_findings_to_devices(scan, &report);
    scan.drift = Some(report);
}

pub fn evaluate_scan_drift_from_dir(
    app_data_dir: &Path,
    current: &mut ScanResult,
    previous_scan: Option<&ScanResult>,
) {
    if let Ok(Some(saved_base)) = load_baseline(app_data_dir) {
        let report = evaluate_drift(current, Some((&saved_base, "baseline")));
        apply_drift_to_scan(current, report);
        return;
    }

    if let Some(prev) = previous_scan {
        if !prev.devices.is_empty() && prev.cidr == current.cidr {
            let prev_base = baseline_from_scan(prev);
            let report = evaluate_drift(current, Some((&prev_base, "previous_scan")));
            apply_drift_to_scan(current, report);
            return;
        }
    }

    let report = evaluate_drift(current, None);
    apply_drift_to_scan(current, report);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DeviceInfo, PortInfo, TlsCertInfo};

    fn make_port(port: u16, tls_cn: Option<&str>) -> PortInfo {
        PortInfo {
            port,
            protocol: "tcp".to_string(),
            service: format!("svc-{port}"),
            banner: None,
            http_status: None,
            http_server: None,
            http_title: None,
            tls: tls_cn.map(|cn| TlsCertInfo {
                subject_cn: Some(cn.to_string()),
                subject_org: None,
                issuer_cn: Some("Test CA".to_string()),
                sans: Vec::new(),
                not_before: "2026-01-01".to_string(),
                not_after: "2027-01-01".to_string(),
                is_self_signed: true,
                is_expired: false,
            }),
            risk_note: None,
        }
    }

    fn make_device(
        id: &str,
        ip: &str,
        mac: Option<&str>,
        name: &str,
        trust: TrustStatus,
        is_gateway: bool,
        ports: Vec<PortInfo>,
    ) -> DeviceInfo {
        DeviceInfo {
            id: id.to_string(),
            ip: ip.to_string(),
            mac: mac.map(str::to_string),
            vendor: Some("VendorA".to_string()),
            is_randomized_mac: false,
            is_gateway,
            is_local_host: false,
            hostname: Some(format!("{name}.lan")),
            display_name: name.to_string(),
            device_category: "Workstation".to_string(),
            os_hint: None,
            latency_ms: Some(2),
            ttl: Some(64),
            open_ports: ports,
            mdns_hostname: None,
            mdns_services: Vec::new(),
            upnp: None,
            netbios: None,
            dhcp: None,
            unicast_mdns: None,
            findings: Vec::new(),
            trust_status: trust,
            custom_name: None,
            custom_category: None,
            notes: None,
            first_seen: "2026-12-18T10:00:00Z".to_string(),
            last_seen: "2026-12-18T10:00:00Z".to_string(),
            online: true,
        }
    }

    fn make_scan(devices: Vec<DeviceInfo>) -> ScanResult {
        ScanResult {
            cidr: "192.168.1.0/24".to_string(),
            started_at: "2026-12-18T10:00:00Z".to_string(),
            finished_at: "2026-12-18T10:00:05Z".to_string(),
            duration_ms: 5000,
            devices,
            drift: None,
        }
    }

    #[test]
    fn detects_new_missing_mac_takeover_ports_tls_and_identity_drift() {
        let base_scan = make_scan(vec![
            make_device(
                "AA:BB:CC:00:00:01",
                "192.168.1.1",
                Some("AA:BB:CC:00:00:01"),
                "Router",
                TrustStatus::Safe,
                true,
                vec![make_port(443, Some("router.local"))],
            ),
            make_device(
                "AA:BB:CC:00:00:02",
                "192.168.1.20",
                Some("AA:BB:CC:00:00:02"),
                "NAS",
                TrustStatus::Safe,
                false,
                vec![make_port(443, Some("nas.local"))],
            ),
            make_device(
                "AA:BB:CC:00:00:03",
                "192.168.1.30",
                Some("AA:BB:CC:00:00:03"),
                "Printer",
                TrustStatus::Safe,
                false,
                vec![make_port(631, None)],
            ),
        ]);
        let baseline = baseline_from_scan(&base_scan);

        // Current scan:
        // - Router MAC changed on 192.168.1.1 (spoofed gateway!) + Router missing
        // - NAS opened port 22 and changed TLS CN + hostname changed
        // - Printer missing
        // - Brand new Unknown device at .99
        let mut nas = make_device(
            "AA:BB:CC:00:00:02",
            "192.168.1.20",
            Some("AA:BB:CC:00:00:02"),
            "NAS",
            TrustStatus::Safe,
            false,
            vec![make_port(443, Some("evil-mitm.local")), make_port(22, None)],
        );
        nas.hostname = Some("nas-renamed.lan".to_string());

        let mut cur_scan = make_scan(vec![
            make_device(
                "DE:AD:BE:EF:00:01",
                "192.168.1.1",
                Some("DE:AD:BE:EF:00:01"),
                "RogueGW",
                TrustStatus::Unknown,
                true,
                Vec::new(),
            ),
            nas,
            make_device(
                "11:22:33:44:55:66",
                "192.168.1.99",
                Some("11:22:33:44:55:66"),
                "UnknownBox",
                TrustStatus::Unknown,
                false,
                Vec::new(),
            ),
        ]);

        let report = evaluate_drift(&cur_scan, Some((&baseline, "baseline")));
        assert_eq!(report.source, "baseline");
        assert!(report.changes.iter().any(|c| c.kind == "gateway_mac_changed"));
        assert!(report.changes.iter().any(|c| c.kind == "new_ports" && c.severity == "high"));
        assert!(report.changes.iter().any(|c| c.kind == "tls_cert_changed"));
        assert!(report.changes.iter().any(|c| c.kind == "identity_changed"));
        assert!(report.changes.iter().any(|c| c.kind == "new_device" && c.ip == "192.168.1.99"));
        assert!(report.changes.iter().any(|c| c.kind == "missing_device" && c.ip == "192.168.1.30"));

        apply_drift_to_scan(&mut cur_scan, report);
        let nas_dev = cur_scan
            .devices
            .iter()
            .find(|d| d.id == "AA:BB:CC:00:00:02")
            .unwrap();
        assert!(nas_dev.findings.iter().any(|f| f.title.starts_with("Drift:")));
    }

    #[test]
    fn clean_scan_against_saved_baseline_reports_zero_drift() {
        let scan = make_scan(vec![make_device(
            "AA:BB:CC:00:00:10",
            "192.168.1.10",
            Some("AA:BB:CC:00:00:10"),
            "Workstation",
            TrustStatus::Safe,
            false,
            vec![make_port(80, None)],
        )]);
        let base = baseline_from_scan(&scan);
        let report = evaluate_drift(&scan, Some((&base, "baseline")));
        assert_eq!(report.total_changes, 0);
        assert!(report.changes.is_empty());
    }

    #[test]
    fn saves_reloads_and_clears_baseline_atomically() {
        let dir = std::env::temp_dir().join("homesoc_baseline_store_test");
        let _ = fs::remove_dir_all(&dir);

        let scan = make_scan(vec![make_device(
            "AA:BB:CC:00:00:10",
            "192.168.1.10",
            Some("AA:BB:CC:00:00:10"),
            "Workstation",
            TrustStatus::Safe,
            false,
            Vec::new(),
        )]);
        let base = baseline_from_scan(&scan);
        let info = save_baseline(&dir, &base).expect("save_baseline");
        assert_eq!(info.device_count, 1);

        let loaded = get_baseline_info(&dir).expect("get_baseline_info").expect("some");
        assert_eq!(loaded.cidr, "192.168.1.0/24");

        assert!(clear_baseline(&dir).expect("clear"));
        assert!(get_baseline_info(&dir).expect("empty").is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
