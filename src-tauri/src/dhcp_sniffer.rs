use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::Utc;

use crate::models::{DhcpFingerprint, ObservedDhcpServer};

const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

pub struct DhcpMonitor {
    data_dir: PathBuf,
    by_mac: RwLock<HashMap<String, DhcpFingerprint>>,
    observed_servers: RwLock<HashMap<String, ObservedDhcpServer>>,
    active: AtomicBool,
    status_msg: RwLock<Option<String>>,
}

impl DhcpMonitor {
    pub fn load_from_dir(data_dir: PathBuf) -> Arc<Self> {
        let path = Self::file_path(&data_dir);
        let initial: HashMap<String, DhcpFingerprint> = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, DhcpFingerprint>>(&s).ok())
            .unwrap_or_default();

        Arc::new(Self {
            data_dir,
            by_mac: RwLock::new(initial),
            observed_servers: RwLock::new(HashMap::new()),
            active: AtomicBool::new(false),
            status_msg: RwLock::new(None),
        })
    }

    fn file_path(data_dir: &Path) -> PathBuf {
        data_dir.join("dhcp_fingerprints.json")
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn status(&self) -> Option<String> {
        self.status_msg.read().ok().and_then(|g| g.clone())
    }

    pub fn record_fingerprint(&self, incoming: DhcpFingerprint) {
        let key = incoming.mac.to_ascii_uppercase();
        let snapshot = {
            let Ok(mut map) = self.by_mac.write() else {
                return;
            };
            let entry = map.entry(key.clone()).or_insert_with(|| incoming.clone());
            if incoming.last_ip.is_some() {
                entry.last_ip = incoming.last_ip;
            }
            if incoming.hostname.is_some() {
                entry.hostname = incoming.hostname;
            }
            if incoming.vendor_class.is_some() {
                entry.vendor_class = incoming.vendor_class;
            }
            if !incoming.param_req_list.is_empty() {
                entry.param_req_list = incoming.param_req_list;
            }
            if incoming.server_id.is_some() {
                entry.server_id = incoming.server_id.clone();
            }
            let (os_g, dev_g) = classify_dhcp_fingerprint(
                entry.hostname.as_deref(),
                entry.vendor_class.as_deref(),
                &entry.param_req_list,
            );
            if os_g.is_some() {
                entry.os_guess = os_g;
            }
            if dev_g.is_some() {
                entry.device_guess = dev_g;
            }
            entry.last_seen = incoming.last_seen.clone();

            if map.len() > 256 {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by(|a, b| a.1.last_seen.cmp(&b.1.last_seen))
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
            map.clone()
        };

        if let Some(srv_ip) = incoming.server_id.as_deref() {
            let trimmed = srv_ip.trim();
            if !trimmed.is_empty() {
                if let Ok(mut servers) = self.observed_servers.write() {
                    let now = incoming.last_seen.clone();
                    let entry = servers.entry(trimmed.to_string()).or_insert_with(|| {
                        ObservedDhcpServer {
                            server_ip: trimmed.to_string(),
                            source: "option54_broadcast".to_string(),
                            first_seen: now.clone(),
                            last_seen: now.clone(),
                            lease_count: 0,
                            offered_gateway: None,
                            offered_dns: Vec::new(),
                            expected: true,
                        }
                    });
                    entry.lease_count = entry.lease_count.saturating_add(1);
                    entry.last_seen = now;
                    if servers.len() > 64 {
                        if let Some(oldest) = servers
                            .iter()
                            .min_by(|a, b| a.1.last_seen.cmp(&b.1.last_seen))
                            .map(|(k, _)| k.clone())
                        {
                            servers.remove(&oldest);
                        }
                    }
                }
            }
        }

        let _ = fs::create_dir_all(&self.data_dir);
        if let Ok(json) = serde_json::to_string_pretty(&snapshot) {
            let final_path = Self::file_path(&self.data_dir);
            let tmp_path = final_path.with_extension("json.tmp");
            if fs::write(&tmp_path, json).is_ok() {
                let _ = fs::rename(&tmp_path, &final_path);
            }
        }
    }

    pub fn lookup(&self, mac: Option<&str>, ip: Option<&str>) -> Option<DhcpFingerprint> {
        let Ok(map) = self.by_mac.read() else {
            return None;
        };
        if let Some(m) = mac {
            let norm = m.trim().replace('-', ":").to_ascii_uppercase();
            if let Some(hit) = map.get(&norm) {
                return Some(hit.clone());
            }
        }
        if let Some(ip_str) = ip.map(str::trim).filter(|s| !s.is_empty()) {
            return map
                .values()
                .filter(|v| v.last_ip.as_deref() == Some(ip_str))
                .max_by(|a, b| a.last_seen.cmp(&b.last_seen))
                .cloned();
        }
        None
    }

    pub fn observed_dhcp_servers(&self) -> Vec<ObservedDhcpServer> {
        let Ok(map) = self.observed_servers.read() else {
            return Vec::new();
        };
        let mut list: Vec<ObservedDhcpServer> = map.values().cloned().collect();
        list.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        list
    }
}

pub fn start_dhcp_listener(monitor: Arc<DhcpMonitor>) {
    std::thread::Builder::new()
        .name("homesoc-dhcp-listener".to_string())
        .spawn(move || {
            let sock = match UdpSocket::bind("0.0.0.0:67") {
                Ok(s) => s,
                Err(e) => {
                    monitor.active.store(false, Ordering::Relaxed);
                    if let Ok(mut st) = monitor.status_msg.write() {
                        *st = Some(format!("Passive DHCP listener inactive (UDP/67 bind: {e})"));
                    }
                    return;
                }
            };
            let _ = sock.set_broadcast(true);
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            monitor.active.store(true, Ordering::Relaxed);
            if let Ok(mut st) = monitor.status_msg.write() {
                *st = Some("Passive DHCP broadcast listener active on UDP/67".to_string());
            }

            let mut buf = [0u8; 2048];
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, _)) => {
                        if let Some(fp) = parse_dhcp_packet(&buf[..n]) {
                            monitor.record_fingerprint(fp);
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
            }
        })
        .ok();
}

pub fn parse_dhcp_packet(pkt: &[u8]) -> Option<DhcpFingerprint> {
    if pkt.len() < 244 {
        return None;
    }
    let op = pkt[0];
    let htype = pkt[1];
    let hlen = pkt[2];
    if op != 1 || htype != 1 || hlen != 6 {
        return None;
    }
    if pkt[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }

    let mac = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        pkt[28], pkt[29], pkt[30], pkt[31], pkt[32], pkt[33]
    );
    let ciaddr = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let mut last_ip = if !ciaddr.is_unspecified() {
        Some(ciaddr.to_string())
    } else {
        None
    };

    let mut msg_type: Option<u8> = None;
    let mut hostname: Option<String> = None;
    let mut vendor_class: Option<String> = None;
    let mut server_id: Option<String> = None;
    let mut param_req_list: Vec<u8> = Vec::new();

    let mut pos = 240usize;
    while pos < pkt.len() {
        let code = pkt[pos];
        pos += 1;
        if code == 0 {
            continue;
        }
        if code == 255 {
            break;
        }
        let &len = pkt.get(pos)?;
        pos += 1;
        let end = pos.checked_add(len as usize).filter(|&e| e <= pkt.len())?;
        let val = &pkt[pos..end];
        pos = end;

        match code {
            53 if !val.is_empty() => msg_type = Some(val[0]),
            12 if !val.is_empty() => {
                let s = String::from_utf8_lossy(val)
                    .trim_matches(|c: char| c.is_control() || c.is_whitespace())
                    .to_string();
                if !s.is_empty() {
                    hostname = Some(s.chars().take(80).collect());
                }
            }
            50 if val.len() == 4 => {
                let req_ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                if !req_ip.is_unspecified() {
                    last_ip = Some(req_ip.to_string());
                }
            }
            55 if !val.is_empty() => {
                param_req_list = val.iter().copied().take(32).collect();
            }
            54 if val.len() == 4 => {
                let srv = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                if !srv.is_unspecified() && !srv.is_broadcast() {
                    server_id = Some(srv.to_string());
                }
            }
            60 if !val.is_empty() => {
                let s = String::from_utf8_lossy(val)
                    .trim_matches(|c: char| c.is_control() || c.is_whitespace())
                    .to_string();
                if !s.is_empty() {
                    vendor_class = Some(s.chars().take(80).collect());
                }
            }
            _ => {}
        }
    }

    // Only capture client discovery / request / inform packets
    if !matches!(msg_type, Some(1 | 3 | 8)) {
        return None;
    }

    let (os_guess, device_guess) = classify_dhcp_fingerprint(
        hostname.as_deref(),
        vendor_class.as_deref(),
        &param_req_list,
    );

    Some(DhcpFingerprint {
        mac,
        last_ip,
        hostname,
        vendor_class,
        param_req_list,
        server_id,
        os_guess,
        device_guess,
        last_seen: Utc::now().to_rfc3339(),
    })
}

pub fn classify_dhcp_fingerprint(
    hostname: Option<&str>,
    vendor_class: Option<&str>,
    prl: &[u8],
) -> (Option<String>, Option<String>) {
    let vc_lower = vendor_class.unwrap_or("").to_ascii_lowercase();
    let hn_lower = hostname.unwrap_or("").to_ascii_lowercase();

    // 1. Android Option 60 (`android-dhcp-14`)
    if vc_lower.starts_with("android-dhcp") || vc_lower.contains("android") {
        let ver = vc_lower
            .strip_prefix("android-dhcp-")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let os = match ver {
            Some(v) => format!("Android {v}"),
            None => "Android".to_string(),
        };
        let dev = match hostname {
            Some(hn) => format!("Android Phone ({hn})"),
            None => format!("Android Mobile ({os})"),
        };
        return (Some(os), Some(dev));
    }

    // 2. Windows Option 60 (`MSFT 5.0`)
    if vc_lower.contains("msft") {
        return (Some("Windows".to_string()), Some("Windows PC".to_string()));
    }

    // 3. Explicit Apple hostname cues
    if hn_lower.contains("iphone") {
        return (
            Some("iOS (iPhone)".to_string()),
            Some("Apple iPhone".to_string()),
        );
    }
    if hn_lower.contains("ipad") {
        return (
            Some("iPadOS (iPad)".to_string()),
            Some("Apple iPad".to_string()),
        );
    }

    // 4. Apple Option 55 PRL fingerprint (modern iOS / macOS: 1, 121, 3, 6, 15, 108/114, 119, 252)
    let has = |opt: u8| prl.contains(&opt);
    if has(121) && has(119) && has(252) && (has(108) || has(114)) && !vc_lower.contains("dhcpcd") {
        return (
            Some("iOS / Apple Device".to_string()),
            Some("Apple iPhone / iPad / Mac".to_string()),
        );
    }

    // 5. Android Option 55 PRL signature (33/26/28/43/51/58/59) or Android device hostname cues
    let android_hn_cues = [
        "galaxy", "pixel", "oneplus", "xiaomi", "redmi", "poco", "huawei", "oppo", "realme",
        "motorola", "moto-", "nothing-phone",
    ];
    if android_hn_cues.iter().any(|k| hn_lower.contains(k)) {
        return (
            Some("Android".to_string()),
            Some(format!("Android Phone ({})", hostname.unwrap_or("Mobile"))),
        );
    }
    if has(26) && has(28) && has(51) && has(58) && has(59) && has(43) {
        return (
            Some("Android".to_string()),
            Some("Android Mobile Device".to_string()),
        );
    }

    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_dhcp_pkt(mac_bytes: [u8; 6], options: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 240];
        pkt[0] = 1; // BOOTREQUEST
        pkt[1] = 1; // Ethernet
        pkt[2] = 6; // MAC len
        pkt[28..34].copy_from_slice(&mac_bytes);
        pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        pkt.extend_from_slice(options);
        pkt.push(255); // END
        pkt
    }

    #[test]
    fn parses_android_dhcp_request_with_opt12_opt60_opt55() {
        let mut opts = Vec::new();
        // Option 53: DHCPREQUEST (3)
        opts.extend_from_slice(&[53, 1, 3]);
        // Option 50: Requested IP 192.168.1.77
        opts.extend_from_slice(&[50, 4, 192, 168, 1, 77]);
        // Option 12: Hostname "Galaxy-S24"
        opts.push(12);
        opts.push(10);
        opts.extend_from_slice(b"Galaxy-S24");
        // Option 60: Vendor Class "android-dhcp-14"
        opts.push(60);
        opts.push(15);
        opts.extend_from_slice(b"android-dhcp-14");
        // Option 55: PRL
        opts.extend_from_slice(&[55, 7, 1, 3, 6, 15, 26, 28, 51]);

        let raw = build_test_dhcp_pkt([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01], &opts);
        let fp = parse_dhcp_packet(&raw).expect("valid android DHCP packet");

        assert_eq!(fp.mac, "02:AA:BB:CC:DD:01");
        assert_eq!(fp.last_ip.as_deref(), Some("192.168.1.77"));
        assert_eq!(fp.hostname.as_deref(), Some("Galaxy-S24"));
        assert_eq!(fp.vendor_class.as_deref(), Some("android-dhcp-14"));
        assert_eq!(fp.os_guess.as_deref(), Some("Android 14"));
        assert!(fp.device_guess.as_deref().unwrap().contains("Galaxy-S24"));
    }

    #[test]
    fn parses_ios_dhcp_request_from_opt55_signature() {
        let mut opts = Vec::new();
        opts.extend_from_slice(&[53, 1, 3]);
        opts.extend_from_slice(&[50, 4, 192, 168, 1, 88]);
        // Typical iOS 17/18 Option 55 PRL (no Option 12 hostname or Option 60)
        opts.extend_from_slice(&[55, 8, 1, 121, 3, 6, 15, 108, 119, 252]);

        let raw = build_test_dhcp_pkt([0x06, 0x11, 0x22, 0x33, 0x44, 0x55], &opts);
        let fp = parse_dhcp_packet(&raw).expect("valid iOS DHCP packet");

        assert_eq!(fp.mac, "06:11:22:33:44:55");
        assert_eq!(fp.os_guess.as_deref(), Some("iOS / Apple Device"));
        assert!(fp.device_guess.as_deref().unwrap().contains("iPhone"));
    }

    #[test]
    fn parses_dhcp_option_54_server_identifier() {
        let mut opts = Vec::new();
        opts.extend_from_slice(&[53, 1, 3]);
        opts.extend_from_slice(&[50, 4, 192, 168, 1, 90]);
        opts.extend_from_slice(&[54, 4, 192, 168, 1, 1]);

        let raw = build_test_dhcp_pkt([0x02, 0x11, 0x22, 0x33, 0x44, 0x66], &opts);
        let fp = parse_dhcp_packet(&raw).expect("valid DHCPREQUEST with Option 54");
        assert_eq!(fp.server_id.as_deref(), Some("192.168.1.1"));
        assert_eq!(fp.last_ip.as_deref(), Some("192.168.1.90"));
    }
}
