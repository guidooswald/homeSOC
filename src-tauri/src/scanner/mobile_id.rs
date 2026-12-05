use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use crate::models::{MdnsService, NetbiosInfo, PortInfo, UnicastMdnsProbe, UpnpInfo};

/// Returns `true` if the device already has a meaningful discovered hostname or friendly device name.
pub fn has_known_hostname(
    hostname: Option<&str>,
    mdns_hostname: Option<&str>,
    netbios: Option<&NetbiosInfo>,
    upnp: Option<&UpnpInfo>,
) -> bool {
    let non_empty = |opt: Option<&str>| opt.map(str::trim).is_some_and(|s| !s.is_empty());

    non_empty(hostname)
        || non_empty(mdns_hostname)
        || non_empty(netbios.and_then(|n| n.computer_name.as_deref()))
        || non_empty(upnp.and_then(|u| u.friendly_name.as_deref()))
}

/// Returns `true` only when a device has LAA (randomized MAC) active and looks like a mobile phone
/// rather than a desktop OS, server, router, camera, NAS, or printer.
pub fn is_likely_laa_mobile_phone(
    is_gateway: bool,
    is_randomized_mac: bool,
    open_ports: &[PortInfo],
    os_hint: Option<&str>,
    ttl: Option<u8>,
    mdns_services: &[MdnsService],
    upnp: Option<&UpnpInfo>,
    netbios: Option<&NetbiosInfo>,
) -> bool {
    if is_gateway || !is_randomized_mac || netbios.is_some() {
        return false;
    }

    let os_lower = os_hint.unwrap_or("").to_ascii_lowercase();
    if os_lower.contains("windows") || os_lower.contains("router") {
        return false;
    }

    let non_mobile_ports = [22, 135, 445, 515, 554, 631, 2049, 2375, 2376, 3389, 5985, 9100];
    if open_ports
        .iter()
        .any(|p| non_mobile_ports.contains(&p.port))
    {
        return false;
    }

    // Explicit Apple or Android mobile signals
    let has_apple_mobile = open_ports.iter().any(|p| p.port == 62078)
        || mdns_services.iter().any(|s| {
            let st = s.service_type.to_ascii_lowercase();
            let inst = s.instance_name.to_ascii_lowercase();
            st.contains("_apple-mobdev2")
                || st.contains("_companion-link")
                || inst.contains("iphone")
                || inst.contains("ipad")
        });

    let has_android_mobile = open_ports.iter().any(|p| p.port == 5555)
        || os_lower.contains("android")
        || os_lower.contains("ios");

    if has_apple_mobile || has_android_mobile {
        return true;
    }

    // Quiet LAA mobile footprint: no UPnP appliance profile, Unix/mobile TTL (<=64), only mobile/no open ports
    let all_ports_mobile_safe = open_ports
        .iter()
        .all(|p| matches!(p.port, 5000 | 5353 | 5555 | 7000 | 62078));

    upnp.is_none() && ttl.is_none_or(|t| t <= 64) && all_ports_mobile_safe
}

/// Enforces user scoping: run extra mobile/unnamed identification ONLY when the device
/// has no hostname yet OR clearly looks like a mobile phone with randomized LAA MAC.
#[allow(clippy::too_many_arguments)]
pub fn needs_mobile_identity_probe(
    is_gateway: bool,
    is_randomized_mac: bool,
    hostname: Option<&str>,
    mdns_hostname: Option<&str>,
    netbios: Option<&NetbiosInfo>,
    upnp: Option<&UpnpInfo>,
    open_ports: &[PortInfo],
    os_hint: Option<&str>,
    ttl: Option<u8>,
    mdns_services: &[MdnsService],
) -> bool {
    !has_known_hostname(hostname, mdns_hostname, netbios, upnp)
        || is_likely_laa_mobile_phone(
            is_gateway,
            is_randomized_mac,
            open_ports,
            os_hint,
            ttl,
            mdns_services,
            upnp,
            netbios,
        )
}

// =========================================================================
// Shared RFC 1035 DNS Wire Encoder & Compression-Aware Parser
// =========================================================================

fn encode_dns_name(name: &str, out: &mut Vec<u8>) {
    for label in name.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        if len == 0 {
            continue;
        }
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
}

fn build_dns_query(tx_id: u16, qname: &str, qtype: u16, qclass: u16, recursion_desired: bool) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    let flags: u16 = if recursion_desired { 0x0100 } else { 0x0000 };
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    encode_dns_name(qname, &mut pkt);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&qclass.to_be_bytes());
    pkt
}

fn read_dns_name(pkt: &[u8], start_offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start_offset;
    let mut jumped = false;
    let mut end_offset = start_offset;
    let mut hops = 0u8;

    loop {
        let &b = pkt.get(pos)?;
        if b == 0 {
            if !jumped {
                end_offset = pos + 1;
            }
            break;
        }
        if (b & 0xC0) == 0xC0 {
            let &b2 = pkt.get(pos + 1)?;
            let ptr = (((b & 0x3F) as usize) << 8) | (b2 as usize);
            if !jumped {
                end_offset = pos + 2;
                jumped = true;
            }
            hops += 1;
            if hops > 16 || ptr >= pkt.len() {
                return None;
            }
            pos = ptr;
            continue;
        }
        let len = (b & 0x3F) as usize;
        let label_start = pos + 1;
        let label_end = label_start.checked_add(len)?;
        let slice = pkt.get(label_start..label_end)?;
        labels.push(String::from_utf8_lossy(slice).to_string());
        pos = label_end;
    }

    Some((labels.join("."), end_offset))
}

#[derive(Debug)]
struct ParsedDnsRr {
    name: String,
    rtype: u16,
    rdata_start: usize,
    rdata_end: usize,
}

fn parse_dns_rrs(pkt: &[u8]) -> Option<(u16, u8, Vec<ParsedDnsRr>)> {
    if pkt.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(pkt, pos)?;
        pos = next.checked_add(4)?;
    }

    let total_rrs = (ancount as usize) + (nscount as usize) + (arcount as usize);
    let mut rrs = Vec::with_capacity(total_rrs.min(64));
    for _ in 0..total_rrs.min(64) {
        let Ok((name, next)) = read_dns_name(pkt, pos).ok_or(()) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = match rdata_start.checked_add(rdlen) {
            Some(e) if e <= pkt.len() => e,
            _ => break,
        };
        rrs.push(ParsedDnsRr {
            name,
            rtype,
            rdata_start,
            rdata_end,
        });
        pos = rdata_end;
    }

    Some((tx_id, rcode, rrs))
}

fn reverse_arpa_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

// =========================================================================
// Technique 1: Direct Gateway DNS PTR Query (gateway_ip:53)
// =========================================================================

pub fn build_gateway_ptr_query(target: Ipv4Addr, tx_id: u16) -> Vec<u8> {
    build_dns_query(tx_id, &reverse_arpa_name(target), 12, 1, true)
}

pub fn parse_gateway_ptr_response(pkt: &[u8], expected_tx_id: u16, target: Ipv4Addr) -> Option<String> {
    let (tx_id, rcode, rrs) = parse_dns_rrs(pkt)?;
    if tx_id != expected_tx_id || rcode != 0 {
        return None;
    }
    let ip_str = target.to_string();
    for rr in rrs {
        if rr.rtype == 12 {
            if let Some((ptr_host, _)) = read_dns_name(pkt, rr.rdata_start) {
                let cleaned = ptr_host.trim().trim_end_matches('.').to_string();
                if !cleaned.is_empty() && cleaned != ip_str {
                    return Some(cleaned);
                }
            }
        }
    }
    None
}

pub async fn query_gateway_ptr(gateway: Ipv4Addr, target: Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let tx_id = (u32::from(target) & 0xFFFF) as u16 ^ 0x4853;
    let query = build_gateway_ptr_query(target, tx_id);
    sock.send_to(&query, SocketAddr::new(IpAddr::V4(gateway), 53))
        .await
        .ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_millis(700), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    parse_gateway_ptr_response(&buf[..n], tx_id, target)
}

// =========================================================================
// Technique 2: Direct Unicast mDNS Reverse & Apple TXT Probing (<ip>:5353)
// =========================================================================

fn parse_txt_rdata(bytes: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let len = bytes[pos] as usize;
        pos += 1;
        if len == 0 {
            continue;
        }
        let Some(end) = pos.checked_add(len).filter(|&e| e <= bytes.len()) else {
            break;
        };
        let entry = String::from_utf8_lossy(&bytes[pos..end]);
        if let Some((k, v)) = entry.split_once('=') {
            let kt = k.trim();
            if !kt.is_empty() {
                out.push((kt.to_string(), v.trim().to_string()));
            }
        } else {
            let trimmed = entry.trim();
            if !trimmed.is_empty() {
                out.push((trimmed.to_string(), String::new()));
            }
        }
        pos = end;
    }
    out
}

pub fn infer_apple_os_and_model(
    model_raw: Option<&str>,
    hostname: Option<&str>,
    txt: &[(String, String)],
) -> Option<String> {
    let joined = format!(
        "{} {} {}",
        model_raw.unwrap_or(""),
        hostname.unwrap_or(""),
        txt.iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ")
    )
    .to_ascii_lowercase();

    if let Some(m) = model_raw.map(str::trim).filter(|s| !s.is_empty()) {
        let ml = m.to_ascii_lowercase();
        if ml.starts_with("iphone") {
            return Some(format!("iOS ({m})"));
        }
        if ml.starts_with("ipad") {
            return Some(format!("iPadOS ({m})"));
        }
        if ml.starts_with("watch") {
            return Some(format!("watchOS ({m})"));
        }
        if ml.starts_with("mac") {
            return Some(format!("macOS ({m})"));
        }
        if ml.starts_with("appletv") {
            return Some(format!("tvOS ({m})"));
        }
    }

    if joined.contains("iphone") {
        return Some("iOS (iPhone)".to_string());
    }
    if joined.contains("ipad") {
        return Some("iPadOS (iPad)".to_string());
    }
    if joined.contains("macbook") || joined.contains("imac") {
        return Some("macOS".to_string());
    }
    if joined.contains("android") {
        return Some("Android".to_string());
    }
    if txt
        .iter()
        .any(|(k, _)| matches!(k.as_str(), "rpMd" | "rpFlags" | "rpHA" | "rpVr"))
    {
        return Some("Apple iOS / macOS (Rapport)".to_string());
    }
    None
}

pub fn parse_unicast_mdns_packets(
    packets: &[&[u8]],
    probe: &mut UnicastMdnsProbe,
) -> Vec<String> {
    let mut discovered_instances = Vec::new();
    let mut seen_txt: HashSet<(String, String)> = probe.txt_records.iter().cloned().collect();

    for pkt in packets {
        let Some((_, rcode, rrs)) = parse_dns_rrs(pkt) else {
            continue;
        };
        if rcode != 0 {
            continue;
        }
        for rr in rrs {
            let owner_lower = rr.name.to_ascii_lowercase();
            match rr.rtype {
                // PTR (12)
                12 => {
                    let Some((target_name, _)) = read_dns_name(pkt, rr.rdata_start) else {
                        continue;
                    };
                    let cleaned = target_name.trim().trim_end_matches('.').to_string();
                    if cleaned.is_empty() {
                        continue;
                    }
                    if owner_lower.ends_with(".in-addr.arpa") {
                        if probe.hostname.is_none() {
                            probe.hostname = Some(cleaned);
                        }
                    } else if owner_lower.contains("_companion-link._tcp")
                        || owner_lower.contains("_apple-mobdev2._tcp")
                        || owner_lower.contains("_device-info._tcp")
                    {
                        if let Some(inst) = cleaned.split("._").next() {
                            let inst_trim = inst.trim();
                            if !inst_trim.is_empty() && probe.friendly_name.is_none() {
                                probe.friendly_name = Some(inst_trim.to_string());
                            }
                        }
                        if !discovered_instances.contains(&cleaned) {
                            discovered_instances.push(cleaned);
                        }
                    }
                }
                // SRV (33): extract target `.local` hostname when present
                33 => {
                    if rr.rdata_start + 6 < rr.rdata_end {
                        if let Some((srv_host, _)) = read_dns_name(pkt, rr.rdata_start + 6) {
                            let cleaned = srv_host.trim().trim_end_matches('.').to_string();
                            if !cleaned.is_empty() && probe.hostname.is_none() {
                                probe.hostname = Some(cleaned);
                            }
                        }
                    }
                }
                // TXT (16)
                16 => {
                    for (k, v) in parse_txt_rdata(&pkt[rr.rdata_start..rr.rdata_end]) {
                        if matches!(k.as_str(), "rpMd" | "model" | "md")
                            && !v.is_empty()
                            && probe.device_model.is_none()
                        {
                            probe.device_model = Some(v.clone());
                        }
                        if seen_txt.insert((k.clone(), v.clone())) {
                            probe.txt_records.push((k, v));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if probe.os_guess.is_none() {
        probe.os_guess = infer_apple_os_and_model(
            probe.device_model.as_deref(),
            probe.hostname.as_deref().or(probe.friendly_name.as_deref()),
            &probe.txt_records,
        );
    }

    discovered_instances
}

pub async fn probe_unicast_mdns(target: Ipv4Addr) -> Option<UnicastMdnsProbe> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let dest = SocketAddr::new(IpAddr::V4(target), 5353);
    let rev_name = reverse_arpa_name(target);

    let queries = [
        build_dns_query(0, &rev_name, 12, 0x8001, false),
        build_dns_query(0, "_companion-link._tcp.local", 12, 0x8001, false),
        build_dns_query(0, "_apple-mobdev2._tcp.local", 12, 0x8001, false),
        build_dns_query(0, "_device-info._tcp.local", 12, 0x8001, false),
    ];

    for q in &queries {
        let _ = sock.send_to(q, dest).await;
    }

    let mut raw_packets: Vec<Vec<u8>> = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(750);
    while Instant::now() < deadline && raw_packets.len() < 8 {
        let wait = if raw_packets.is_empty() {
            Duration::from_millis(550)
        } else {
            Duration::from_millis(180)
        };
        let mut buf = [0u8; 4096];
        match tokio::time::timeout(wait, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) if src.ip() == IpAddr::V4(target) && n >= 12 => {
                raw_packets.push(buf[..n].to_vec());
            }
            _ => break,
        }
    }

    let mut probe = UnicastMdnsProbe::default();
    let slices: Vec<&[u8]> = raw_packets.iter().map(Vec::as_slice).collect();
    let instances = parse_unicast_mdns_packets(&slices, &mut probe);

    // If a service instance PTR was returned without TXT records in Additional RRs, query TXT once.
    if probe.device_model.is_none() {
        if let Some(first_inst) = instances.first() {
            let txt_q = build_dns_query(0, first_inst, 16, 0x8001, false);
            if sock.send_to(&txt_q, dest).await.is_ok() {
                let mut buf = [0u8; 4096];
                if let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_millis(400), sock.recv_from(&mut buf)).await
                {
                    if src.ip() == IpAddr::V4(target) && n >= 12 {
                        let follow_slices = [&buf[..n]];
                        parse_unicast_mdns_packets(&follow_slices, &mut probe);
                    }
                }
            }
        }
    }

    if probe.hostname.is_none()
        && probe.friendly_name.is_none()
        && probe.device_model.is_none()
        && probe.txt_records.is_empty()
    {
        None
    } else {
        Some(probe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gating_skips_named_non_mobile_hosts_and_allows_unnamed_or_laa_mobile() {
        let empty_ports: Vec<PortInfo> = Vec::new();
        let ssh_ports = vec![PortInfo {
            port: 22,
            protocol: "tcp".into(),
            service: "SSH".into(),
            banner: None,
            http_status: None,
            http_server: None,
            http_title: None,
            tls: None,
            risk_note: None,
        }];
        let iphone_ports = vec![PortInfo {
            port: 62078,
            protocol: "tcp".into(),
            service: "Apple iDevice Sync".into(),
            banner: None,
            http_status: None,
            http_server: None,
            http_title: None,
            tls: None,
            risk_note: None,
        }];

        // Case 1: Known desktop/server hostname & not mobile LAA -> SKIP
        assert!(!needs_mobile_identity_probe(
            false,
            false,
            Some("nas-box"),
            None,
            None,
            None,
            &ssh_ports,
            Some("Linux"),
            Some(64),
            &[],
        ));

        // Case 2: Known LAA server with SSH (not a phone) -> SKIP
        assert!(!needs_mobile_identity_probe(
            false,
            true,
            Some("docker-vm"),
            None,
            None,
            None,
            &ssh_ports,
            Some("Linux"),
            Some(64),
            &[],
        ));

        // Case 3: No hostname at all (even non-LAA) -> RUN
        assert!(needs_mobile_identity_probe(
            false,
            false,
            None,
            None,
            None,
            None,
            &empty_ports,
            Some("Linux / macOS / iOS / Android / IoT"),
            Some(64),
            &[],
        ));

        // Case 4: Has generic hostname BUT clearly an LAA mobile phone (iPhone port 62078 or quiet LAA TTL<=64) -> RUN
        assert!(needs_mobile_identity_probe(
            false,
            true,
            Some("dhcp-192-168-1-88"),
            None,
            None,
            None,
            &iphone_ports,
            None,
            Some(64),
            &[],
        ));
    }

    #[test]
    fn builds_and_parses_gateway_ptr_with_compression() {
        let ip = Ipv4Addr::new(192, 168, 1, 55);
        let q = build_gateway_ptr_query(ip, 0x1234);
        assert!(q.len() > 12);
        assert_eq!(&q[0..2], &[0x12, 0x34]);

        // Craft DNS response reusing Question + compressed Name pointer (0xC0, 0x0C) in Answer
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1

        // Answer RR: Name=pointer to 0x0C, Type=12 (PTR), Class=1, TTL=60
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());

        let mut rdata = Vec::new();
        encode_dns_name("Galaxy-S24.fritz.box", &mut rdata);
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);

        let parsed = parse_gateway_ptr_response(&resp, 0x1234, ip).expect("PTR hostname");
        assert_eq!(parsed, "Galaxy-S24.fritz.box");
    }

    #[test]
    fn parses_unicast_mdns_apple_ptr_and_rpmd_txt() {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0u16.to_be_bytes()); // txid
        pkt.extend_from_slice(&0x8400u16.to_be_bytes()); // authoritative response
        pkt.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT
        pkt.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT = 2
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        pkt.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1

        // Answer 1: 44.1.168.192.in-addr.arpa PTR Guidos-iPhone.local
        encode_dns_name("44.1.168.192.in-addr.arpa", &mut pkt);
        pkt.extend_from_slice(&12u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let mut rd1 = Vec::new();
        encode_dns_name("Guidos-iPhone.local", &mut rd1);
        pkt.extend_from_slice(&(rd1.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rd1);

        // Answer 2: _companion-link._tcp.local PTR Guido iPhone._companion-link._tcp.local
        encode_dns_name("_companion-link._tcp.local", &mut pkt);
        pkt.extend_from_slice(&12u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let mut rd2 = Vec::new();
        encode_dns_name("Guido iPhone._companion-link._tcp.local", &mut rd2);
        pkt.extend_from_slice(&(rd2.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rd2);

        // Additional 1: TXT record with rpMd=iPhone16,2
        encode_dns_name("Guido iPhone._companion-link._tcp.local", &mut pkt);
        pkt.extend_from_slice(&16u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let txt_kv = b"rpMd=iPhone16,2";
        pkt.extend_from_slice(&((1 + txt_kv.len()) as u16).to_be_bytes());
        pkt.push(txt_kv.len() as u8);
        pkt.extend_from_slice(txt_kv);

        let mut probe = UnicastMdnsProbe::default();
        parse_unicast_mdns_packets(&[pkt.as_slice()], &mut probe);

        assert_eq!(probe.hostname.as_deref(), Some("Guidos-iPhone.local"));
        assert_eq!(probe.friendly_name.as_deref(), Some("Guido iPhone"));
        assert_eq!(probe.device_model.as_deref(), Some("iPhone16,2"));
        assert_eq!(probe.os_guess.as_deref(), Some("iOS (iPhone16,2)"));
    }
}
