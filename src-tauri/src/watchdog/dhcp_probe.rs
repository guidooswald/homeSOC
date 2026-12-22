use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Utc;

use crate::models::{DhcpProbeResult, ObservedDhcpServer};

const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

fn generate_probe_xid_and_mac() -> (u32, [u8; 6]) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    let mixed = (nanos ^ (pid << 20) ^ 0x5A17_9C31) as u64;
    let xid = (mixed & 0xFFFF_FFFF) as u32;
    let mac = [
        0x02, // locally administered unicast
        0x48, // 'H'
        0x53, // 'S'
        ((mixed >> 8) & 0xFF) as u8,
        ((mixed >> 16) & 0xFF) as u8,
        ((mixed >> 24) & 0xFF) as u8,
    ];
    (xid, mac)
}

pub fn build_dhcp_discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 1; // BOOTREQUEST
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // Hardware address length
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    // Broadcast flag (0x8000) so servers reply to 255.255.255.255:68
    pkt[10] = 0x80;
    pkt[11] = 0x00;
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Option 53: DHCPDISCOVER (1)
    pkt.extend_from_slice(&[53, 1, 1]);
    // Option 55: Parameter Request List (subnet, router, DNS, lease, server ID)
    pkt.extend_from_slice(&[55, 5, 1, 3, 6, 51, 54]);
    // Option 255: End
    pkt.push(255);
    pkt
}

pub fn parse_dhcp_offer(pkt: &[u8], expected_xid: u32, src_ip: Ipv4Addr) -> Option<ObservedDhcpServer> {
    if pkt.len() < 244 {
        return None;
    }
    if pkt[0] != 2 {
        return None; // BOOTREPLY only
    }
    let xid = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if xid != expected_xid {
        return None;
    }
    if pkt[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }

    let siaddr = Ipv4Addr::new(pkt[20], pkt[21], pkt[22], pkt[23]);
    let mut msg_type: Option<u8> = None;
    let mut server_id: Option<Ipv4Addr> = None;
    let mut router: Option<String> = None;
    let mut dns_list: Vec<String> = Vec::new();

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
            54 if val.len() == 4 => {
                let ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                if !ip.is_unspecified() && !ip.is_broadcast() {
                    server_id = Some(ip);
                }
            }
            3 if val.len() >= 4 => {
                let gw = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                if !gw.is_unspecified() {
                    router = Some(gw.to_string());
                }
            }
            6 if val.len() >= 4 => {
                for chunk in val.chunks_exact(4).take(4) {
                    let d = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                    if !d.is_unspecified() {
                        let s = d.to_string();
                        if !dns_list.contains(&s) {
                            dns_list.push(s);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if msg_type != Some(2) {
        return None; // DHCPOFFER only
    }

    let resolved_server = server_id
        .or_else(|| (!siaddr.is_unspecified()).then_some(siaddr))
        .unwrap_or(src_ip);

    let now = Utc::now().to_rfc3339();
    Some(ObservedDhcpServer {
        server_ip: resolved_server.to_string(),
        source: "active_probe".to_string(),
        first_seen: now.clone(),
        last_seen: now,
        lease_count: 1,
        offered_gateway: router,
        offered_dns: dns_list,
        expected: true,
    })
}

pub fn probe_dhcp_servers(expected_server: Option<&str>) -> DhcpProbeResult {
    let probed_at = Utc::now().to_rfc3339();
    let socket = match UdpSocket::bind("0.0.0.0:68") {
        Ok(s) => s,
        Err(e) => {
            return DhcpProbeResult {
                probed_at,
                offers: Vec::new(),
                status: "unavailable".to_string(),
                message: format!(
                    "UDP/68 is unavailable ({e}) — Windows DHCP Client service holds port 68. Passive Option 54 & adapter DHCP monitoring remains active."
                ),
            };
        }
    };

    let _ = socket.set_broadcast(true);
    let _ = socket.set_read_timeout(Some(Duration::from_millis(250)));

    let (xid, mac) = generate_probe_xid_and_mac();
    let discover = build_dhcp_discover(xid, mac);
    let target: SocketAddr = "255.255.255.255:67".parse().unwrap();

    if let Err(e) = socket.send_to(&discover, target) {
        return DhcpProbeResult {
            probed_at,
            offers: Vec::new(),
            status: "unavailable".to_string(),
            message: format!("Failed to send DHCPDISCOVER broadcast: {e}"),
        };
    }

    let deadline = Instant::now() + Duration::from_millis(2500);
    let mut buf = [0u8; 2048];
    let mut offers_map: HashMap<String, ObservedDhcpServer> = HashMap::new();

    while Instant::now() < deadline {
        if let Ok((n, SocketAddr::V4(src))) = socket.recv_from(&mut buf) {
            if let Some(mut offer) = parse_dhcp_offer(&buf[..n], xid, *src.ip()) {
                offer.expected = expected_server
                    .is_none_or(|exp| exp == offer.server_ip);
                offers_map.entry(offer.server_ip.clone()).or_insert(offer);
            }
        }
    }

    let mut offers: Vec<ObservedDhcpServer> = offers_map.into_values().collect();
    offers.sort_by(|a, b| a.server_ip.cmp(&b.server_ip));

    let rogue_count = offers.iter().filter(|o| !o.expected).count();
    let (status, message) = if rogue_count > 0 {
        (
            "rogue_detected".to_string(),
            format!("WARNING: {rogue_count} unexpected DHCP server(s) answered DHCPDISCOVER!"),
        )
    } else if offers.is_empty() {
        (
            "ok".to_string(),
            "No DHCPOFFER received within 2.5s (some switches/routers ignore synthetic probes or Windows intercepted UDP/68).".to_string(),
        )
    } else {
        (
            "ok".to_string(),
            format!("{} DHCP server(s) responded — matches expected server.", offers.len()),
        )
    };

    DhcpProbeResult {
        probed_at,
        offers,
        status,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_discover_and_parses_offer() {
        let xid = 0x1234_5678;
        let mac = [0x02, 0x48, 0x53, 0xAA, 0xBB, 0xCC];
        let disc = build_dhcp_discover(xid, mac);
        assert!(disc.len() >= 248);
        assert_eq!(disc[0], 1);
        assert_eq!(&disc[4..8], &xid.to_be_bytes());
        assert_eq!(&disc[236..240], &DHCP_MAGIC_COOKIE);

        let mut offer = vec![0u8; 240];
        offer[0] = 2; // BOOTREPLY
        offer[4..8].copy_from_slice(&xid.to_be_bytes());
        offer[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        offer.extend_from_slice(&[53, 1, 2]); // DHCPOFFER
        offer.extend_from_slice(&[54, 4, 192, 168, 1, 2]); // rogue server
        offer.extend_from_slice(&[3, 4, 192, 168, 1, 2]); // router
        offer.extend_from_slice(&[6, 8, 1, 1, 1, 1, 8, 8, 8, 8]); // DNS
        offer.push(255);

        let parsed = parse_dhcp_offer(&offer, xid, Ipv4Addr::new(192, 168, 1, 2))
            .expect("valid DHCPOFFER");
        assert_eq!(parsed.server_ip, "192.168.1.2");
        assert_eq!(parsed.offered_gateway.as_deref(), Some("192.168.1.2"));
        assert_eq!(parsed.offered_dns, vec!["1.1.1.1", "8.8.8.8"]);
    }
}
