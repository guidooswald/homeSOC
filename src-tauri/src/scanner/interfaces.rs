use std::net::{IpAddr, Ipv4Addr};

use ipconfig::{IfType, OperStatus};

use crate::models::NetworkInterface;

const MAX_SCAN_HOSTS: u32 = 1022; // /22 subnet max

pub(crate) const VIRTUAL_ADAPTER_KEYWORDS: &[&str] = &[
    "hyper-v",
    "vethernet",
    "wsl",
    "virtualbox",
    "vmware",
    "vbox",
    "openvpn",
    "wireguard",
    "tailscale",
    "zerotier",
    "nordlynx",
    "surfshark",
    "protonvpn",
    "bluetooth",
    "loopback",
    "npcap",
    "tap-windows",
    "wintun",
    "pseudo",
];

pub(crate) fn is_virtual_adapter_name(name: &str, description: &str, ip: Ipv4Addr) -> bool {
    let combined = format!("{name} {description}").to_ascii_lowercase();
    if VIRTUAL_ADAPTER_KEYWORDS.iter().any(|kw| combined.contains(kw)) {
        return true;
    }
    ip.is_loopback() || ip.is_link_local()
}

fn is_virtual_adapter(name: &str, description: &str, if_type: IfType, ip: Ipv4Addr) -> bool {
    if is_virtual_adapter_name(name, description, ip) {
        return true;
    }
    matches!(if_type, IfType::SoftwareLoopback | IfType::Tunnel)
}

pub fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 6 {
        return None;
    }
    if bytes[..6].iter().all(|&b| b == 0) {
        return None;
    }
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

pub fn network_cidr_from_ip(ip: Ipv4Addr, prefix_len: u8) -> String {
    let mask = if prefix_len == 0 {
        0u32
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        !((1u32 << (32 - prefix_len)) - 1)
    };
    let network = Ipv4Addr::from(u32::from(ip) & mask);
    format!("{network}/{prefix_len}")
}

pub fn list_network_interfaces() -> Result<Vec<NetworkInterface>, String> {
    let adapters = ipconfig::get_adapters()
        .map_err(|e| format!("Failed to enumerate Windows network adapters: {e}"))?;

    let mut result = Vec::new();
    let mut best_score: i32 = i32::MIN;
    let mut best_idx: Option<usize> = None;

    for adapter in adapters {
        let is_up = adapter.oper_status() == OperStatus::IfOperStatusUp;
        let ipv4_addrs: Vec<Ipv4Addr> = adapter
            .ip_addresses()
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) if !v4.is_loopback() => Some(*v4),
                _ => None,
            })
            .collect();

        if ipv4_addrs.is_empty() {
            continue;
        }

        let ip = ipv4_addrs[0];
        let prefix_len = adapter
            .prefixes()
            .iter()
            .find_map(|(addr, plen)| match addr {
                IpAddr::V4(v4) if *v4 == ip => Some(*plen as u8),
                IpAddr::V4(_) => Some(*plen as u8),
                _ => None,
            })
            .unwrap_or(24);

        let gateway = adapter
            .gateways()
            .iter()
            .find_map(|g| match g {
                IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4.to_string()),
                _ => None,
            });

        let dns_servers: Vec<String> = adapter
            .dns_servers()
            .iter()
            .filter_map(|d| match d {
                IpAddr::V4(v4) => Some(v4.to_string()),
                _ => None,
            })
            .collect();

        let name = adapter.friendly_name().to_string();
        let description = adapter.description().to_string();
        let is_virtual = is_virtual_adapter(&name, &description, adapter.if_type(), ip);
        let mac = adapter.physical_address().and_then(format_mac);
        let cidr = network_cidr_from_ip(ip, prefix_len);

        let mut score = 0i32;
        if is_up {
            score += 100;
        }
        if !is_virtual {
            score += 80;
        }
        if gateway.is_some() {
            score += 60;
        }
        if ip.is_private() {
            score += 20;
        }
        if adapter.if_type() == IfType::EthernetCsmacd {
            score += 15;
        } else if adapter.if_type() == IfType::Ieee80211 {
            score += 10;
        }

        let idx = result.len();
        if is_up && !is_virtual && score > best_score {
            best_score = score;
            best_idx = Some(idx);
        }

        result.push(NetworkInterface {
            id: adapter.adapter_name().to_string(),
            name,
            description,
            ip: ip.to_string(),
            prefix_len,
            cidr,
            mac,
            gateway,
            dns_servers,
            is_up,
            is_virtual,
            is_default_recommended: false,
        });
    }

    if let Some(idx) = best_idx {
        result[idx].is_default_recommended = true;
    } else if let Some(first_up) = result.iter_mut().find(|i| i.is_up) {
        first_up.is_default_recommended = true;
    }

    result.sort_by(|a, b| {
        b.is_default_recommended
            .cmp(&a.is_default_recommended)
            .then_with(|| a.is_virtual.cmp(&b.is_virtual))
            .then_with(|| b.is_up.cmp(&a.is_up))
            .then_with(|| a.name.cmp(&b.name))
    });

    Ok(result)
}

pub fn expand_cidr(cidr: &str) -> Result<Vec<Ipv4Addr>, String> {
    let trimmed = cidr.trim();
    let (ip_str, prefix_str) = trimmed
        .split_once('/')
        .ok_or_else(|| format!("Invalid CIDR '{trimmed}': expected IPv4/prefix (e.g. 192.168.1.0/24)"))?;

    let ip: Ipv4Addr = ip_str
        .trim()
        .parse()
        .map_err(|_| format!("Invalid IPv4 address in CIDR: '{ip_str}'"))?;
    let prefix: u8 = prefix_str
        .trim()
        .parse()
        .map_err(|_| format!("Invalid prefix length in CIDR: '{prefix_str}'"))?;

    if prefix > 32 {
        return Err(format!("Prefix length /{prefix} is out of range (0..32)"));
    }

    if prefix == 32 {
        return Ok(vec![ip]);
    }
    if prefix == 31 {
        let base = u32::from(ip) & !1u32;
        return Ok(vec![Ipv4Addr::from(base), Ipv4Addr::from(base + 1)]);
    }

    let host_bits = 32 - prefix as u32;
    if host_bits > 10 {
        return Err(format!(
            "Subnet /{prefix} is too large for a local ARP/port scan (maximum /{min_prefix}, up to {MAX_SCAN_HOSTS} hosts)",
            min_prefix = 22
        ));
    }

    let total_addrs = 1u32 << host_bits;
    let host_count = total_addrs.saturating_sub(2);
    if host_count > MAX_SCAN_HOSTS {
        return Err(format!(
            "Subnet /{prefix} contains {host_count} hosts (maximum {MAX_SCAN_HOSTS})"
        ));
    }

    let mask = !((1u32 << host_bits) - 1);
    let network = u32::from(ip) & mask;
    let mut hosts = Vec::with_capacity(host_count as usize);
    for offset in 1..total_addrs - 1 {
        hosts.push(Ipv4Addr::from(network + offset));
    }
    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_slash_24() {
        let hosts = expand_cidr("192.168.1.42/24").expect("valid /24");
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts.first().copied(), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(hosts.last().copied(), Some(Ipv4Addr::new(192, 168, 1, 254)));
    }

    #[test]
    fn expands_slash_30() {
        let hosts = expand_cidr("10.0.0.1/30").expect("valid /30");
        assert_eq!(
            hosts,
            vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]
        );
    }

    #[test]
    fn rejects_oversized_and_invalid_cidr() {
        assert!(expand_cidr("10.0.0.0/16").is_err());
        assert!(expand_cidr("192.168.1.0/33").is_err());
        assert!(expand_cidr("not-a-cidr").is_err());
    }
}
