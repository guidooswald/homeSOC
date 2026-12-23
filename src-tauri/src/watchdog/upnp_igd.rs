use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::models::{DeleteUpnpMappingRequest, UpnpIgdState, UpnpPortMapping};
use crate::scanner::ssdp::{extract_xml_tag, parse_private_http_url, parse_ssdp_headers};

const SSDP_MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SSDP_PORT: u16 = 1900;
const MAX_XML_BYTES: usize = 256 * 1024;
const MAX_MAPPINGS: u32 = 64;

const ALLOWED_IGD_SERVICES: &[&str] = &[
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];

#[derive(Debug, Clone)]
struct IgdCandidate {
    ip: Ipv4Addr,
    location: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgdServiceInfo {
    pub service_type: String,
    pub control_url: String,
}

pub fn risky_port_reason(external_port: u16, internal_port: u16, lease_duration: u32) -> Option<String> {
    let label_for = |p: u16| -> Option<&'static str> {
        match p {
            21 => Some("FTP"),
            22 => Some("SSH"),
            23 => Some("Telnet"),
            80 => Some("HTTP"),
            135 => Some("MSRPC"),
            139 => Some("NetBIOS"),
            445 => Some("SMB"),
            1433 => Some("MSSQL"),
            2375 => Some("Docker API"),
            3306 => Some("MySQL"),
            3389 => Some("RDP"),
            5432 => Some("PostgreSQL"),
            5555 => Some("ADB"),
            5900 => Some("VNC"),
            5985 | 5986 => Some("WinRM"),
            6379 => Some("Redis"),
            27017 => Some("MongoDB"),
            _ => None,
        }
    };

    if let Some(svc) = label_for(internal_port).or_else(|| label_for(external_port)) {
        if lease_duration == 0 {
            return Some(format!("Exposes {svc} permanently (lease=0)"));
        }
        return Some(format!("Exposes sensitive service ({svc}) to the internet"));
    }
    None
}

fn discover_igd_candidates(window: Duration) -> Vec<IgdCandidate> {
    let mut found: HashMap<Ipv4Addr, IgdCandidate> = HashMap::new();
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(120)));

    let dest = SocketAddrV4::new(SSDP_MULTICAST, SSDP_PORT);
    let search_targets = [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    for st in search_targets {
        let msg = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n"
        );
        let _ = socket.send_to(msg.as_bytes(), dest);
    }

    let deadline = Instant::now() + window;
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        if let Ok((len, SocketAddr::V4(src))) = socket.recv_from(&mut buf) {
            let ip = *src.ip();
            if !ip.is_private() {
                continue;
            }
            let text = String::from_utf8_lossy(&buf[..len]);
            let headers = parse_ssdp_headers(&text);
            if let Some(location) = headers.get("location") {
                if let Some((loc_ip, _, _)) = parse_private_http_url(location) {
                    if loc_ip == ip {
                        found.entry(ip).or_insert_with(|| IgdCandidate {
                            ip,
                            location: location.clone(),
                        });
                    }
                }
            }
        }
    }

    found.into_values().collect()
}

pub fn extract_igd_service(xml: &str) -> Option<IgdServiceInfo> {
    let lower = xml.to_ascii_lowercase();
    let mut cursor = 0usize;
    let mut best: Option<(usize, IgdServiceInfo)> = None;

    while let Some(rel_start) = lower[cursor..].find("<service>") {
        let block_start = cursor + rel_start;
        let Some(rel_end) = lower[block_start..].find("</service>") else {
            break;
        };
        let block_end = block_start + rel_end + "</service>".len();
        let block = &xml[block_start..block_end];
        cursor = block_end;

        let Some(svc_type) = extract_xml_tag(block, "serviceType") else {
            continue;
        };
        let Some(ctrl_url) = extract_xml_tag(block, "controlURL") else {
            continue;
        };
        if let Some(rank) = ALLOWED_IGD_SERVICES
            .iter()
            .position(|allowed| allowed.eq_ignore_ascii_case(svc_type.trim()))
        {
            let info = IgdServiceInfo {
                service_type: ALLOWED_IGD_SERVICES[rank].to_string(),
                control_url: ctrl_url.trim().to_string(),
            };
            if best.as_ref().is_none_or(|(br, _)| rank < *br) {
                best = Some((rank, info));
            }
        }
    }

    best.map(|(_, info)| info)
}

fn resolve_control_url(base_ip: Ipv4Addr, base_port: u16, raw_ctrl: &str) -> Option<String> {
    let trimmed = raw_ctrl.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let candidate = if trimmed.starts_with("http://") {
        trimmed.to_string()
    } else if trimmed.starts_with('/') {
        format!("http://{base_ip}:{base_port}{trimmed}")
    } else {
        format!("http://{base_ip}:{base_port}/{trimmed}")
    };
    let (ctrl_ip, _, _) = parse_private_http_url(&candidate)?;
    if ctrl_ip != base_ip {
        return None;
    }
    Some(candidate)
}

async fn raw_http_request(
    ip: Ipv4Addr,
    port: u16,
    req_bytes: &[u8],
) -> Result<(u16, String), String> {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .map_err(|_| format!("Connection timed out to {ip}:{port}"))?
        .map_err(|e| format!("Failed to connect to {ip}:{port}: {e}"))?;

    tokio::time::timeout(Duration::from_secs(2), stream.write_all(req_bytes))
        .await
        .map_err(|_| "Request write timed out".to_string())?
        .map_err(|e| format!("Failed to send request: {e}"))?;

    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                let remaining = MAX_XML_BYTES.saturating_sub(data.len());
                if remaining == 0 {
                    break;
                }
                data.extend_from_slice(&chunk[..n.min(remaining)]);
                if data.len() >= MAX_XML_BYTES {
                    break;
                }
            }
            _ => break,
        }
    }

    let text = String::from_utf8_lossy(&data).to_string();
    let (head, body) = match text.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b.to_string()),
        None => ("", text),
    };
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, body))
}

async fn send_soap_action(
    control_url: &str,
    service_type: &str,
    action: &str,
    inner_xml: &str,
) -> Result<(u16, String), String> {
    let (ip, port, path) = parse_private_http_url(control_url)
        .ok_or_else(|| "Rejected non-RFC1918 or invalid UPnP control URL".to_string())?;

    let body = format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:{action} xmlns:u=\"{service_type}\">{inner_xml}</u:{action}></s:Body></s:Envelope>"
    );
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
Host: {ip}:{port}\r\n\
Content-Type: text/xml; charset=\"utf-8\"\r\n\
Content-Length: {}\r\n\
SOAPACTION: \"{service_type}#{action}\"\r\n\
User-Agent: HomeSOC/0.2\r\n\
Connection: close\r\n\r\n{body}",
        body.len()
    );

    raw_http_request(ip, port, req.as_bytes()).await
}

pub fn parse_port_mapping_xml(
    xml: &str,
    gateway_ip: &str,
    gateway_name: Option<String>,
    control_url: &str,
    service_type: &str,
) -> Option<UpnpPortMapping> {
    let ext_port: u16 = extract_xml_tag(xml, "NewExternalPort")?.parse().ok()?;
    let int_port: u16 = extract_xml_tag(xml, "NewInternalPort")?.parse().ok()?;
    let proto_raw = extract_xml_tag(xml, "NewProtocol")?;
    let protocol = proto_raw.trim().to_ascii_uppercase();
    if protocol != "TCP" && protocol != "UDP" {
        return None;
    }
    let internal_client = extract_xml_tag(xml, "NewInternalClient").unwrap_or_default();
    let enabled_raw = extract_xml_tag(xml, "NewEnabled").unwrap_or_else(|| "1".to_string());
    let enabled = enabled_raw == "1" || enabled_raw.eq_ignore_ascii_case("true");
    let description = extract_xml_tag(xml, "NewPortMappingDescription").unwrap_or_default();
    let remote_host = extract_xml_tag(xml, "NewRemoteHost").unwrap_or_default();
    let lease_duration_secs: u32 = extract_xml_tag(xml, "NewLeaseDuration")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let risk_reason = risky_port_reason(ext_port, int_port, lease_duration_secs);
    let is_risky_port = risk_reason.is_some();
    let id = format!("{protocol}:{ext_port}:{internal_client}:{int_port}");

    Some(UpnpPortMapping {
        id,
        gateway_ip: gateway_ip.to_string(),
        gateway_name,
        control_url: control_url.to_string(),
        service_type: service_type.to_string(),
        protocol,
        external_port: ext_port,
        internal_client,
        internal_port: int_port,
        enabled,
        description,
        lease_duration_secs,
        remote_host,
        is_new_vs_baseline: false,
        is_risky_port,
        risk_reason,
    })
}

pub async fn audit_upnp_igd(gateway_ip: Option<Ipv4Addr>) -> UpnpIgdState {
    let checked_at = Utc::now().to_rfc3339();
    let candidates = tokio::task::spawn_blocking(|| {
        discover_igd_candidates(Duration::from_millis(1600))
    })
    .await
    .unwrap_or_default();

    if candidates.is_empty() {
        return UpnpIgdState {
            checked_at: Some(checked_at),
            gateway_ip: gateway_ip.map(|ip| ip.to_string()),
            gateway_name: None,
            external_ip: None,
            control_url: None,
            service_type: None,
            available: false,
            status_message: "No UPnP InternetGatewayDevice responded on LAN (UPnP may be disabled on the router — good for security)".to_string(),
            mappings: Vec::new(),
        };
    }

    let chosen = candidates
        .iter()
        .find(|c| gateway_ip.is_some_and(|gw| c.ip == gw))
        .unwrap_or(&candidates[0]);

    let Some((ip, port, path)) = parse_private_http_url(&chosen.location) else {
        return UpnpIgdState {
            checked_at: Some(checked_at),
            gateway_ip: Some(chosen.ip.to_string()),
            gateway_name: None,
            external_ip: None,
            control_url: None,
            service_type: None,
            available: false,
            status_message: "Router returned an invalid UPnP descriptor URL".to_string(),
            mappings: Vec::new(),
        };
    };

    let get_req = format!(
        "GET {path} HTTP/1.1\r\nHost: {ip}:{port}\r\nUser-Agent: HomeSOC/0.2\r\nConnection: close\r\n\r\n"
    );
    let Ok((status, xml)) = raw_http_request(ip, port, get_req.as_bytes()).await else {
        return UpnpIgdState {
            checked_at: Some(checked_at),
            gateway_ip: Some(ip.to_string()),
            gateway_name: None,
            external_ip: None,
            control_url: None,
            service_type: None,
            available: false,
            status_message: format!("Failed to fetch UPnP XML from {ip}:{port}"),
            mappings: Vec::new(),
        };
    };
    if !(200..300).contains(&status) {
        return UpnpIgdState {
            checked_at: Some(checked_at),
            gateway_ip: Some(ip.to_string()),
            gateway_name: None,
            external_ip: None,
            control_url: None,
            service_type: None,
            available: false,
            status_message: format!("Router UPnP XML returned HTTP {status}"),
            mappings: Vec::new(),
        };
    }

    let gateway_name = extract_xml_tag(&xml, "friendlyName");
    let Some(svc) = extract_igd_service(&xml) else {
        return UpnpIgdState {
            checked_at: Some(checked_at),
            gateway_ip: Some(ip.to_string()),
            gateway_name,
            external_ip: None,
            control_url: None,
            service_type: None,
            available: false,
            status_message: "UPnP root device does not expose WANIPConnection/WANPPPConnection".to_string(),
            mappings: Vec::new(),
        };
    };

    let Some(control_url) = resolve_control_url(ip, port, &svc.control_url) else {
        return UpnpIgdState {
            checked_at: Some(checked_at),
            gateway_ip: Some(ip.to_string()),
            gateway_name,
            external_ip: None,
            control_url: None,
            service_type: Some(svc.service_type),
            available: false,
            status_message: "Rejected unsafe or cross-host UPnP controlURL".to_string(),
            mappings: Vec::new(),
        };
    };

    let external_ip = send_soap_action(&control_url, &svc.service_type, "GetExternalIPAddress", "")
        .await
        .ok()
        .filter(|(st, _)| (200..300).contains(st))
        .and_then(|(_, body)| extract_xml_tag(&body, "NewExternalIPAddress"));

    let mut mappings = Vec::new();
    let gw_ip_str = ip.to_string();
    for idx in 0..MAX_MAPPINGS {
        let inner = format!("<NewPortMappingIndex>{idx}</NewPortMappingIndex>");
        match send_soap_action(
            &control_url,
            &svc.service_type,
            "GetGenericPortMappingEntry",
            &inner,
        )
        .await
        {
            Ok((st, body)) if (200..300).contains(&st) => {
                if let Some(m) = parse_port_mapping_xml(
                    &body,
                    &gw_ip_str,
                    gateway_name.clone(),
                    &control_url,
                    &svc.service_type,
                ) {
                    mappings.push(m);
                }
            }
            _ => break,
        }
    }

    let status_message = if mappings.is_empty() {
        format!("UPnP IGD active on {ip} — 0 port forwards exposed")
    } else {
        format!("UPnP IGD active on {ip} — {} active port forward(s)", mappings.len())
    };

    UpnpIgdState {
        checked_at: Some(checked_at),
        gateway_ip: Some(gw_ip_str),
        gateway_name,
        external_ip,
        control_url: Some(control_url),
        service_type: Some(svc.service_type),
        available: true,
        status_message,
        mappings,
    }
}

pub async fn delete_upnp_port_mapping(req: &DeleteUpnpMappingRequest) -> Result<(), String> {
    if parse_private_http_url(&req.control_url).is_none() {
        return Err("Rejected non-RFC1918 or invalid UPnP control URL".to_string());
    }
    let service_type = ALLOWED_IGD_SERVICES
        .iter()
        .find(|s| s.eq_ignore_ascii_case(req.service_type.trim()))
        .copied()
        .ok_or_else(|| "Unsupported UPnP IGD service type".to_string())?;
    let protocol = req.protocol.trim().to_ascii_uppercase();
    if protocol != "TCP" && protocol != "UDP" {
        return Err("Protocol must be TCP or UDP".to_string());
    }
    if req.external_port == 0 {
        return Err("External port must be 1..65535".to_string());
    }
    let remote_host = req.remote_host.trim();
    if !remote_host.is_empty() && remote_host.parse::<Ipv4Addr>().is_err() {
        return Err("Remote host must be empty or a valid IPv4 address".to_string());
    }

    let inner = format!(
        "<NewRemoteHost>{remote_host}</NewRemoteHost>\
<NewExternalPort>{}</NewExternalPort>\
<NewProtocol>{protocol}</NewProtocol>",
        req.external_port
    );

    let (status, body) = send_soap_action(&req.control_url, service_type, "DeletePortMapping", &inner).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        let fault = extract_xml_tag(&body, "errorDescription")
            .or_else(|| extract_xml_tag(&body, "faultstring"))
            .unwrap_or_else(|| format!("HTTP {status}"));
        Err(format!("Router rejected DeletePortMapping: {fault}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_wan_ip_connection_v2_from_igd_xml() {
        let xml = r#"
<root>
  <device>
    <friendlyName>Home Router</friendlyName>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
        <controlURL>/ctl/PPP</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
        <controlURL>/ctl/IPConn</controlURL>
      </service>
    </serviceList>
  </device>
</root>
"#;
        let svc = extract_igd_service(xml).expect("should find WANIPConnection:2");
        assert_eq!(svc.service_type, "urn:schemas-upnp-org:service:WANIPConnection:2");
        assert_eq!(svc.control_url, "/ctl/IPConn");
    }

    #[test]
    fn parses_upnp_port_mapping_and_flags_risky_rdp() {
        let xml = r#"
<s:Envelope><s:Body><u:GetGenericPortMappingEntryResponse>
  <NewRemoteHost></NewRemoteHost>
  <NewExternalPort>3389</NewExternalPort>
  <NewProtocol>tcp</NewProtocol>
  <NewInternalPort>3389</NewInternalPort>
  <NewInternalClient>192.168.1.42</NewInternalClient>
  <NewEnabled>1</NewEnabled>
  <NewPortMappingDescription>Remote Desktop</NewPortMappingDescription>
  <NewLeaseDuration>0</NewLeaseDuration>
</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>
"#;
        let m = parse_port_mapping_xml(
            xml,
            "192.168.1.1",
            Some("Router".to_string()),
            "http://192.168.1.1:49152/ctl/IPConn",
            "urn:schemas-upnp-org:service:WANIPConnection:1",
        )
        .expect("valid mapping");
        assert_eq!(m.protocol, "TCP");
        assert_eq!(m.external_port, 3389);
        assert_eq!(m.internal_client, "192.168.1.42");
        assert!(m.is_risky_port);
        assert!(m.risk_reason.as_deref().unwrap().contains("RDP"));
    }
}
