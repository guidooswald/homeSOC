use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::models::UpnpInfo;

const SSDP_MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SSDP_PORT: u16 = 1900;

#[derive(Debug, Clone)]
pub struct SsdpRawHit {
    pub ip: Ipv4Addr,
    pub server: Option<String>,
    pub usn: Option<String>,
    pub location: Option<String>,
}

pub fn parse_ssdp_headers(raw: &str) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    for line in raw.lines().skip(1) {
        if let Some((key, val)) = line.split_once(':') {
            let k = key.trim().to_ascii_lowercase();
            let v = val.trim().to_string();
            if !k.is_empty() && !v.is_empty() {
                headers.entry(k).or_insert(v);
            }
        }
    }
    headers
}

pub fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let open_pat = format!("<{}>", tag.to_ascii_lowercase());
    let close_pat = format!("</{}>", tag.to_ascii_lowercase());
    let start = lower.find(&open_pat)? + open_pat.len();
    let rest_lower = &lower[start..];
    let end_rel = rest_lower.find(&close_pat)?;
    let val = xml[start..start + end_rel].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

pub fn parse_private_http_url(url: &str) -> Option<(Ipv4Addr, u16, String)> {
    let trimmed = url.trim();
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let rest = trimmed.strip_prefix("http://")?;
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if !path.starts_with('/')
        || path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let (host_str, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (host_port, 80),
    };
    if port == 0 {
        return None;
    }
    let ip: Ipv4Addr = host_str.parse().ok()?;
    // Strictly allow RFC1918 private LAN IPv4 only; block loopback, link-local (169.254.x.x),
    // unspecified, multicast, broadcast, and public addresses.
    if !ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return None;
    }
    Some((ip, port, path))
}

pub fn discover_ssdp_raw(window: Duration, cancel: &Arc<AtomicBool>) -> HashMap<Ipv4Addr, SsdpRawHit> {
    let mut hits: HashMap<Ipv4Addr, SsdpRawHit> = HashMap::new();
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return hits;
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(150)));

    let dest = SocketAddrV4::new(SSDP_MULTICAST, SSDP_PORT);
    for st in ["ssdp:all", "upnp:rootdevice"] {
        let msg = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\n\r\n"
        );
        let _ = socket.send_to(msg.as_bytes(), dest);
    }

    let deadline = Instant::now() + window;
    let mut buf = [0u8; 4096];

    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buf) {
            Ok((len, SocketAddr::V4(src))) => {
                let ip = *src.ip();
                let text = String::from_utf8_lossy(&buf[..len]);
                let headers = parse_ssdp_headers(&text);
                let entry = hits.entry(ip).or_insert_with(|| SsdpRawHit {
                    ip,
                    server: None,
                    usn: None,
                    location: None,
                });
                if entry.server.is_none() {
                    entry.server = headers.get("server").cloned();
                }
                if entry.usn.is_none() {
                    entry.usn = headers.get("usn").cloned();
                }
                if entry.location.is_none() {
                    entry.location = headers.get("location").cloned();
                }
            }
            Ok((_, SocketAddr::V6(_))) => {}
            Err(_) => {}
        }
    }

    hits
}

async fn fetch_upnp_xml(url: &str, expected_ip: Ipv4Addr) -> Option<String> {
    let (ip, port, path) = parse_private_http_url(url)?;
    if ip != expected_ip {
        return None;
    }
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {ip}:{port}\r\nUser-Agent: HomeSOC/0.2\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(Duration::from_secs(2), stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;

    let mut data = Vec::with_capacity(8192);
    let mut chunk = [0u8; 2048];
    let read_res = tokio::time::timeout(Duration::from_secs(2), async {
        while data.len() < 65_536 {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => data.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    })
    .await;
    let _ = read_res;

    let text = String::from_utf8_lossy(&data);
    if let Some((_, body)) = text.split_once("\r\n\r\n") {
        Some(body.to_string())
    } else {
        Some(text.to_string())
    }
}

pub async fn enrich_ssdp_hits(raw_hits: HashMap<Ipv4Addr, SsdpRawHit>) -> HashMap<Ipv4Addr, UpnpInfo> {
    let mut fetched_locations: HashSet<String> = HashSet::new();
    let sem = Arc::new(tokio::sync::Semaphore::new(16));
    let mut futures = Vec::new();

    for (ip, hit) in raw_hits.into_iter().take(256) {
        let loc = hit.location.clone();
        let should_fetch = loc
            .as_ref()
            .is_some_and(|u| fetched_locations.insert(u.clone()));
        let sem_clone = sem.clone();

        futures.push(async move {
            let mut info = UpnpInfo {
                server: hit.server,
                usn: hit.usn,
                location: loc.clone(),
                ..Default::default()
            };

            if should_fetch {
                if let Some(url) = loc {
                    let _permit = sem_clone.acquire().await.ok();
                    if _permit.is_some() {
                        if let Some(xml) = fetch_upnp_xml(&url, ip).await {
                            info.friendly_name = extract_xml_tag(&xml, "friendlyName");
                            info.manufacturer = extract_xml_tag(&xml, "manufacturer");
                            info.model_name = extract_xml_tag(&xml, "modelName");
                            info.model_number = extract_xml_tag(&xml, "modelNumber");
                            info.device_type = extract_xml_tag(&xml, "deviceType");
                            info.serial_number = extract_xml_tag(&xml, "serialNumber");
                            info.presentation_url = extract_xml_tag(&xml, "presentationURL");
                        }
                    }
                }
            }
            (ip, info)
        });
    }

    let mut out = HashMap::new();
    for (ip, info) in tokio::time::timeout(Duration::from_secs(4), join_all_vec(futures))
        .await
        .unwrap_or_default()
    {
        out.insert(ip, info);
    }
    out
}

async fn join_all_vec<F, T>(futs: Vec<F>) -> Vec<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut handles = Vec::with_capacity(futs.len());
    for f in futs {
        handles.push(tokio::spawn(f));
    }
    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(v) = h.await {
            results.push(v);
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssdp_and_xml_and_guards_ssrf() {
        let raw = "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:49000/igddesc.xml\r\nSERVER: FRITZ!Box OS UPnP/1.0\r\nUSN: uuid:1234\r\n\r\n";
        let hdrs = parse_ssdp_headers(raw);
        assert_eq!(
            hdrs.get("location").map(String::as_str),
            Some("http://192.168.1.1:49000/igddesc.xml")
        );
        assert_eq!(
            hdrs.get("server").map(String::as_str),
            Some("FRITZ!Box OS UPnP/1.0")
        );

        let xml = "<root><device><friendlyName>FRITZ!Box 7590</friendlyName><manufacturer>AVM</manufacturer><modelName>7590</modelName></device></root>";
        assert_eq!(
            extract_xml_tag(xml, "friendlyName").as_deref(),
            Some("FRITZ!Box 7590")
        );
        assert_eq!(extract_xml_tag(xml, "manufacturer").as_deref(), Some("AVM"));

        assert!(parse_private_http_url("http://192.168.1.1:49000/igddesc.xml").is_some());
        assert!(parse_private_http_url("http://8.8.8.8/evil.xml").is_none());
        assert!(parse_private_http_url("https://192.168.1.1/desc.xml").is_none());
        assert!(parse_private_http_url("http://127.0.0.1:1421/api/health").is_none());
        assert!(parse_private_http_url("http://169.254.169.254/latest/meta-data/").is_none());
        assert!(parse_private_http_url("http://192.168.1.1/desc.xml\r\nX-Injected: 1").is_none());
    }
}
