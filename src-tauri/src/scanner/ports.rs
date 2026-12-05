use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

use crate::models::{PortInfo, ScanProfile, TlsCertInfo};

pub const QUICK_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 515, 548, 554, 631, 636,
    873, 993, 995, 1883, 2049, 2375, 2376, 3000, 3268, 3306, 3389, 5000, 5001, 5353, 5432, 5555,
    5900, 6379, 8000, 8008, 8080, 8081, 8123, 8443, 8883, 8888, 9000, 9090, 9100, 9443, 32400,
    62078,
];

pub const STANDARD_PORTS: &[u16] = &[
    20, 21, 22, 23, 25, 49, 53, 67, 68, 69, 80, 81, 88, 110, 111, 119, 123, 135, 137, 138, 139,
    143, 161, 179, 389, 443, 445, 465, 500, 514, 515, 548, 554, 587, 631, 636, 873, 902, 990, 993,
    995, 1080, 1194, 1433, 1521, 1723, 1883, 1900, 2049, 2181, 2375, 2376, 3000, 3128, 3260, 3268,
    3306, 3389, 3690, 4000, 4443, 4500, 5000, 5001, 5060, 5222, 5353, 5357, 5432, 5555, 5601, 5800,
    5900, 5985, 5986, 6379, 6443, 7001, 7070, 7443, 8000, 8001, 8008, 8009, 8080, 8081, 8088, 8096,
    8123, 8200, 8443, 8880, 8883, 8888, 9000, 9001, 9090, 9100, 9200, 9443, 10000, 27017, 32400,
    49152, 62078,
];

pub fn ports_for_profile(profile: &ScanProfile) -> Vec<u16> {
    match profile {
        ScanProfile::Quick => QUICK_PORTS.to_vec(),
        ScanProfile::Standard => STANDARD_PORTS.to_vec(),
        ScanProfile::Custom { ports } => {
            let mut set = BTreeSet::new();
            for &p in ports {
                if p > 0 {
                    set.insert(p);
                }
            }
            if set.is_empty() {
                QUICK_PORTS.to_vec()
            } else {
                set.into_iter().collect()
            }
        }
    }
}

pub fn parse_custom_ports(input: &str) -> Result<Vec<u16>, String> {
    let mut set = BTreeSet::new();
    for raw_part in input.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| format!("Invalid port '{a}' in range '{part}'"))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| format!("Invalid port '{b}' in range '{part}'"))?;
            if start == 0 || end < start {
                return Err(format!("Invalid port range '{part}'"));
            }
            if (end - start) > 2000 {
                return Err(format!("Port range '{part}' exceeds 2000 ports"));
            }
            for p in start..=end {
                set.insert(p);
            }
        } else {
            let port: u16 = part
                .parse()
                .map_err(|_| format!("Invalid port '{part}'"))?;
            if port == 0 {
                return Err("Port 0 is not valid".to_string());
            }
            set.insert(port);
        }
    }
    if set.is_empty() {
        return Err("No valid ports provided".to_string());
    }
    Ok(set.into_iter().collect())
}

pub fn service_name(port: u16) -> &'static str {
    match port {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        49 => "TACACS",
        53 => "DNS",
        67 | 68 => "DHCP",
        69 => "TFTP",
        80 | 81 | 8000 | 8008 | 8080 | 8081 | 8088 | 8880 | 8888 => "HTTP",
        88 => "Kerberos",
        110 => "POP3",
        111 => "RPCbind",
        119 => "NNTP",
        123 => "NTP",
        135 => "MS-RPC",
        137..=139 => "NetBIOS",
        143 => "IMAP",
        161 => "SNMP",
        179 => "BGP",
        389 => "LDAP",
        443 | 4443 | 7443 | 8443 | 9443 => "HTTPS",
        445 => "SMB",
        465 | 587 => "SMTPS",
        500 | 4500 => "IPsec/IKE",
        514 => "Syslog",
        515 => "LPD Printer",
        548 => "AFP",
        554 => "RTSP",
        631 => "IPP / CUPS",
        636 => "LDAPS",
        873 => "rsync",
        902 => "VMware Auth",
        990 => "FTPS",
        993 => "IMAPS",
        995 => "POP3S",
        1080 => "SOCKS",
        1194 => "OpenVPN",
        1433 => "MSSQL",
        1521 => "Oracle DB",
        1723 => "PPTP",
        1883 => "MQTT",
        1900 => "SSDP / UPnP",
        2049 => "NFS",
        2181 => "ZooKeeper",
        2375 => "Docker API (Plaintext)",
        2376 => "Docker API (TLS)",
        3000 => "Web / Grafana / Dev",
        3128 => "HTTP Proxy",
        3260 => "iSCSI",
        3268 => "Global Catalog",
        3306 => "MySQL / MariaDB",
        3389 => "RDP",
        3690 => "SVN",
        4000 => "Web App",
        5000 => "UPnP / Synology HTTP / Flask",
        5001 => "Synology HTTPS",
        5060 => "SIP",
        5222 => "XMPP",
        5353 => "mDNS",
        5357 => "WSDAPI",
        5432 => "PostgreSQL",
        5555 => "Android ADB",
        5601 => "Kibana",
        5800 => "VNC HTTP",
        5900 => "VNC",
        5985 => "WinRM HTTP",
        5986 => "WinRM HTTPS",
        6379 => "Redis",
        6443 => "Kubernetes API",
        7001 => "WebLogic",
        7070 => "AnyDesk / RTSP",
        8001 => "Web / Management",
        8009 => "AJP / Cast",
        8096 => "Jellyfin / Emby",
        8123 => "Home Assistant",
        8200 => "MiniDLNA / Vault",
        8883 => "MQTT (TLS)",
        9000 => "Portainer / Sonar / Admin",
        9001 => "Supervisor / Tor",
        9090 => "Prometheus / Cockpit",
        9100 => "Raw Print (JetDirect)",
        9200 => "Elasticsearch",
        10000 => "Webmin",
        27017 => "MongoDB",
        32400 => "Plex Media Server",
        49152 => "UPnP / Ephemeral",
        62078 => "Apple iDevice Sync",
        _ => "TCP Service",
    }
}

pub fn port_risk_note(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("Cleartext FTP exposes credentials and files on the LAN"),
        23 => Some("Unencrypted Telnet remote shell — disable or replace with SSH"),
        445 => Some("SMB file sharing exposed — ensure strong auth & SMBv1 disabled"),
        1883 => Some("Unencrypted MQTT broker — consider TLS on port 8883"),
        2375 => Some("Unauthenticated Docker Engine API — critical host takeover risk"),
        3389 => Some("Remote Desktop (RDP) exposed — verify NLA and strong passwords"),
        5555 => Some("Android Debug Bridge (ADB) over TCP — disable when not debugging"),
        5900 => Some("VNC remote screen exposed — verify encryption and password"),
        6379 => Some("Redis exposed — often unauthenticated by default"),
        27017 => Some("MongoDB exposed on LAN — verify authentication is enforced"),
        _ => None,
    }
}

pub(crate) fn is_tls_port(port: u16) -> bool {
    matches!(port, 443 | 4443 | 5001 | 5986 | 6443 | 7443 | 8443 | 8883 | 9443)
}

pub(crate) fn is_http_port(port: u16) -> bool {
    matches!(
        port,
        80 | 81
            | 631
            | 3000
            | 4000
            | 5000
            | 5601
            | 5800
            | 8000
            | 8001
            | 8008
            | 8080
            | 8081
            | 8088
            | 8096
            | 8123
            | 8200
            | 8880
            | 8888
            | 9000
            | 9090
            | 10000
            | 32400
    )
}

pub(crate) fn clean_banner(bytes: &[u8]) -> Option<String> {
    let raw = String::from_utf8_lossy(bytes);
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect();
    let first_lines: Vec<&str> = cleaned
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(3)
        .collect();
    if first_lines.is_empty() {
        None
    } else {
        let mut s = first_lines.join(" | ");
        if s.len() > 220 {
            s.truncate(220);
            s.push_str("...");
        }
        Some(s)
    }
}

pub fn parse_http_response_summary(raw: &str) -> (Option<u16>, Option<String>, Option<String>) {
    let mut status: Option<u16> = None;
    let mut server: Option<String> = None;

    let (head, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw, ""));

    for (idx, line) in head.lines().enumerate() {
        if idx == 0 {
            let mut parts = line.split_whitespace();
            let _proto = parts.next();
            if let Some(code_str) = parts.next() {
                status = code_str.parse::<u16>().ok();
            }
        } else if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("server") {
                let sv = v.trim();
                if !sv.is_empty() {
                    server = Some(sv.chars().take(100).collect());
                }
            }
        }
    }

    let title = extract_html_title(body);
    (status, server, title)
}

pub fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start_tag = lower.find("<title")?;
    let after_open = &lower[start_tag..];
    let gt_rel = after_open.find('>')?;
    let content_start = start_tag + gt_rel + 1;
    let close_rel = lower[content_start..].find("</title>")?;
    let raw_title = &html[content_start..content_start + close_rel];
    let collapsed: String = raw_title.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(120).collect())
    }
}

#[derive(Debug)]
pub(crate) struct CertCaptureVerifier {
    pub(crate) captured_der: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ServerCertVerifier for CertCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if let Ok(mut guard) = self.captured_der.lock() {
            *guard = Some(end_entity.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

fn parse_x509_der(der: &[u8]) -> Option<TlsCertInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .map(str::to_string);
    let subject_org = cert
        .subject()
        .iter_organization()
        .next()
        .and_then(|a| a.as_str().ok())
        .map(str::to_string);
    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .map(str::to_string)
        .or_else(|| {
            cert.issuer()
                .iter_organization()
                .next()
                .and_then(|a| a.as_str().ok())
                .map(str::to_string)
        });

    let mut sans = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::DNSName(d) => sans.push((*d).to_string()),
                GeneralName::IPAddress(bytes) if bytes.len() == 4 => {
                    sans.push(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string());
                }
                _ => {}
            }
        }
    }

    let validity = cert.validity();
    let is_self_signed = cert.subject() == cert.issuer();
    let is_expired = !validity.is_valid();

    Some(TlsCertInfo {
        subject_cn,
        subject_org,
        issuer_cn,
        sans,
        not_before: validity.not_before.to_string(),
        not_after: validity.not_after.to_string(),
        is_self_signed,
        is_expired,
    })
}

pub(crate) async fn probe_tls_and_http(ip: Ipv4Addr, port: u16) -> (Option<TlsCertInfo>, Option<u16>, Option<String>, Option<String>) {
    let captured = Arc::new(Mutex::new(None));
    let verifier = Arc::new(CertCaptureVerifier {
        captured_der: captured.clone(),
    });
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(addr)).await else {
        return (None, None, None, None);
    };

    let server_name = ServerName::IpAddress(IpAddr::V4(ip).into());
    let Ok(Ok(mut tls_stream)) =
        tokio::time::timeout(Duration::from_millis(1000), connector.connect(server_name, stream)).await
    else {
        let cert_info = captured
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(|d| parse_x509_der(d)));
        return (cert_info, None, None, None);
    };

    let cert_info = captured
        .lock()
        .ok()
        .and_then(|g| g.as_ref().and_then(|d| parse_x509_der(d)));

    let req = format!(
        "GET / HTTP/1.1\r\nHost: {ip}:{port}\r\nUser-Agent: HomeSOC/0.1\r\nConnection: close\r\n\r\n"
    );
    if tokio::time::timeout(Duration::from_millis(600), tls_stream.write_all(req.as_bytes()))
        .await
        .is_err()
    {
        return (cert_info, None, None, None);
    }

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    let _ = tokio::time::timeout(Duration::from_millis(700), async {
        while buf.len() < 16_384 {
            match tls_stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    })
    .await;

    if buf.is_empty() {
        (cert_info, None, None, None)
    } else {
        let text = String::from_utf8_lossy(&buf);
        let (status, server, title) = parse_http_response_summary(&text);
        (cert_info, status, server, title)
    }
}

pub(crate) async fn probe_http(ip: Ipv4Addr, port: u16) -> (Option<u16>, Option<String>, Option<String>, Option<String>) {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let Ok(Ok(mut stream)) = tokio::time::timeout(Duration::from_millis(700), TcpStream::connect(addr)).await else {
        return (None, None, None, None);
    };

    let req = format!(
        "GET / HTTP/1.1\r\nHost: {ip}:{port}\r\nUser-Agent: HomeSOC/0.1\r\nConnection: close\r\n\r\n"
    );
    if tokio::time::timeout(Duration::from_millis(500), stream.write_all(req.as_bytes()))
        .await
        .is_err()
    {
        return (None, None, None, None);
    }

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    let _ = tokio::time::timeout(Duration::from_millis(700), async {
        while buf.len() < 16_384 {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    })
    .await;

    if buf.is_empty() {
        return (None, None, None, None);
    }

    let text = String::from_utf8_lossy(&buf);
    if text.starts_with("HTTP/") {
        let (status, server, title) = parse_http_response_summary(&text);
        (status, server, title, None)
    } else {
        (None, None, None, clean_banner(&buf))
    }
}

pub(crate) async fn probe_banner(ip: Ipv4Addr, port: u16) -> Option<String> {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let Ok(Ok(mut stream)) = tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(addr)).await else {
        return None;
    };
    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_millis(450), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => clean_banner(&buf[..n]),
        _ => None,
    }
}

pub async fn scan_host_ports(
    ip: Ipv4Addr,
    ports: &[u16],
    timeout_ms: u64,
    semaphore: Arc<Semaphore>,
    cancel: Arc<AtomicBool>,
) -> Vec<PortInfo> {
    let mut tasks = Vec::with_capacity(ports.len());

    for &port in ports {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let sem = semaphore.clone();
        let cancel_flag = cancel.clone();
        tasks.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return None;
            };
            if cancel_flag.load(Ordering::Relaxed) {
                return None;
            }

            let addr = SocketAddr::new(IpAddr::V4(ip), port);
            let connected = tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                TcpStream::connect(addr),
            )
            .await
            .is_ok_and(|res| res.is_ok());

            if !connected {
                return None;
            }

            let service = service_name(port).to_string();
            let risk_note = port_risk_note(port).map(str::to_string);

            let mut banner = None;
            let mut http_status = None;
            let mut http_server = None;
            let mut http_title = None;
            let mut tls = None;

            if is_tls_port(port) {
                let (cert, st, sv, ti) = probe_tls_and_http(ip, port).await;
                tls = cert;
                http_status = st;
                http_server = sv;
                http_title = ti;
            } else if is_http_port(port) {
                let (st, sv, ti, ban) = probe_http(ip, port).await;
                http_status = st;
                http_server = sv;
                http_title = ti;
                banner = ban;
            } else if matches!(port, 21 | 22 | 23 | 25 | 110 | 143 | 554 | 3306 | 5900 | 6379) {
                banner = probe_banner(ip, port).await;
            }

            Some(PortInfo {
                port,
                protocol: "tcp".to_string(),
                service,
                banner,
                http_status,
                http_server,
                http_title,
                tls,
                risk_note,
            })
        }));
    }

    let mut open_ports = Vec::new();
    for handle in tasks {
        if let Ok(Some(info)) = handle.await {
            open_ports.push(info);
        }
    }
    open_ports.sort_by_key(|p| p.port);
    open_ports
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_custom_ports_and_ranges() {
        let ports = parse_custom_ports("443, 80, 8000-8002, 80").expect("valid ports");
        assert_eq!(ports, vec![80, 443, 8000, 8001, 8002]);
        assert!(parse_custom_ports("0").is_err());
        assert!(parse_custom_ports("9000-8000").is_err());
        assert!(parse_custom_ports("abc").is_err());
    }

    #[test]
    fn parses_http_summary_and_title() {
        let resp = "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n\r\n<html><head><title>  Home   Router  </title></head><body>Hi</body></html>";
        let (status, server, title) = parse_http_response_summary(resp);
        assert_eq!(status, Some(200));
        assert_eq!(server.as_deref(), Some("nginx/1.24.0"));
        assert_eq!(title.as_deref(), Some("Home Router"));
    }
}
