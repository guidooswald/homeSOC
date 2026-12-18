use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, INVALID_HANDLE_VALUE,
    NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::models::{
    ProcessConnection, ProcessSecuritySummary, ProcessServiceInfo, ProcessTrafficInfo,
    ProcessTrafficSample, ProcessTrafficSnapshot,
};
use crate::process_security::{OfflineSecurityInput, ProcessSecurityEngine};

const MAX_HISTORY_SECS: i64 = 3600;
const FIVE_MIN_MS: i64 = 300_000;
const SPARKLINE_BUCKETS: usize = 61;
const MAX_CONNECTIONS_PER_PROC: usize = 250;
const SOCKET_RETENTION_MS: i64 = 30 * 60 * 1000;
const MAX_ENDPOINT_MAP_LEN: usize = 16_384;
const DNS_POSITIVE_TTL_SECS: u64 = 1800;
const DNS_NEGATIVE_TTL_SECS: u64 = 600;
const DNS_CACHE_MAX_ENTRIES: usize = 4096;
const DNS_CONCURRENCY: usize = 8;
const DNS_MAX_QUEUE_PER_TICK: usize = 32;

/// `Microsoft-Windows-Winsock-AFD` provider GUID `{e53c6823-7bb8-44bb-90dc-3f86090d48a6}`.
const AFD_PROVIDER_GUID: GUID = GUID::from_u128(0xe53c6823_7bb8_44bb_90dc_3f86090d48a6);
const ETW_SESSION_NAME: &str = "HomeSOC-ProcessNet-ETW";
const AFD_KW_SOURCE_WINSOCK: u64 = 0x04;
const AFD_KW_BUFFERED: u64 = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfdDirection {
    Rx,
    Tx,
    ContextOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficLocality {
    External,
    Intranet,
    Local,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrafficFilterMode {
    #[default]
    None,
    Localhost,
    Intranet,
}

impl TrafficFilterMode {
    pub fn from_str_opt(filter: Option<&str>, legacy_exclude_local: Option<bool>) -> Self {
        if let Some(raw) = filter.map(str::trim).filter(|s| !s.is_empty()) {
            match raw.to_ascii_lowercase().as_str() {
                "localhost" | "local" => return Self::Localhost,
                "intranet" | "lan" | "external" => return Self::Intranet,
                "none" | "all" | "off" => return Self::None,
                _ => {}
            }
        }
        if legacy_exclude_local.unwrap_or(false) {
            Self::Localhost
        } else {
            Self::None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfdTrafficDelta {
    pub pid: u32,
    pub rx: u64,
    pub tx: u64,
    pub locality: TrafficLocality,
    pub local_port: Option<u16>,
    pub remote: Option<(IpAddr, u16)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfdParsedEvent {
    pub direction: AfdDirection,
    pub enter_exit: u32,
    pub eprocess: u64,
    pub endpoint: u64,
    pub length: u32,
    pub status: u32,
    pub is_buffered: bool,
    pub is_bind: bool,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: Option<u16>,
    pub accept_endpoint: Option<u64>,
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

fn parse_ip_str(raw: &str) -> Option<IpAddr> {
    let without_zone = raw.trim().split('%').next()?.trim();
    without_zone.parse::<IpAddr>().ok().map(normalize_ip)
}

pub fn is_local_host_ip(ip: IpAddr, local_ips: &HashSet<IpAddr>) -> bool {
    let norm = normalize_ip(ip);
    norm.is_loopback() || norm.is_unspecified() || local_ips.contains(&norm)
}

fn is_loopback_addr_str(addr: &str) -> bool {
    parse_ip_str(addr).is_some_and(|ip| ip.is_loopback())
}

pub fn collect_local_host_ips() -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    set.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
    set.insert(IpAddr::V6(Ipv6Addr::LOCALHOST));
    if let Ok(adapters) = ipconfig::get_adapters() {
        for adapter in adapters {
            for &ip in adapter.ip_addresses() {
                let norm = normalize_ip(ip);
                if !norm.is_unspecified() {
                    set.insert(norm);
                }
            }
        }
    }
    set
}

fn is_intranet_or_reserved_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
            v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_multicast() || is_ula || is_link_local
        }
    }
}

pub fn classify_ip_locality(ip: IpAddr, local_ips: &HashSet<IpAddr>) -> TrafficLocality {
    let norm = normalize_ip(ip);
    if is_local_host_ip(norm, local_ips) {
        TrafficLocality::Local
    } else if is_intranet_or_reserved_ip(norm) {
        TrafficLocality::Intranet
    } else {
        TrafficLocality::External
    }
}

pub fn is_external_resolvable_ip(ip: IpAddr, local_ips: &HashSet<IpAddr>) -> bool {
    matches!(classify_ip_locality(ip, local_ips), TrafficLocality::External)
}

pub fn sanitize_resolved_hostname(ip: IpAddr, raw: &str) -> Option<String> {
    let cleaned = raw.trim().trim_end_matches('.').trim();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.eq_ignore_ascii_case(&ip.to_string()) || cleaned.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(cleaned.to_string())
}

pub fn parse_sockaddr_ip_port(buf: &[u8]) -> Option<(IpAddr, u16)> {
    if buf.len() < 8 {
        return None;
    }
    let family = u16::from_le_bytes([buf[0], buf[1]]);
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    if family == AF_INET {
        Some((
            IpAddr::V4(Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7])),
            port,
        ))
    } else if family == AF_INET6 && buf.len() >= 24 {
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&buf[8..24]);
        Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
    } else {
        None
    }
}

pub fn parse_sockaddr_ip(buf: &[u8]) -> Option<IpAddr> {
    parse_sockaddr_ip_port(buf).map(|(ip, _)| ip)
}

pub fn parse_afd_event(event_id: u16, keyword: u64, user_data: &[u8]) -> Option<AfdParsedEvent> {
    let direction = match event_id {
        1003 | 1005 | 1007 | 1011 | 1013 => AfdDirection::Tx,
        1004 | 1006 | 1009 | 1012 | 1015 => AfdDirection::Rx,
        1000 | 1017 | 1018 | 1020 | 1021 | 1024 | 1027 | 1029 | 1030 => AfdDirection::ContextOnly,
        _ => return None,
    };

    if user_data.len() < 24 {
        return None;
    }

    let enter_exit = u32::from_le_bytes(user_data[0..4].try_into().ok()?);
    let eprocess = u64::from_le_bytes(user_data[8..16].try_into().ok()?);
    let endpoint = u64::from_le_bytes(user_data[16..24].try_into().ok()?);

    if direction == AfdDirection::ContextOnly {
        let mut remote_ip = None;
        let mut remote_port = None;
        let mut accept_endpoint = None;
        let is_bind = event_id == 1030;
        if matches!(event_id, 1018 | 1021 | 1024 | 1027 | 1030) && user_data.len() >= 48 {
            let addr_len = u32::from_le_bytes(user_data[40..44].try_into().ok()?) as usize;
            let addr_end = 44usize.saturating_add(addr_len).min(user_data.len());
            if addr_end >= 52 {
                if let Some((ip, port)) = parse_sockaddr_ip_port(&user_data[44..addr_end]) {
                    remote_ip = Some(ip);
                    remote_port = Some(port);
                }
            }
            if matches!(event_id, 1024 | 1027) && addr_end + 8 <= user_data.len() {
                let ep = u64::from_le_bytes(
                    user_data[addr_end..addr_end + 8].try_into().ok()?,
                );
                if ep != 0 {
                    accept_endpoint = Some(ep);
                }
            }
        }
        return Some(AfdParsedEvent {
            direction,
            enter_exit,
            eprocess,
            endpoint,
            length: 0,
            status: 0,
            is_buffered: false,
            is_bind,
            remote_ip,
            remote_port,
            accept_endpoint,
        });
    }

    if user_data.len() < 44 {
        return None;
    }

    let length = u32::from_le_bytes(user_data[36..40].try_into().ok()?);
    let status = u32::from_le_bytes(user_data[40..44].try_into().ok()?);

    let mut remote_ip = None;
    let mut remote_port = None;
    if matches!(event_id, 1007 | 1009 | 1013 | 1015) && user_data.len() >= 52 {
        let addr_len = u32::from_le_bytes(user_data[44..48].try_into().ok()?) as usize;
        let addr_end = 48usize.saturating_add(addr_len).min(user_data.len());
        if addr_end >= 56 {
            if let Some((ip, port)) = parse_sockaddr_ip_port(&user_data[48..addr_end]) {
                remote_ip = Some(ip);
                remote_port = Some(port);
            }
        }
    }

    Some(AfdParsedEvent {
        direction,
        enter_exit,
        eprocess,
        endpoint,
        length,
        status,
        is_buffered: (keyword & AFD_KW_BUFFERED) != 0,
        is_bind: false,
        remote_ip,
        remote_port,
        accept_endpoint: None,
    })
}

#[derive(Default)]
pub struct EtwEndpointTracker {
    eprocess_to_pid: HashMap<u64, u32>,
    endpoint_to_pid: HashMap<u64, u32>,
    endpoint_locality: HashMap<u64, TrafficLocality>,
    endpoint_local: HashMap<u64, (IpAddr, u16)>,
    endpoint_remote: HashMap<u64, (IpAddr, u16)>,
}

impl EtwEndpointTracker {
    pub fn process_record(
        &mut self,
        event_id: u16,
        keyword: u64,
        header_pid: u32,
        user_data: &[u8],
        local_ips: &HashSet<IpAddr>,
    ) -> Option<AfdTrafficDelta> {
        let ev = parse_afd_event(event_id, keyword, user_data)?;

        let valid_header_pid = header_pid != 0 && header_pid != u32::MAX;
        if (ev.direction == AfdDirection::ContextOnly || ev.enter_exit == 0) && valid_header_pid {
            if self.eprocess_to_pid.len() >= MAX_ENDPOINT_MAP_LEN {
                self.eprocess_to_pid.clear();
            }
            if self.endpoint_to_pid.len() >= MAX_ENDPOINT_MAP_LEN {
                self.endpoint_to_pid.clear();
            }
            if ev.eprocess != 0 {
                self.eprocess_to_pid.insert(ev.eprocess, header_pid);
            }
            if ev.endpoint != 0 {
                self.endpoint_to_pid.insert(ev.endpoint, header_pid);
            }
            if let Some(acc_ep) = ev.accept_endpoint {
                self.endpoint_to_pid.insert(acc_ep, header_pid);
            }
        }

        if ev.direction == AfdDirection::ContextOnly {
            let target_ep = ev.accept_endpoint.unwrap_or(ev.endpoint);
            if target_ep != 0 {
                if let Some(acc_ep) = ev.accept_endpoint {
                    if let Some(&listen_local) = self.endpoint_local.get(&ev.endpoint) {
                        if self.endpoint_local.len() >= MAX_ENDPOINT_MAP_LEN {
                            self.endpoint_local.clear();
                        }
                        self.endpoint_local.insert(acc_ep, listen_local);
                    }
                }
                if let Some(ip) = ev.remote_ip {
                    let norm_ip = normalize_ip(ip);
                    if let Some(port) = ev.remote_port {
                        if ev.is_bind {
                            if self.endpoint_local.len() >= MAX_ENDPOINT_MAP_LEN {
                                self.endpoint_local.clear();
                            }
                            self.endpoint_local.insert(target_ep, (norm_ip, port));
                        } else {
                            if self.endpoint_remote.len() >= MAX_ENDPOINT_MAP_LEN {
                                self.endpoint_remote.clear();
                            }
                            self.endpoint_remote.insert(target_ep, (norm_ip, port));
                        }
                    }
                    if !ev.is_bind || norm_ip.is_loopback() {
                        if self.endpoint_locality.len() >= MAX_ENDPOINT_MAP_LEN {
                            self.endpoint_locality.clear();
                        }
                        self.endpoint_locality
                            .insert(target_ep, classify_ip_locality(norm_ip, local_ips));
                    }
                }
            }
            return None;
        }

        // Exit events often fire on a DPC/worker thread with header_pid == 0/4;
        // attribute back to the socket owner via eprocess/endpoint first.
        // Also exclude AFD_KW_BUFFERED (0x20) which duplicates fastpath byte events.
        if ev.enter_exit != 1 || ev.status != 0 || ev.length == 0 || ev.is_buffered {
            return None;
        }

        let resolved_pid = self
            .eprocess_to_pid
            .get(&ev.eprocess)
            .copied()
            .or_else(|| self.endpoint_to_pid.get(&ev.endpoint).copied())
            .unwrap_or(header_pid);

        if resolved_pid == 0 || resolved_pid == u32::MAX {
            return None;
        }

        let locality = if let Some(ip) = ev.remote_ip {
            classify_ip_locality(ip, local_ips)
        } else if let Some(&loc) = self.endpoint_locality.get(&ev.endpoint) {
            loc
        } else {
            TrafficLocality::Unknown
        };

        let local_port = self
            .endpoint_local
            .get(&ev.endpoint)
            .map(|&(_, port)| port)
            .filter(|&p| p != 0);
        let remote = match (ev.remote_ip, ev.remote_port) {
            (Some(ip), Some(port)) => Some((normalize_ip(ip), port)),
            _ => self.endpoint_remote.get(&ev.endpoint).copied(),
        };

        let bytes = ev.length as u64;
        match ev.direction {
            AfdDirection::Rx => Some(AfdTrafficDelta {
                pid: resolved_pid,
                rx: bytes,
                tx: 0,
                locality,
                local_port,
                remote,
            }),
            AfdDirection::Tx => Some(AfdTrafficDelta {
                pid: resolved_pid,
                rx: 0,
                tx: bytes,
                locality,
                local_port,
                remote,
            }),
            AfdDirection::ContextOnly => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PendingTraffic {
    pub ext_rx: u64,
    pub ext_tx: u64,
    pub lan_rx: u64,
    pub lan_tx: u64,
    pub local_rx: u64,
    pub local_tx: u64,
    pub unk_rx: u64,
    pub unk_tx: u64,
}

impl PendingTraffic {
    fn is_non_zero(&self) -> bool {
        self.ext_rx > 0
            || self.ext_tx > 0
            || self.lan_rx > 0
            || self.lan_tx > 0
            || self.local_rx > 0
            || self.local_tx > 0
            || self.unk_rx > 0
            || self.unk_tx > 0
    }

    fn add_delta(&mut self, locality: TrafficLocality, rx: u64, tx: u64) {
        match locality {
            TrafficLocality::External => {
                self.ext_rx = self.ext_rx.saturating_add(rx);
                self.ext_tx = self.ext_tx.saturating_add(tx);
            }
            TrafficLocality::Intranet => {
                self.lan_rx = self.lan_rx.saturating_add(rx);
                self.lan_tx = self.lan_tx.saturating_add(tx);
            }
            TrafficLocality::Local => {
                self.local_rx = self.local_rx.saturating_add(rx);
                self.local_tx = self.local_tx.saturating_add(tx);
            }
            TrafficLocality::Unknown => {
                self.unk_rx = self.unk_rx.saturating_add(rx);
                self.unk_tx = self.unk_tx.saturating_add(tx);
            }
        }
    }

    fn merge(&mut self, other: PendingTraffic) {
        self.ext_rx = self.ext_rx.saturating_add(other.ext_rx);
        self.ext_tx = self.ext_tx.saturating_add(other.ext_tx);
        self.lan_rx = self.lan_rx.saturating_add(other.lan_rx);
        self.lan_tx = self.lan_tx.saturating_add(other.lan_tx);
        self.local_rx = self.local_rx.saturating_add(other.local_rx);
        self.local_tx = self.local_tx.saturating_add(other.local_tx);
        self.unk_rx = self.unk_rx.saturating_add(other.unk_rx);
        self.unk_tx = self.unk_tx.saturating_add(other.unk_tx);
    }

    fn pick(&self, mode: TrafficFilterMode, include_unk_in_intranet: bool) -> (u64, u64) {
        match mode {
            TrafficFilterMode::None => (
                self.ext_rx
                    .saturating_add(self.lan_rx)
                    .saturating_add(self.local_rx)
                    .saturating_add(self.unk_rx),
                self.ext_tx
                    .saturating_add(self.lan_tx)
                    .saturating_add(self.local_tx)
                    .saturating_add(self.unk_tx),
            ),
            TrafficFilterMode::Localhost => (
                self.ext_rx
                    .saturating_add(self.lan_rx)
                    .saturating_add(self.unk_rx),
                self.ext_tx
                    .saturating_add(self.lan_tx)
                    .saturating_add(self.unk_tx),
            ),
            TrafficFilterMode::Intranet => {
                if include_unk_in_intranet {
                    (
                        self.ext_rx.saturating_add(self.unk_rx),
                        self.ext_tx.saturating_add(self.unk_tx),
                    )
                } else {
                    (self.ext_rx, self.ext_tx)
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct ProcessStoredSample {
    ts_ms: i64,
    rx_bytes: u64,
    tx_bytes: u64,
    non_local_rx_bytes: u64,
    non_local_tx_bytes: u64,
    ext_rx_bytes: u64,
    ext_tx_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SocketKey {
    protocol: String,
    local_port: u16,
    remote_addr: Option<String>,
    remote_port: Option<u16>,
}

impl SocketKey {
    fn from_conn(conn: &ProcessConnection) -> Self {
        Self {
            protocol: conn.protocol.clone(),
            local_port: conn.local_port,
            remote_addr: conn.remote_addr.clone(),
            remote_port: conn.remote_port,
        }
    }
}

fn find_matching_connection<'a>(
    connections: &'a [ProcessConnection],
    local_port: Option<u16>,
    remote: Option<(IpAddr, u16)>,
) -> Option<&'a ProcessConnection> {
    match (local_port, remote) {
        (Some(lp), Some((rip, rport))) => {
            let rip_str = rip.to_string();
            connections
                .iter()
                .find(|c| {
                    c.local_port == lp
                        && c.remote_port == Some(rport)
                        && c.remote_addr.as_deref() == Some(rip_str.as_str())
                })
                .or_else(|| {
                    connections
                        .iter()
                        .find(|c| c.protocol == "UDP" && c.local_port == lp)
                })
                .or_else(|| {
                    connections.iter().find(|c| {
                        c.remote_port == Some(rport)
                            && c.remote_addr.as_deref() == Some(rip_str.as_str())
                    })
                })
        }
        (None, Some((rip, rport))) => {
            let rip_str = rip.to_string();
            connections
                .iter()
                .find(|c| {
                    c.state != "LISTEN"
                        && c.remote_port == Some(rport)
                        && c.remote_addr.as_deref() == Some(rip_str.as_str())
                })
                .or_else(|| {
                    connections.iter().find(|c| {
                        c.remote_port == Some(rport)
                            && c.remote_addr.as_deref() == Some(rip_str.as_str())
                    })
                })
                .or_else(|| {
                    let mut udp_iter = connections.iter().filter(|c| c.protocol == "UDP");
                    match (udp_iter.next(), udp_iter.next()) {
                        (Some(only_udp), None) => Some(only_udp),
                        _ => None,
                    }
                })
        }
        (Some(lp), None) => connections
            .iter()
            .find(|c| c.local_port == lp && c.state != "LISTEN")
            .or_else(|| connections.iter().find(|c| c.local_port == lp)),
        (None, None) => {
            let mut non_listen = connections.iter().filter(|c| c.state != "LISTEN");
            match (non_listen.next(), non_listen.next()) {
                (Some(only), None) => Some(only),
                _ => None,
            }
        }
    }
}

#[derive(Debug, Clone)]
struct ProcessRecordState {
    pid: u32,
    name: String,
    exe_path: Option<String>,
    parent_pid: Option<u32>,
    parent_name: Option<String>,
    services: Vec<ProcessServiceInfo>,
    exe_queried: bool,
    alive: bool,
    last_seen_ms: i64,
    connections: Vec<ProcessConnection>,
    socket_totals: HashMap<SocketKey, PendingTraffic>,
    history: VecDeque<ProcessStoredSample>,
}

#[derive(Debug, Clone)]
struct DnsCacheEntry {
    hostname: Option<String>,
    resolved_at: Instant,
}

type PendingSocketMap = HashMap<u32, HashMap<(Option<u16>, Option<(IpAddr, u16)>), PendingTraffic>>;

struct MonitorInner {
    started_at: Instant,
    etw_active: bool,
    etw_status: Option<String>,
    session_handle: u64,
    local_ips: HashSet<IpAddr>,
    tracker: EtwEndpointTracker,
    pending_bytes: HashMap<u32, PendingTraffic>,
    pending_socket_bytes: PendingSocketMap,
    processes: HashMap<u32, ProcessRecordState>,
    dns_cache: HashMap<IpAddr, DnsCacheEntry>,
    dns_in_flight: HashSet<IpAddr>,
}

pub struct ProcessTrafficMonitor {
    inner: Mutex<MonitorInner>,
    stop_requested: AtomicBool,
    security: Arc<ProcessSecurityEngine>,
}

impl ProcessTrafficMonitor {
    pub fn new() -> Self {
        Self::with_local_ips(collect_local_host_ips())
    }

    pub fn with_security(security: Arc<ProcessSecurityEngine>) -> Self {
        Self::with_local_ips_and_security(collect_local_host_ips(), security)
    }

    pub fn with_local_ips(local_ips: HashSet<IpAddr>) -> Self {
        let ephemeral = std::env::temp_dir().join("homesoc-ephemeral-sec");
        Self::with_local_ips_and_security(local_ips, Arc::new(ProcessSecurityEngine::new(ephemeral)))
    }

    pub fn with_local_ips_and_security(
        local_ips: HashSet<IpAddr>,
        security: Arc<ProcessSecurityEngine>,
    ) -> Self {
        Self {
            inner: Mutex::new(MonitorInner {
                started_at: Instant::now(),
                etw_active: false,
                etw_status: Some("Initializing per-process network capture...".to_string()),
                session_handle: 0,
                local_ips,
                tracker: EtwEndpointTracker::default(),
                pending_bytes: HashMap::new(),
                pending_socket_bytes: HashMap::new(),
                processes: HashMap::new(),
                dns_cache: HashMap::new(),
                dns_in_flight: HashSet::new(),
            }),
            stop_requested: AtomicBool::new(false),
            security,
        }
    }

    pub fn resolve_process_for_security(
        &self,
        pid: u32,
    ) -> Option<(String, Option<String>, Option<u32>, Option<String>, bool)> {
        let guard = self.inner.lock().ok()?;
        let rec = guard.processes.get(&pid)?;
        let exe_path = rec
            .exe_path
            .clone()
            .or_else(|| if rec.alive { query_process_exe_path(pid) } else { None });
        let has_external = rec.connections.iter().any(|c| {
            c.remote_addr
                .as_deref()
                .and_then(parse_ip_str)
                .is_some_and(|ip| {
                    matches!(
                        classify_ip_locality(ip, &guard.local_ips),
                        TrafficLocality::External
                    )
                })
        });
        Some((
            rec.name.clone(),
            exe_path,
            rec.parent_pid,
            rec.parent_name.clone(),
            has_external,
        ))
    }

    pub fn set_local_ips(&self, local_ips: HashSet<IpAddr>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.local_ips = local_ips;
        }
    }

    pub fn update_services(&self, mut services_by_pid: HashMap<u32, Vec<ProcessServiceInfo>>) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        for rec in guard.processes.values_mut() {
            if let Some(svcs) = services_by_pid.remove(&rec.pid) {
                rec.services = svcs;
            } else if !rec.services.is_empty() {
                rec.services.clear();
            }
        }
    }

    pub fn collect_ips_needing_dns(&self) -> Vec<IpAddr> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        let mut candidates = Vec::new();
        let mut seen = HashSet::new();

        for rec in guard.processes.values() {
            for conn in &rec.connections {
                let Some(ref raddr) = conn.remote_addr else {
                    continue;
                };
                let Ok(parsed) = raddr.parse::<IpAddr>() else {
                    continue;
                };
                let ip = normalize_ip(parsed);
                if !is_external_resolvable_ip(ip, &guard.local_ips) || !seen.insert(ip) {
                    continue;
                }
                if guard.dns_in_flight.contains(&ip) {
                    continue;
                }
                let is_fresh = guard.dns_cache.get(&ip).is_some_and(|entry| {
                    let ttl = if entry.hostname.is_some() {
                        DNS_POSITIVE_TTL_SECS
                    } else {
                        DNS_NEGATIVE_TTL_SECS
                    };
                    now.saturating_duration_since(entry.resolved_at).as_secs() < ttl
                });
                if !is_fresh {
                    candidates.push(ip);
                    if candidates.len() >= DNS_MAX_QUEUE_PER_TICK {
                        break;
                    }
                }
            }
            if candidates.len() >= DNS_MAX_QUEUE_PER_TICK {
                break;
            }
        }

        for &ip in &candidates {
            guard.dns_in_flight.insert(ip);
        }
        candidates
    }

    pub fn store_dns_result(&self, ip: IpAddr, hostname: Option<String>) {
        let norm = normalize_ip(ip);
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        guard.dns_in_flight.remove(&norm);
        if guard.dns_cache.len() >= DNS_CACHE_MAX_ENTRIES && !guard.dns_cache.contains_key(&norm) {
            let now = Instant::now();
            guard.dns_cache.retain(|_, entry| {
                let ttl = if entry.hostname.is_some() {
                    DNS_POSITIVE_TTL_SECS
                } else {
                    DNS_NEGATIVE_TTL_SECS
                };
                now.saturating_duration_since(entry.resolved_at).as_secs() < ttl
            });
            if guard.dns_cache.len() >= DNS_CACHE_MAX_ENTRIES {
                guard.dns_cache.clear();
            }
        }
        guard.dns_cache.insert(
            norm,
            DnsCacheEntry {
                hostname,
                resolved_at: Instant::now(),
            },
        );
    }

    pub fn set_etw_state(&self, active: bool, status: Option<String>, session_handle: u64) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.etw_active = active;
            guard.etw_status = status;
            guard.session_handle = session_handle;
        }
    }

    pub fn handle_etw_event(
        &self,
        event_id: u16,
        keyword: u64,
        header_pid: u32,
        user_data: &[u8],
    ) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let MonitorInner {
            ref local_ips,
            ref mut tracker,
            ref mut pending_bytes,
            ref mut pending_socket_bytes,
            ..
        } = *guard;
        let delta = tracker.process_record(event_id, keyword, header_pid, user_data, local_ips);
        if let Some(d) = delta {
            let entry = pending_bytes.entry(d.pid).or_default();
            entry.add_delta(d.locality, d.rx, d.tx);
            let sock_entry = pending_socket_bytes
                .entry(d.pid)
                .or_default()
                .entry((d.local_port, d.remote))
                .or_default();
            sock_entry.add_delta(d.locality, d.rx, d.tx);
        }
    }

    pub fn drain_pending_bytes(&self) -> HashMap<u32, PendingTraffic> {
        let Ok(mut guard) = self.inner.lock() else {
            return HashMap::new();
        };
        std::mem::take(&mut guard.pending_bytes)
    }

    pub fn record_tick(
        &self,
        now_ms: i64,
        pending: HashMap<u32, PendingTraffic>,
        live_procs: &HashMap<u32, String>,
        live_sockets: HashMap<u32, Vec<ProcessConnection>>,
    ) {
        let with_parents: HashMap<u32, (String, u32)> = live_procs
            .iter()
            .map(|(&pid, name)| (pid, (name.clone(), 0u32)))
            .collect();
        self.record_tick_with_parents(now_ms, pending, &with_parents, live_sockets);
    }

    pub fn record_tick_with_parents(
        &self,
        now_ms: i64,
        pending: HashMap<u32, PendingTraffic>,
        live_procs: &HashMap<u32, (String, u32)>,
        mut live_sockets: HashMap<u32, Vec<ProcessConnection>>,
    ) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };

        let mut pending_sockets = std::mem::take(&mut guard.pending_socket_bytes);
        let cutoff_1h = now_ms - MAX_HISTORY_SECS * 1000;

        for (pid, (proc_name, ppid_raw)) in live_procs {
            let has_sockets = live_sockets.contains_key(pid);
            let has_traffic = pending.contains_key(pid);
            if has_sockets || has_traffic || guard.processes.contains_key(pid) {
                let parent_pid = if *ppid_raw != 0 && *ppid_raw != *pid {
                    Some(*ppid_raw)
                } else {
                    None
                };
                let parent_name = parent_pid.and_then(|p| live_procs.get(&p).map(|(n, _)| n.clone()));
                let rec = guard
                    .processes
                    .entry(*pid)
                    .or_insert_with(|| ProcessRecordState {
                        pid: *pid,
                        name: proc_name.clone(),
                        exe_path: None,
                        parent_pid,
                        parent_name: parent_name.clone(),
                        services: Vec::new(),
                        exe_queried: false,
                        alive: true,
                        last_seen_ms: now_ms,
                        connections: Vec::new(),
                        socket_totals: HashMap::new(),
                        history: VecDeque::new(),
                    });
                if rec.name != *proc_name {
                    rec.name = proc_name.clone();
                    rec.exe_queried = false;
                }
                if rec.parent_pid.is_none() && parent_pid.is_some() {
                    rec.parent_pid = parent_pid;
                }
                if rec.parent_name.is_none() && parent_name.is_some() {
                    rec.parent_name = parent_name;
                }
                rec.alive = true;
                rec.last_seen_ms = now_ms;
            }
        }

        for rec in guard.processes.values_mut() {
            let is_live = live_procs.contains_key(&rec.pid);
            rec.alive = is_live;
            if is_live && !rec.exe_queried {
                rec.exe_path = query_process_exe_path(rec.pid);
                rec.exe_queried = true;
            }
            let prev_connections = std::mem::take(&mut rec.connections);
            let mut current = live_sockets.remove(&rec.pid).unwrap_or_default();
            for conn in &mut current {
                conn.active = true;
                conn.last_seen_ms = Some(now_ms);
            }

            if let Some(pid_pending) = pending_sockets.remove(&rec.pid) {
                for ((lp, remote), delta_traffic) in pid_pending {
                    if let Some(matched) = find_matching_connection(&current, lp, remote)
                        .or_else(|| find_matching_connection(&prev_connections, lp, remote))
                    {
                        let key = SocketKey::from_conn(matched);
                        rec.socket_totals.entry(key).or_default().merge(delta_traffic);
                    }
                }
            }

            let live_keys: HashSet<SocketKey> =
                current.iter().map(SocketKey::from_conn).collect();
            let mut merged = current;
            for mut old in prev_connections {
                let key = SocketKey::from_conn(&old);
                if !live_keys.contains(&key) {
                    old.active = false;
                    let seen = old.last_seen_ms.get_or_insert(now_ms);
                    if now_ms.saturating_sub(*seen) <= SOCKET_RETENTION_MS {
                        merged.push(old);
                    }
                }
            }

            let retained_keys: HashSet<SocketKey> =
                merged.iter().map(SocketKey::from_conn).collect();
            rec.socket_totals.retain(|k, _| retained_keys.contains(k));
            for conn in &mut merged {
                if let Some(tot) = rec.socket_totals.get(&SocketKey::from_conn(conn)) {
                    let (rx, tx) = tot.pick(TrafficFilterMode::None, true);
                    conn.rx_bytes = rx;
                    conn.tx_bytes = tx;
                }
            }

            merged.sort_by(|a, b| {
                b.active
                    .cmp(&a.active)
                    .then_with(|| {
                        if !a.active && !b.active {
                            b.last_seen_ms.cmp(&a.last_seen_ms)
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    })
                    .then_with(|| {
                        b.rx_bytes
                            .saturating_add(b.tx_bytes)
                            .cmp(&a.rx_bytes.saturating_add(a.tx_bytes))
                    })
            });
            merged.truncate(MAX_CONNECTIONS_PER_PROC);
            rec.connections = merged;
        }

        // Attribute any pending traffic for short-lived processes that already exited before the tick
        for (&pid, p) in &pending {
            if p.is_non_zero() && !guard.processes.contains_key(&pid) {
                let (fallback_name, ppid_raw) = live_procs
                    .get(&pid)
                    .cloned()
                    .unwrap_or_else(|| (format!("pid-{pid}"), 0));
                let parent_pid = if ppid_raw != 0 && ppid_raw != pid {
                    Some(ppid_raw)
                } else {
                    None
                };
                let parent_name = parent_pid.and_then(|pp| live_procs.get(&pp).map(|(n, _)| n.clone()));
                let alive = live_procs.contains_key(&pid);
                guard.processes.insert(
                    pid,
                    ProcessRecordState {
                        pid,
                        name: fallback_name,
                        exe_path: if alive {
                            query_process_exe_path(pid)
                        } else {
                            None
                        },
                        parent_pid,
                        parent_name,
                        services: Vec::new(),
                        exe_queried: true,
                        alive,
                        last_seen_ms: now_ms,
                        connections: Vec::new(),
                        socket_totals: HashMap::new(),
                        history: VecDeque::new(),
                    },
                );
            }
        }

        let local_ips = guard.local_ips.clone();

        for rec in guard.processes.values_mut() {
            let p = pending.get(&rec.pid).copied().unwrap_or_default();
            let unk_is_local = if p.unk_rx > 0 || p.unk_tx > 0 {
                process_connections_all_local(&rec.connections, &local_ips)
            } else {
                false
            };
            let unk_is_intranet = if !unk_is_local && (p.unk_rx > 0 || p.unk_tx > 0) {
                process_connections_all_intranet(&rec.connections, &local_ips)
            } else {
                false
            };

            let (ext_rx_bytes, ext_tx_bytes) = if unk_is_local || unk_is_intranet {
                (p.ext_rx, p.ext_tx)
            } else {
                (
                    p.ext_rx.saturating_add(p.unk_rx),
                    p.ext_tx.saturating_add(p.unk_tx),
                )
            };
            let lan_rx_total = p.lan_rx.saturating_add(if unk_is_intranet { p.unk_rx } else { 0 });
            let lan_tx_total = p.lan_tx.saturating_add(if unk_is_intranet { p.unk_tx } else { 0 });
            let local_rx_total = p.local_rx.saturating_add(if unk_is_local { p.unk_rx } else { 0 });
            let local_tx_total = p.local_tx.saturating_add(if unk_is_local { p.unk_tx } else { 0 });
            let non_local_rx_bytes = ext_rx_bytes.saturating_add(lan_rx_total);
            let non_local_tx_bytes = ext_tx_bytes.saturating_add(lan_tx_total);
            let rx_bytes = non_local_rx_bytes.saturating_add(local_rx_total);
            let tx_bytes = non_local_tx_bytes.saturating_add(local_tx_total);

            let has_sockets = !rec.connections.is_empty();
            let had_history = !rec.history.is_empty();

            if rx_bytes > 0 || tx_bytes > 0 || has_sockets || had_history {
                rec.history.push_back(ProcessStoredSample {
                    ts_ms: now_ms,
                    rx_bytes,
                    tx_bytes,
                    non_local_rx_bytes,
                    non_local_tx_bytes,
                    ext_rx_bytes,
                    ext_tx_bytes,
                });
            }

            while rec
                .history
                .front()
                .is_some_and(|front| front.ts_ms < cutoff_1h)
            {
                rec.history.pop_front();
            }
        }

        // Remove stale entries with no recent history and no open sockets
        guard.processes.retain(|_, rec| {
            let has_history = !rec.history.is_empty();
            let has_sockets = !rec.connections.is_empty();
            if has_history || (rec.alive && has_sockets) {
                return true;
            }
            rec.alive && (now_ms - rec.last_seen_ms) < 60_000
        });
    }

    pub fn snapshot(&self, window_secs: u64, filter_mode: TrafficFilterMode) -> ProcessTrafficSnapshot {
        let clamped_window = window_secs.clamp(60, 3600);
        let now_ms = Utc::now().timestamp_millis();
        self.snapshot_at(now_ms, clamped_window, filter_mode)
    }

    pub fn snapshot_at(
        &self,
        now_ms: i64,
        window_secs: u64,
        filter_mode: TrafficFilterMode,
    ) -> ProcessTrafficSnapshot {
        let clamped_window = window_secs.clamp(60, 3600);
        let cutoff_win = now_ms - (clamped_window as i64 * 1000);
        let cutoff_5m = now_ms - FIVE_MIN_MS;

        let Ok(guard) = self.inner.lock() else {
            return ProcessTrafficSnapshot {
                now_ms,
                window_secs: clamped_window,
                uptime_secs: 0,
                etw_active: false,
                etw_status: Some("Traffic monitor lock poisoned".to_string()),
                total_rx_bps: 0,
                total_tx_bps: 0,
                total_5m_rx_bytes: 0,
                total_5m_tx_bytes: 0,
                processes: Vec::new(),
            };
        };

        let mut total_rx_bps = 0u64;
        let mut total_tx_bps = 0u64;
        let mut total_5m_rx_bytes = 0u64;
        let mut total_5m_tx_bytes = 0u64;
        let mut out_procs = Vec::new();

        for rec in guard.processes.values() {
            let mut sum_5m_rx = 0u64;
            let mut sum_5m_tx = 0u64;
            let mut sum_win_rx = 0u64;
            let mut sum_win_tx = 0u64;
            let mut peak_rx_bps = 0u64;
            let mut peak_tx_bps = 0u64;

            for s in &rec.history {
                let (rx, tx) = pick_sample_bytes(s, filter_mode);
                if s.ts_ms >= cutoff_5m {
                    sum_5m_rx = sum_5m_rx.saturating_add(rx);
                    sum_5m_tx = sum_5m_tx.saturating_add(tx);
                }
                if s.ts_ms >= cutoff_win {
                    sum_win_rx = sum_win_rx.saturating_add(rx);
                    sum_win_tx = sum_win_tx.saturating_add(tx);
                    peak_rx_bps = peak_rx_bps.max(rx);
                    peak_tx_bps = peak_tx_bps.max(tx);
                }
            }

            let mut filtered_conns: Vec<ProcessConnection> = rec
                .connections
                .iter()
                .filter(|c| is_connection_allowed(c, filter_mode, &guard.local_ips))
                .take(MAX_CONNECTIONS_PER_PROC)
                .cloned()
                .collect();

            for conn in &mut filtered_conns {
                if let Some(tot) = rec.socket_totals.get(&SocketKey::from_conn(conn)) {
                    let is_confirmed_external = conn
                        .remote_addr
                        .as_deref()
                        .and_then(parse_ip_str)
                        .is_some_and(|ip| {
                            matches!(
                                classify_ip_locality(ip, &guard.local_ips),
                                TrafficLocality::External
                            )
                        });
                    let (rx, tx) = tot.pick(filter_mode, is_confirmed_external);
                    conn.rx_bytes = rx;
                    conn.tx_bytes = tx;
                }
                if let Some(ref raddr) = conn.remote_addr {
                    if let Ok(parsed) = raddr.parse::<IpAddr>() {
                        let ip = normalize_ip(parsed);
                        if let Some(entry) = guard.dns_cache.get(&ip) {
                            conn.remote_hostname = entry.hostname.clone();
                        }
                    }
                }
            }

            let total_5m_bytes = sum_5m_rx.saturating_add(sum_5m_tx);
            let window_total_bytes = sum_win_rx.saturating_add(sum_win_tx);
            let has_sockets = !filtered_conns.is_empty();

            if !(rec.alive && has_sockets) && window_total_bytes == 0 && total_5m_bytes == 0 {
                continue;
            }

            let (current_rx_bps, current_tx_bps) = rec
                .history
                .back()
                .filter(|last| (now_ms - last.ts_ms) <= 2_500)
                .map(|last| pick_sample_bytes(last, filter_mode))
                .unwrap_or((0, 0));

            total_rx_bps = total_rx_bps.saturating_add(current_rx_bps);
            total_tx_bps = total_tx_bps.saturating_add(current_tx_bps);
            total_5m_rx_bytes = total_5m_rx_bytes.saturating_add(sum_5m_rx);
            total_5m_tx_bytes = total_5m_tx_bytes.saturating_add(sum_5m_tx);

            let mut tcp_count = 0usize;
            let mut udp_count = 0usize;
            let mut established_count = 0usize;
            let mut listen_count = 0usize;
            for c in &filtered_conns {
                if !c.active {
                    continue;
                }
                if c.protocol == "TCP" {
                    tcp_count += 1;
                    if c.state == "ESTABLISHED" {
                        established_count += 1;
                    } else if c.state == "LISTEN" {
                        listen_count += 1;
                    }
                } else {
                    udp_count += 1;
                }
            }

            let samples = build_sparkline_buckets(
                &rec.history,
                cutoff_win,
                now_ms,
                SPARKLINE_BUCKETS,
                filter_mode,
            );

            let has_external_connection = rec.connections.iter().any(|c| {
                c.remote_addr
                    .as_deref()
                    .and_then(parse_ip_str)
                    .is_some_and(|ip| {
                        matches!(
                            classify_ip_locality(ip, &guard.local_ips),
                            TrafficLocality::External
                        )
                    })
            });
            let sec_summary: ProcessSecuritySummary =
                self.security.evaluate_process_offline(&OfflineSecurityInput {
                    pid: rec.pid,
                    name: &rec.name,
                    exe_path: rec.exe_path.as_deref(),
                    parent_pid: rec.parent_pid,
                    parent_name: rec.parent_name.as_deref(),
                    has_external_connection,
                });

            out_procs.push(ProcessTrafficInfo {
                pid: rec.pid,
                name: rec.name.clone(),
                exe_path: rec.exe_path.clone(),
                parent_pid: rec.parent_pid,
                parent_name: rec.parent_name.clone(),
                services: rec.services.clone(),
                security: Some(sec_summary),
                alive: rec.alive,
                current_rx_bps,
                current_tx_bps,
                peak_rx_bps,
                peak_tx_bps,
                total_5m_rx_bytes: sum_5m_rx,
                total_5m_tx_bytes: sum_5m_tx,
                total_5m_bytes,
                window_rx_bytes: sum_win_rx,
                window_tx_bytes: sum_win_tx,
                window_total_bytes,
                tcp_count,
                udp_count,
                established_count,
                listen_count,
                connections: filtered_conns,
                samples,
            });
        }

        // Default order: highest 5-minute traffic consumers on top
        out_procs.sort_by(|a, b| {
            let live_a = a.current_rx_bps.saturating_add(a.current_tx_bps);
            let live_b = b.current_rx_bps.saturating_add(b.current_tx_bps);
            let sock_a = a.tcp_count + a.udp_count;
            let sock_b = b.tcp_count + b.udp_count;
            b.total_5m_bytes
                .cmp(&a.total_5m_bytes)
                .then_with(|| live_b.cmp(&live_a))
                .then_with(|| b.window_total_bytes.cmp(&a.window_total_bytes))
                .then_with(|| b.established_count.cmp(&a.established_count))
                .then_with(|| sock_b.cmp(&sock_a))
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
                .then_with(|| a.pid.cmp(&b.pid))
        });

        ProcessTrafficSnapshot {
            now_ms,
            window_secs: clamped_window,
            uptime_secs: guard.started_at.elapsed().as_secs(),
            etw_active: guard.etw_active,
            etw_status: guard.etw_status.clone(),
            total_rx_bps,
            total_tx_bps,
            total_5m_rx_bytes,
            total_5m_tx_bytes,
            processes: out_procs,
        }
    }

    pub fn stop_etw(&self) {
        self.stop_requested.store(true, Ordering::Relaxed);
        let handle = self
            .inner
            .lock()
            .map(|g| g.session_handle)
            .unwrap_or(0);
        unsafe {
            let _ = stop_etw_session_by_name(handle);
        }
    }
}

impl Default for ProcessTrafficMonitor {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ProcessTrafficGuard {
    monitor: Arc<ProcessTrafficMonitor>,
}

impl Drop for ProcessTrafficGuard {
    fn drop(&mut self) {
        self.monitor.stop_etw();
    }
}

fn pick_sample_bytes(s: &ProcessStoredSample, mode: TrafficFilterMode) -> (u64, u64) {
    match mode {
        TrafficFilterMode::None => (s.rx_bytes, s.tx_bytes),
        TrafficFilterMode::Localhost => (s.non_local_rx_bytes, s.non_local_tx_bytes),
        TrafficFilterMode::Intranet => (s.ext_rx_bytes, s.ext_tx_bytes),
    }
}

fn is_connection_local(conn: &ProcessConnection, local_ips: &HashSet<IpAddr>) -> bool {
    if is_loopback_addr_str(&conn.local_addr) {
        return true;
    }
    if let Some(ref remote_addr) = conn.remote_addr {
        if let Some(ip) = parse_ip_str(remote_addr) {
            return is_local_host_ip(ip, local_ips);
        }
    }
    false
}

fn is_connection_intranet(conn: &ProcessConnection, local_ips: &HashSet<IpAddr>) -> bool {
    if is_connection_local(conn, local_ips) {
        return true;
    }
    if let Some(ref remote_addr) = conn.remote_addr {
        if let Some(ip) = parse_ip_str(remote_addr) {
            return !matches!(classify_ip_locality(ip, local_ips), TrafficLocality::External);
        }
        return false;
    }
    if let Some(norm) = parse_ip_str(&conn.local_addr) {
        return !norm.is_unspecified()
            && (norm.is_loopback() || is_intranet_or_reserved_ip(norm));
    }
    false
}

fn is_connection_allowed(
    conn: &ProcessConnection,
    mode: TrafficFilterMode,
    local_ips: &HashSet<IpAddr>,
) -> bool {
    match mode {
        TrafficFilterMode::None => true,
        TrafficFilterMode::Localhost => !is_connection_local(conn, local_ips),
        TrafficFilterMode::Intranet => !is_connection_intranet(conn, local_ips),
    }
}

fn process_connections_all_local(
    conns: &[ProcessConnection],
    local_ips: &HashSet<IpAddr>,
) -> bool {
    if conns.is_empty() {
        return false;
    }
    let with_remote: Vec<&ProcessConnection> =
        conns.iter().filter(|c| c.remote_addr.is_some()).collect();
    if !with_remote.is_empty() {
        return with_remote
            .into_iter()
            .all(|c| is_connection_local(c, local_ips));
    }
    conns.iter().all(|c| is_connection_local(c, local_ips))
}

fn process_connections_all_intranet(
    conns: &[ProcessConnection],
    local_ips: &HashSet<IpAddr>,
) -> bool {
    if conns.is_empty() {
        return false;
    }
    let with_remote: Vec<&ProcessConnection> =
        conns.iter().filter(|c| c.remote_addr.is_some()).collect();
    if !with_remote.is_empty() {
        return with_remote
            .into_iter()
            .all(|c| is_connection_intranet(c, local_ips));
    }
    // Wildcard LISTEN-only sockets (e.g. [::]:28198, 0.0.0.0:28198) have no confirmed
    // external peer; don't dump unknown-locality bytes into external traffic under NO_LAN.
    conns.iter().all(|c| {
        is_connection_intranet(c, local_ips)
            || (c.state == "LISTEN"
                && parse_ip_str(&c.local_addr).is_some_and(|ip| ip.is_unspecified()))
    })
}

fn build_sparkline_buckets(
    history: &VecDeque<ProcessStoredSample>,
    cutoff_ms: i64,
    now_ms: i64,
    buckets: usize,
    filter_mode: TrafficFilterMode,
) -> Vec<ProcessTrafficSample> {
    if history.is_empty() || buckets == 0 {
        return Vec::new();
    }

    let denom = buckets.saturating_sub(1).max(1) as f64;
    let window_ms = (now_ms - cutoff_ms).max(1_000);
    let bucket_ms = ((window_ms as f64 / denom).round() as i64).max(1_000);

    let last_bucket_id = now_ms.div_euclid(bucket_ms);
    let raw_first_bucket_id = cutoff_ms.div_euclid(bucket_ms);
    let total_buckets = ((last_bucket_id - raw_first_bucket_id + 1).max(1) as usize).min(buckets);
    let start_bucket_id = last_bucket_id - (total_buckets as i64 - 1);
    let aligned_cutoff = start_bucket_id * bucket_ms;

    let mut bucket_max_rx = vec![0u64; total_buckets];
    let mut bucket_max_tx = vec![0u64; total_buckets];
    let mut bucket_last_ts = vec![i64::MIN; total_buckets];
    let mut bucket_has_data = vec![false; total_buckets];

    for s in history {
        if s.ts_ms < aligned_cutoff || s.ts_ms > now_ms {
            continue;
        }
        let b_id = s.ts_ms.div_euclid(bucket_ms);
        let idx = ((b_id - start_bucket_id) as usize).min(total_buckets - 1);
        let (rx, tx) = pick_sample_bytes(s, filter_mode);
        bucket_has_data[idx] = true;
        bucket_max_rx[idx] = bucket_max_rx[idx].max(rx);
        bucket_max_tx[idx] = bucket_max_tx[idx].max(tx);
        bucket_last_ts[idx] = bucket_last_ts[idx].max(s.ts_ms);
    }

    let mut out = Vec::with_capacity(total_buckets);
    for i in 0..total_buckets {
        if bucket_has_data[i] {
            out.push(ProcessTrafficSample {
                ts_ms: bucket_last_ts[i],
                rx_bps: bucket_max_rx[i],
                tx_bps: bucket_max_tx[i],
            });
        }
    }
    out
}

fn encode_wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn decode_utf16_z(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

unsafe fn alloc_trace_properties() -> (Vec<u64>, *mut EVENT_TRACE_PROPERTIES) {
    let props_size = size_of::<EVENT_TRACE_PROPERTIES>();
    let total_bytes = props_size + 512;
    let u64_len = total_bytes.div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; u64_len];
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    (*props).Wnode.BufferSize = total_bytes as u32;
    (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    (*props).Wnode.ClientContext = 1; // QPC timestamps
    (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    (*props).LoggerNameOffset = props_size as u32;
    (buf, props)
}

unsafe fn stop_etw_session_by_name(handle_val: u64) -> u32 {
    let name_wide = encode_wide_z(ETW_SESSION_NAME);
    let (_buf, props) = alloc_trace_properties();
    ControlTraceW(
        CONTROLTRACE_HANDLE { Value: handle_val },
        name_wide.as_ptr(),
        props,
        EVENT_TRACE_CONTROL_STOP,
    )
}

unsafe extern "system" fn etw_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = &*record;
    if rec.UserContext.is_null() || rec.UserData.is_null() || rec.UserDataLength == 0 {
        return;
    }
    let monitor = &*(rec.UserContext as *const ProcessTrafficMonitor);
    let data = std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize);
    let header = &rec.EventHeader;
    monitor.handle_etw_event(
        header.EventDescriptor.Id,
        header.EventDescriptor.Keyword,
        header.ProcessId,
        data,
    );
}

fn try_start_afd_etw(monitor: Arc<ProcessTrafficMonitor>) -> Result<(), String> {
    let name_wide = encode_wide_z(ETW_SESSION_NAME);

    unsafe {
        // Stop any stale session left behind from an abrupt termination
        let _ = stop_etw_session_by_name(0);

        let (_props_buf, props) = alloc_trace_properties();
        let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };
        let start_status = StartTraceW(&mut session_handle, name_wide.as_ptr(), props);
        if start_status != NO_ERROR {
            return Err(format!(
                "Per-process byte capture unavailable (StartTraceW Win32 error {start_status}). Showing active sockets; join 'Performance Log Users' or run elevated for live process rates."
            ));
        }

        let enable_status = EnableTraceEx2(
            session_handle,
            &AFD_PROVIDER_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            4, // TRACE_LEVEL_INFORMATION
            AFD_KW_SOURCE_WINSOCK,
            0,
            0,
            std::ptr::null(),
        );
        if enable_status != NO_ERROR {
            let _ = stop_etw_session_by_name(session_handle.Value);
            return Err(format!(
                "Per-process byte capture unavailable (EnableTraceEx2 Win32 error {enable_status}). Showing active sockets; join 'Performance Log Users' or run elevated for live process rates."
            ));
        }

        monitor.set_etw_state(true, None, session_handle.Value);
        let thread_monitor = monitor.clone();
        let spawn_res = std::thread::Builder::new()
            .name("homesoc-etw".to_string())
            .spawn(move || {
                let mut logger_name = encode_wide_z(ETW_SESSION_NAME);
                let raw_ctx = Arc::into_raw(thread_monitor.clone());

                let mut logfile: EVENT_TRACE_LOGFILEW = std::mem::zeroed();
                logfile.LoggerName = logger_name.as_mut_ptr();
                logfile.Anonymous1.ProcessTraceMode =
                    PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_REAL_TIME;
                logfile.Anonymous2.EventRecordCallback = Some(etw_record_callback);
                logfile.Context = raw_ctx as *mut c_void;

                let trace_handle = OpenTraceW(&mut logfile);
                if trace_handle.Value == u64::MAX {
                    let err = std::io::Error::last_os_error();
                    let _ = Arc::from_raw(raw_ctx);
                    thread_monitor.set_etw_state(
                        false,
                        Some(format!("OpenTraceW failed: {err}")),
                        session_handle.Value,
                    );
                    return;
                }

                let handles = [trace_handle];
                let proc_status = ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null());
                CloseTrace(trace_handle);
                let _ = Arc::from_raw(raw_ctx);

                if !thread_monitor.stop_requested.load(Ordering::Relaxed) && proc_status != NO_ERROR
                {
                    thread_monitor.set_etw_state(
                        false,
                        Some(format!("ProcessTrace ended with status {proc_status}")),
                        0,
                    );
                }
            });

        if let Err(e) = spawn_res {
            let _ = stop_etw_session_by_name(session_handle.Value);
            return Err(format!("Failed to spawn ETW consumer thread: {e}"));
        }
    }

    Ok(())
}

#[cfg(target_os = "windows")]
#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct SystemProcessIdInformation {
    process_id: *mut c_void,
    image_name: UnicodeString,
}

static DOS_DEVICE_MAP: OnceLock<Vec<(String, String)>> = OnceLock::new();

fn build_dos_device_map() -> Vec<(String, String)> {
    let mut entries = Vec::new();
    let mut drives_buf = [0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(drives_buf.len() as u32, drives_buf.as_mut_ptr()) };
    if len == 0 || (len as usize) > drives_buf.len() {
        return entries;
    }

    let slice = &drives_buf[..len as usize];
    for part in slice.split(|&c| c == 0) {
        if part.len() < 2 {
            continue;
        }
        let drive_str = String::from_utf16_lossy(part);
        let drive_colon = drive_str.trim_end_matches('\\');
        if drive_colon.len() != 2 {
            continue;
        }
        let dos_name_w: Vec<u16> = drive_colon.encode_utf16().chain(std::iter::once(0)).collect();
        let mut target_buf = [0u16; 512];
        let copied = unsafe {
            QueryDosDeviceW(
                dos_name_w.as_ptr(),
                target_buf.as_mut_ptr(),
                target_buf.len() as u32,
            )
        };
        if copied > 0 {
            let target = decode_utf16_z(&target_buf[..(copied as usize).min(target_buf.len())]);
            if !target.is_empty() {
                entries.push((target.to_ascii_lowercase(), drive_colon.to_string()));
            }
        }
    }

    // Longest NT device prefix first so prefixes don't overlap incorrectly
    entries.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    entries
}

pub fn nt_device_path_to_dos(nt_path: &str, device_map: &[(String, String)]) -> String {
    let trimmed = nt_path.trim();
    if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = trimmed
        .strip_prefix(r"\SystemRoot\")
        .or_else(|| lower.strip_prefix(r"\systemroot\").map(|_| &trimmed[12..]))
    {
        let sysroot = std::env::var("SystemRoot")
            .or_else(|_| std::env::var("WINDIR"))
            .unwrap_or_else(|_| r"C:\Windows".to_string());
        return format!(r"{}\{}", sysroot.trim_end_matches('\\'), rest);
    }

    for (dev_lower, drive) in device_map {
        if let Some(after) = lower.strip_prefix(dev_lower.as_str()) {
            if after.is_empty() || after.starts_with('\\') {
                return format!("{drive}{}", &trimmed[dev_lower.len()..]);
            }
        }
    }

    trimmed.to_string()
}

pub fn query_process_nt_image_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    const SYSTEM_PROCESS_ID_INFORMATION: u32 = 88; // 0x58
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC0000004u32 as i32;

    let mut wide_buf = vec![0u16; 512];
    for attempt in 0..2 {
        let mut info = SystemProcessIdInformation {
            process_id: (pid as usize) as *mut c_void,
            image_name: UnicodeString {
                length: 0,
                maximum_length: (wide_buf.len().saturating_mul(2).min(u16::MAX as usize)) as u16,
                buffer: wide_buf.as_mut_ptr(),
            },
        };
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_ID_INFORMATION,
                (&mut info as *mut SystemProcessIdInformation).cast(),
                size_of::<SystemProcessIdInformation>() as u32,
                std::ptr::null_mut(),
            )
        };
        if status >= 0 && info.image_name.length > 0 {
            let char_len = (info.image_name.length as usize / 2).min(wide_buf.len());
            let raw = String::from_utf16_lossy(&wide_buf[..char_len]);
            let cleaned = raw.trim_end_matches('\0').trim();
            if cleaned.is_empty() {
                return None;
            }
            let dev_map = DOS_DEVICE_MAP.get_or_init(build_dos_device_map);
            let dos_path = nt_device_path_to_dos(cleaned, dev_map);
            if !dos_path.is_empty() {
                return Some(dos_path);
            }
            return None;
        }
        if status == STATUS_INFO_LENGTH_MISMATCH && attempt == 0 {
            let needed_chars = ((info.image_name.maximum_length as usize) + 1) / 2 + 8;
            wide_buf = vec![0u16; needed_chars.max(1024).min(32768)];
            continue;
        }
        break;
    }
    None
}

pub fn query_process_exe_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    if pid == 4 {
        let sysroot = std::env::var("SystemRoot")
            .or_else(|_| std::env::var("WINDIR"))
            .unwrap_or_else(|_| r"C:\Windows".to_string());
        let ntoskrnl = format!(r"{}\System32\ntoskrnl.exe", sysroot.trim_end_matches('\\'));
        if Path::new(&ntoskrnl).is_file() {
            return Some(ntoskrnl);
        }
        return query_process_nt_image_path(pid);
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !handle.is_null() {
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            if ok != 0 && len > 0 {
                let s = String::from_utf16_lossy(&buf[..len as usize]);
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }

    // Fallback for SYSTEM, service, and Protected Processes (PPL) where OpenProcess fails
    query_process_nt_image_path(pid)
}

unsafe fn decode_pwstr_z(ptr: windows_sys::core::PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 1024 && *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf16_lossy(slice).trim().to_string()
}

pub fn enumerate_services_by_pid() -> HashMap<u32, Vec<ProcessServiceInfo>> {
    let mut map: HashMap<u32, Vec<ProcessServiceInfo>> = HashMap::new();
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return map;
        }

        let mut bytes_needed: u32 = 0;
        let mut services_returned: u32 = 0;
        let mut resume_handle: u32 = 0;
        let mut buf: Vec<u64> = vec![0u64; (64 * 1024) / size_of::<u64>()];

        let mut ok = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            buf.as_mut_ptr().cast(),
            (buf.len() * size_of::<u64>()) as u32,
            &mut bytes_needed,
            &mut services_returned,
            &mut resume_handle,
            std::ptr::null(),
        );

        if ok == 0 && GetLastError() == ERROR_MORE_DATA && bytes_needed > 0 && bytes_needed <= 8 * 1024 * 1024 {
            let new_u64s = ((bytes_needed as usize) + 64 + size_of::<u64>() - 1) / size_of::<u64>();
            buf = vec![0u64; new_u64s];
            resume_handle = 0;
            ok = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr().cast(),
                (buf.len() * size_of::<u64>()) as u32,
                &mut bytes_needed,
                &mut services_returned,
                &mut resume_handle,
                std::ptr::null(),
            );
        }

        if ok != 0 && services_returned > 0 {
            let entries_ptr = buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
            let max_entries = (buf.len() * size_of::<u64>()) / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
            let slice = std::slice::from_raw_parts(entries_ptr, (services_returned as usize).min(max_entries));
            for entry in slice {
                let pid = entry.ServiceStatusProcess.dwProcessId;
                if pid == 0 {
                    continue;
                }
                let svc_name = decode_pwstr_z(entry.lpServiceName);
                let disp_name = decode_pwstr_z(entry.lpDisplayName);
                if !svc_name.is_empty() {
                    map.entry(pid).or_default().push(ProcessServiceInfo {
                        display_name: if disp_name.is_empty() {
                            svc_name.clone()
                        } else {
                            disp_name
                        },
                        name: svc_name,
                    });
                }
            }
        }

        CloseServiceHandle(scm);
    }

    for svcs in map.values_mut() {
        svcs.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    }
    map
}

pub fn enumerate_processes() -> HashMap<u32, String> {
    enumerate_processes_with_parents()
        .into_iter()
        .map(|(pid, (name, _))| (pid, name))
        .collect()
}

pub fn enumerate_processes_with_parents() -> HashMap<u32, (String, u32)> {
    let mut map = HashMap::new();
    map.insert(0, ("System Idle Process".to_string(), 0));
    map.insert(4, ("System".to_string(), 0));

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return map;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let name = decode_utf16_z(&entry.szExeFile);
                if !name.is_empty() {
                    map.insert(entry.th32ProcessID, (name, entry.th32ParentProcessID));
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    map
}

fn tcp_state_label(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn tcp_state_rank(state: &str) -> u8 {
    match state {
        "ESTABLISHED" => 0,
        "SYN_SENT" | "SYN_RCVD" => 1,
        "LISTEN" => 2,
        "CLOSE_WAIT" | "FIN_WAIT1" | "FIN_WAIT2" => 3,
        _ => 4,
    }
}

unsafe fn fetch_ip_helper_table(
    is_tcp: bool,
    family: u32,
) -> Result<Vec<u64>, u32> {
    let mut size: u32 = 0;
    for _ in 0..4 {
        let status = if is_tcp {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        } else {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                family,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if status != ERROR_INSUFFICIENT_BUFFER && size == 0 {
            return Err(status);
        }
        // Allocate as Vec<u64> so the buffer is 8-byte aligned for all MIB_*TABLE_OWNER_PID structs.
        let u64_len = (size as usize).max(64).div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; u64_len];
        size = (buf.len() * size_of::<u64>()) as u32;
        let status2 = if is_tcp {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                0,
                family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        } else {
            GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                0,
                family,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if status2 == NO_ERROR {
            return Ok(buf);
        }
        if status2 != ERROR_INSUFFICIENT_BUFFER {
            return Err(status2);
        }
    }
    Err(ERROR_INSUFFICIENT_BUFFER)
}

pub fn enumerate_active_sockets() -> HashMap<u32, Vec<ProcessConnection>> {
    let mut map: HashMap<u32, Vec<ProcessConnection>> = HashMap::new();

    unsafe {
        // TCP IPv4
        if let Ok(buf) = fetch_ip_helper_table(true, AF_INET as u32) {
            let byte_len = buf.len() * size_of::<u64>();
            if byte_len >= size_of::<u32>() {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_fit = byte_len.saturating_sub(4) / size_of::<MIB_TCPROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_fit));
                for r in rows {
                    let local_addr = Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).to_string();
                    let local_port = u16::from_be(r.dwLocalPort as u16);
                    let remote_ip = Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes());
                    let remote_port = u16::from_be(r.dwRemotePort as u16);
                    let state = tcp_state_label(r.dwState).to_string();
                    let has_remote =
                        r.dwState != 2 && !(remote_ip.is_unspecified() && remote_port == 0);
                    map.entry(r.dwOwningPid).or_default().push(ProcessConnection {
                        protocol: "TCP".to_string(),
                        local_addr,
                        local_port,
                        remote_addr: if has_remote {
                            Some(remote_ip.to_string())
                        } else {
                            None
                        },
                        remote_port: if has_remote { Some(remote_port) } else { None },
                        remote_hostname: None,
                        state,
                        rx_bytes: 0,
                        tx_bytes: 0,
                        active: true,
                        last_seen_ms: None,
                    });
                }
            }
        }

        // TCP IPv6
        if let Ok(buf) = fetch_ip_helper_table(true, AF_INET6 as u32) {
            let byte_len = buf.len() * size_of::<u64>();
            if byte_len >= size_of::<u32>() {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_fit = byte_len.saturating_sub(4) / size_of::<MIB_TCP6ROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_fit));
                for r in rows {
                    let local_addr = Ipv6Addr::from(r.ucLocalAddr).to_string();
                    let local_port = u16::from_be(r.dwLocalPort as u16);
                    let remote_ip = Ipv6Addr::from(r.ucRemoteAddr);
                    let remote_port = u16::from_be(r.dwRemotePort as u16);
                    let state = tcp_state_label(r.dwState).to_string();
                    let has_remote =
                        r.dwState != 2 && !(remote_ip.is_unspecified() && remote_port == 0);
                    map.entry(r.dwOwningPid).or_default().push(ProcessConnection {
                        protocol: "TCP".to_string(),
                        local_addr,
                        local_port,
                        remote_addr: if has_remote {
                            Some(remote_ip.to_string())
                        } else {
                            None
                        },
                        remote_port: if has_remote { Some(remote_port) } else { None },
                        remote_hostname: None,
                        state,
                        rx_bytes: 0,
                        tx_bytes: 0,
                        active: true,
                        last_seen_ms: None,
                    });
                }
            }
        }

        // UDP IPv4
        if let Ok(buf) = fetch_ip_helper_table(false, AF_INET as u32) {
            let byte_len = buf.len() * size_of::<u64>();
            if byte_len >= size_of::<u32>() {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_fit = byte_len.saturating_sub(4) / size_of::<MIB_UDPROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_fit));
                for r in rows {
                    map.entry(r.dwOwningPid).or_default().push(ProcessConnection {
                        protocol: "UDP".to_string(),
                        local_addr: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).to_string(),
                        local_port: u16::from_be(r.dwLocalPort as u16),
                        remote_addr: None,
                        remote_port: None,
                        remote_hostname: None,
                        state: "BOUND".to_string(),
                        rx_bytes: 0,
                        tx_bytes: 0,
                        active: true,
                        last_seen_ms: None,
                    });
                }
            }
        }

        // UDP IPv6
        if let Ok(buf) = fetch_ip_helper_table(false, AF_INET6 as u32) {
            let byte_len = buf.len() * size_of::<u64>();
            if byte_len >= size_of::<u32>() {
                let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_fit = byte_len.saturating_sub(4) / size_of::<MIB_UDP6ROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_fit));
                for r in rows {
                    map.entry(r.dwOwningPid).or_default().push(ProcessConnection {
                        protocol: "UDP".to_string(),
                        local_addr: Ipv6Addr::from(r.ucLocalAddr).to_string(),
                        local_port: u16::from_be(r.dwLocalPort as u16),
                        remote_addr: None,
                        remote_port: None,
                        remote_hostname: None,
                        state: "BOUND".to_string(),
                        rx_bytes: 0,
                        tx_bytes: 0,
                        active: true,
                        last_seen_ms: None,
                    });
                }
            }
        }
    }

    for conns in map.values_mut() {
        conns.sort_by(|a, b| {
            let proto_a = if a.protocol == "TCP" { 0u8 } else { 1u8 };
            let proto_b = if b.protocol == "TCP" { 0u8 } else { 1u8 };
            proto_a
                .cmp(&proto_b)
                .then_with(|| tcp_state_rank(&a.state).cmp(&tcp_state_rank(&b.state)))
                .then_with(|| Reverse(a.remote_port.unwrap_or(0)).cmp(&Reverse(b.remote_port.unwrap_or(0))))
                .then_with(|| a.local_port.cmp(&b.local_port))
        });
    }

    map
}

pub fn start_process_traffic_monitor(monitor: Arc<ProcessTrafficMonitor>) -> ProcessTrafficGuard {
    if let Err(msg) = try_start_afd_etw(monitor.clone()) {
        monitor.set_etw_state(false, Some(msg), 0);
    }

    let sampler_monitor = monitor.clone();
    let dns_sem = Arc::new(tokio::sync::Semaphore::new(DNS_CONCURRENCY));
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        let mut tick_count: u64 = 0;
        loop {
            interval.tick().await;
            if sampler_monitor.stop_requested.load(Ordering::Relaxed) {
                break;
            }
            tick_count = tick_count.wrapping_add(1);
            let refresh_local_ips = tick_count % 30 == 1;
            let refresh_services = tick_count % 5 == 1;
            let pending = sampler_monitor.drain_pending_bytes();
            if let Ok((live_procs, live_sockets, refreshed_ips, refreshed_services)) =
                tokio::task::spawn_blocking(move || {
                    let procs = enumerate_processes_with_parents();
                    let sockets = enumerate_active_sockets();
                    let ips = if refresh_local_ips {
                        Some(collect_local_host_ips())
                    } else {
                        None
                    };
                    let services = if refresh_services {
                        Some(enumerate_services_by_pid())
                    } else {
                        None
                    };
                    (procs, sockets, ips, services)
                })
                .await
            {
                if let Some(ips) = refreshed_ips {
                    sampler_monitor.set_local_ips(ips);
                }
                let now_ms = Utc::now().timestamp_millis();
                sampler_monitor.record_tick_with_parents(now_ms, pending, &live_procs, live_sockets);
                if let Some(services) = refreshed_services {
                    sampler_monitor.update_services(services);
                }

                for ip in sampler_monitor.collect_ips_needing_dns() {
                    let mon = sampler_monitor.clone();
                    let sem = dns_sem.clone();
                    tokio::spawn(async move {
                        let Ok(_permit) = sem.acquire_owned().await else {
                            mon.store_dns_result(ip, None);
                            return;
                        };
                        let lookup = tokio::time::timeout(
                            Duration::from_secs(3),
                            tokio::task::spawn_blocking(move || {
                                dns_lookup::lookup_addr(&ip).ok()
                            }),
                        )
                        .await;
                        let resolved = match lookup {
                            Ok(Ok(Some(raw))) => sanitize_resolved_hostname(ip, &raw),
                            _ => None,
                        };
                        mon.store_dns_result(ip, resolved);
                    });
                }
            }
        }
    });

    ProcessTrafficGuard { monitor }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_afd_user_data(
        enter_exit: u32,
        seq: u32,
        eprocess: u64,
        endpoint: u64,
        length: u32,
        status: u32,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 44];
        buf[0..4].copy_from_slice(&enter_exit.to_le_bytes());
        buf[4..8].copy_from_slice(&seq.to_le_bytes());
        buf[8..16].copy_from_slice(&eprocess.to_le_bytes());
        buf[16..24].copy_from_slice(&endpoint.to_le_bytes());
        buf[36..40].copy_from_slice(&length.to_le_bytes());
        buf[40..44].copy_from_slice(&status.to_le_bytes());
        buf
    }

    fn build_sockaddr_v4(ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut sa = vec![0u8; 16];
        sa[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
        sa[2..4].copy_from_slice(&port.to_be_bytes());
        sa[4..8].copy_from_slice(&ip);
        sa
    }

    fn build_afd_connect_with_addr(
        eprocess: u64,
        endpoint: u64,
        sockaddr: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 44 + sockaddr.len()];
        buf[8..16].copy_from_slice(&eprocess.to_le_bytes());
        buf[16..24].copy_from_slice(&endpoint.to_le_bytes());
        buf[40..44].copy_from_slice(&(sockaddr.len() as u32).to_le_bytes());
        buf[44..44 + sockaddr.len()].copy_from_slice(sockaddr);
        buf
    }

    fn build_afd_accept_with_addr(
        eprocess: u64,
        listen_endpoint: u64,
        accept_endpoint: u64,
        sockaddr: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 44 + sockaddr.len() + 8];
        buf[8..16].copy_from_slice(&eprocess.to_le_bytes());
        buf[16..24].copy_from_slice(&listen_endpoint.to_le_bytes());
        buf[40..44].copy_from_slice(&(sockaddr.len() as u32).to_le_bytes());
        buf[44..44 + sockaddr.len()].copy_from_slice(sockaddr);
        buf[44 + sockaddr.len()..52 + sockaddr.len()]
            .copy_from_slice(&accept_endpoint.to_le_bytes());
        buf
    }

    fn build_afd_sendto_with_addr(
        enter_exit: u32,
        eprocess: u64,
        endpoint: u64,
        length: u32,
        sockaddr: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 48 + sockaddr.len()];
        buf[0..4].copy_from_slice(&enter_exit.to_le_bytes());
        buf[8..16].copy_from_slice(&eprocess.to_le_bytes());
        buf[16..24].copy_from_slice(&endpoint.to_le_bytes());
        buf[36..40].copy_from_slice(&length.to_le_bytes());
        buf[44..48].copy_from_slice(&(sockaddr.len() as u32).to_le_bytes());
        buf[48..48 + sockaddr.len()].copy_from_slice(sockaddr);
        buf
    }

    #[test]
    fn afd_parser_counts_only_non_buffered_exit_and_maps_eprocess_pid() {
        let mut tracker = EtwEndpointTracker::default();
        let local_ips = HashSet::from([IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let eproc = 0xFFFF_9081_36A6_40C0u64;
        let endp = 0xFFFF_908F_C83E_B050u64;

        // Enter TX (1003) on PID 4242 establishes eprocess/endpoint -> 4242, emits no bytes
        let enter_tx = build_afd_user_data(0, 1, eproc, endp, 1200, 0);
        assert_eq!(
            tracker.process_record(1003, 0x16, 4242, &enter_tx, &local_ips),
            None
        );

        // Exit TX (1003) on worker thread (header_pid = 0) attributes 1200 TX bytes to 4242
        let exit_tx = build_afd_user_data(1, 2, eproc, endp, 1200, 0);
        assert_eq!(
            tracker.process_record(1003, 0x16, 0, &exit_tx, &local_ips),
            Some(AfdTrafficDelta {
                pid: 4242,
                rx: 0,
                tx: 1200,
                locality: TrafficLocality::Unknown,
                local_port: None,
                remote: None,
            })
        );

        // Duplicate buffered event (keyword 0x26 = AFD_KW_BUFFERED | FASTPATH/WINSOCK) is ignored
        assert_eq!(
            tracker.process_record(1003, 0x26, 4242, &exit_tx, &local_ips),
            None
        );

        // Non-zero status event is ignored
        let err_rx = build_afd_user_data(1, 3, eproc, endp, 512, 0xC000_020C);
        assert_eq!(
            tracker.process_record(1004, 0x16, 4242, &err_rx, &local_ips),
            None
        );

        // Successful RX completion (1012 AfdReceiveMessage) attributes RX bytes to 4242
        let exit_rx = build_afd_user_data(1, 4, eproc, endp, 4096, 0);
        assert_eq!(
            tracker.process_record(1012, 0x16, 0, &exit_rx, &local_ips),
            Some(AfdTrafficDelta {
                pid: 4242,
                rx: 4096,
                tx: 0,
                locality: TrafficLocality::Unknown,
                local_port: None,
                remote: None,
            })
        );
    }

    #[test]
    fn afd_with_address_classifies_local_vs_external_traffic() {
        let mut local_ips = HashSet::new();
        local_ips.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
        local_ips.insert(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 240)));

        let monitor = ProcessTrafficMonitor::with_local_ips(local_ips);
        monitor.set_etw_state(true, None, 0);

        let eproc_web = 0x1111u64;
        let ep_loopback = 0xAAA1u64;
        let ep_wan = 0xAAA2u64;
        let ep_lan = 0xAAA3u64;
        let ep_listen = 0xBBB1u64;
        let ep_accept = 0xBBB2u64;
        let ep_udp = 0xCCC1u64;

        // 1018 ConnectWithAddress: pid 10 connects to 127.0.0.1 (local), 192.168.1.50 (intranet), and 8.8.8.8 (external)
        let conn_local = build_afd_connect_with_addr(
            eproc_web,
            ep_loopback,
            &build_sockaddr_v4([127, 0, 0, 1], 1421),
        );
        let conn_wan = build_afd_connect_with_addr(
            eproc_web,
            ep_wan,
            &build_sockaddr_v4([8, 8, 8, 8], 443),
        );
        let conn_lan = build_afd_connect_with_addr(
            eproc_web,
            ep_lan,
            &build_sockaddr_v4([192, 168, 1, 50], 445),
        );
        monitor.handle_etw_event(1018, 0x04, 10, &conn_local);
        monitor.handle_etw_event(1018, 0x04, 10, &conn_wan);
        monitor.handle_etw_event(1018, 0x04, 10, &conn_lan);

        // Send 5000 bytes to 127.0.0.1, 2000 bytes to 192.168.1.50 (intranet), and 1200 bytes to 8.8.8.8 on pid 10
        monitor.handle_etw_event(1003, 0x16, 10, &build_afd_user_data(1, 1, eproc_web, ep_loopback, 5000, 0));
        monitor.handle_etw_event(1003, 0x16, 10, &build_afd_user_data(1, 2, eproc_web, ep_wan, 1200, 0));
        monitor.handle_etw_event(1003, 0x16, 10, &build_afd_user_data(1, 3, eproc_web, ep_lan, 2000, 0));

        // 1024 AcceptWithAddress: pid 20 accepts local NIC IP 192.168.1.240 on accept_endpoint
        let acc_local = build_afd_accept_with_addr(
            0x2222,
            ep_listen,
            ep_accept,
            &build_sockaddr_v4([192, 168, 1, 240], 50000),
        );
        monitor.handle_etw_event(1024, 0x04, 20, &acc_local);
        monitor.handle_etw_event(1004, 0x16, 20, &build_afd_user_data(1, 3, 0x2222, ep_accept, 8000, 0));

        // 1007 SendToWithAddress on pid 10: 300 bytes loopback + 700 bytes external
        let udp_loc = build_afd_sendto_with_addr(1, eproc_web, ep_udp, 300, &build_sockaddr_v4([127, 0, 0, 1], 5353));
        let udp_ext = build_afd_sendto_with_addr(1, eproc_web, ep_udp, 700, &build_sockaddr_v4([1, 1, 1, 1], 53));
        monitor.handle_etw_event(1007, 0x15, 10, &udp_loc);
        monitor.handle_etw_event(1007, 0x15, 10, &udp_ext);

        let pending = monitor.drain_pending_bytes();
        let now_ms = 1_700_000_000_000i64;
        let mut live_procs = HashMap::new();
        live_procs.insert(10, "browser.exe".to_string());
        live_procs.insert(20, "local_srv.exe".to_string());

        let mut sockets = HashMap::new();
        sockets.insert(
            10,
            vec![
                ProcessConnection {
                    protocol: "TCP".to_string(),
                    local_addr: "192.168.1.240".to_string(),
                    local_port: 51000,
                    remote_addr: Some("8.8.8.8".to_string()),
                    remote_port: Some(443),
                    remote_hostname: None,
                    state: "ESTABLISHED".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    active: true,
                    last_seen_ms: None,
                },
                ProcessConnection {
                    protocol: "TCP".to_string(),
                    local_addr: "192.168.1.240".to_string(),
                    local_port: 51002,
                    remote_addr: Some("192.168.1.50".to_string()),
                    remote_port: Some(445),
                    remote_hostname: None,
                    state: "ESTABLISHED".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    active: true,
                    last_seen_ms: None,
                },
                ProcessConnection {
                    protocol: "TCP".to_string(),
                    local_addr: "127.0.0.1".to_string(),
                    local_port: 51001,
                    remote_addr: Some("127.0.0.1".to_string()),
                    remote_port: Some(1421),
                    remote_hostname: None,
                    state: "ESTABLISHED".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    active: true,
                    last_seen_ms: None,
                },
            ],
        );
        sockets.insert(
            20,
            vec![ProcessConnection {
                protocol: "TCP".to_string(),
                local_addr: "127.0.0.1".to_string(),
                local_port: 1421,
                remote_addr: None,
                remote_port: None,
                remote_hostname: None,
                state: "LISTEN".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                active: true,
                last_seen_ms: None,
            }],
        );

        monitor.record_tick(now_ms, pending, &live_procs, sockets);

        // Mode None (filter nothing): sees local, intranet, and external totals + all processes
        let snap_all = monitor.snapshot_at(now_ms, 300, TrafficFilterMode::None);
        assert_eq!(snap_all.processes.len(), 2);
        let p20 = snap_all.processes.iter().find(|p| p.pid == 20).unwrap();
        assert_eq!(p20.total_5m_bytes, 8000);
        let p10 = snap_all.processes.iter().find(|p| p.pid == 10).unwrap();
        assert_eq!(p10.total_5m_tx_bytes, 5000 + 2000 + 1200 + 300 + 700);
        assert_eq!(p10.connections.len(), 3);

        // Mode Localhost: drops pid 20 and loopback bytes/sockets from pid 10, keeps intranet + external
        let snap_no_loc = monitor.snapshot_at(now_ms, 300, TrafficFilterMode::Localhost);
        assert_eq!(snap_no_loc.processes.len(), 1);
        assert_eq!(snap_no_loc.processes[0].pid, 10);
        assert_eq!(snap_no_loc.processes[0].total_5m_tx_bytes, 2000 + 1200 + 700);
        assert_eq!(snap_no_loc.processes[0].connections.len(), 2);

        // Mode Intranet: drops pid 20, loopback, AND LAN peer 192.168.1.50 -> only external 8.8.8.8 remains
        let snap_ext = monitor.snapshot_at(now_ms, 300, TrafficFilterMode::Intranet);
        assert_eq!(snap_ext.processes.len(), 1);
        assert_eq!(snap_ext.processes[0].pid, 10);
        assert_eq!(snap_ext.processes[0].total_5m_tx_bytes, 1200 + 700);
        assert_eq!(snap_ext.processes[0].connections.len(), 1);
        assert_eq!(snap_ext.processes[0].connections[0].remote_addr.as_deref(), Some("8.8.8.8"));
    }

    #[test]
    fn aggregates_5m_totals_sorts_top_consumers_and_downsamples() {
        let monitor = ProcessTrafficMonitor::with_local_ips(HashSet::from([IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        )]));
        monitor.set_etw_state(true, None, 0);

        let now_ms = 1_700_000_900_000i64;
        let mut live_procs = HashMap::new();
        live_procs.insert(101, "alpha.exe".to_string());
        live_procs.insert(202, "beta.exe".to_string());
        live_procs.insert(303, "idle_listener.exe".to_string());

        // Populate 600 seconds (10 minutes) of samples
        for sec in (0..600).rev() {
            let ts = now_ms - sec * 1000;
            let mut pending = HashMap::new();
            // beta.exe had high traffic 8 minutes ago, zero in last 5 minutes
            if sec >= 400 {
                pending.insert(
                    202,
                    PendingTraffic {
                        ext_rx: 50_000,
                        ext_tx: 50_000,
                        ..Default::default()
                    },
                );
            }
            // alpha.exe had steady traffic in the last 5 minutes
            if sec < 300 {
                pending.insert(
                    101,
                    PendingTraffic {
                        ext_rx: 2_000,
                        ext_tx: 1_000,
                        ..Default::default()
                    },
                );
            }
            let mut sockets = HashMap::new();
            if sec == 0 {
                sockets.insert(
                    303,
                    vec![ProcessConnection {
                        protocol: "TCP".to_string(),
                        local_addr: "0.0.0.0".to_string(),
                        local_port: 8080,
                        remote_addr: None,
                        remote_port: None,
                        remote_hostname: None,
                        state: "LISTEN".to_string(),
                        rx_bytes: 0,
                        tx_bytes: 0,
                        active: true,
                        last_seen_ms: None,
                    }],
                );
            }
            monitor.record_tick(ts, pending, &live_procs, sockets);
        }

        let snap_15m = monitor.snapshot_at(now_ms, 900, TrafficFilterMode::None);
        assert_eq!(snap_15m.processes.len(), 3);
        // Default sort is 5m traffic DESC -> alpha.exe must be first ahead of beta.exe (0 in last 5m)
        assert_eq!(snap_15m.processes[0].name, "alpha.exe");
        assert_eq!(snap_15m.processes[0].total_5m_bytes, 300 * 3_000);
        assert_eq!(snap_15m.processes[1].name, "beta.exe");
        assert_eq!(snap_15m.processes[1].total_5m_bytes, 0);
        assert!(snap_15m.processes[1].window_total_bytes > 0);
        assert_eq!(snap_15m.processes[2].name, "idle_listener.exe");
        assert_eq!(snap_15m.processes[2].listen_count, 1);
        assert!(snap_15m.processes[0].samples.len() <= SPARKLINE_BUCKETS);
    }

    #[test]
    fn external_ip_classification_and_hostname_sanitization() {
        let local_ips = HashSet::from([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 240)),
        ]);

        // Public IPv4 / IPv6 are resolvable
        assert!(is_external_resolvable_ip(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            &local_ips
        ));
        assert!(is_external_resolvable_ip(
            IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)),
            &local_ips
        ));
        assert!(is_external_resolvable_ip(
            "2606:4700:4700::1111".parse().unwrap(),
            &local_ips
        ));

        // Loopback, private, link-local, and multicast IPs are excluded
        for non_ext in [
            "127.0.0.1",
            "::1",
            "192.168.1.50",
            "10.0.0.5",
            "172.16.0.1",
            "fe80::1",
            "224.0.0.251",
        ] {
            let ip: IpAddr = non_ext.parse().unwrap();
            assert!(
                !is_external_resolvable_ip(ip, &local_ips),
                "expected {non_ext} to be excluded from external DNS lookup"
            );
        }

        // Hostname sanitization
        let cf: IpAddr = "1.1.1.1".parse().unwrap();
        assert_eq!(
            sanitize_resolved_hostname(cf, "one.one.one.one. "),
            Some("one.one.one.one".to_string())
        );
        assert_eq!(sanitize_resolved_hostname(cf, "1.1.1.1"), None);
        assert_eq!(sanitize_resolved_hostname(cf, "   "), None);

        // Cached DNS result enriches ProcessConnection in snapshot_at
        let monitor = ProcessTrafficMonitor::with_local_ips(local_ips);
        let now_ms = 1_700_000_000_000i64;
        let mut procs = HashMap::new();
        procs.insert(42, "git.exe".to_string());
        let mut sockets = HashMap::new();
        sockets.insert(
            42,
            vec![ProcessConnection {
                protocol: "TCP".to_string(),
                local_addr: "192.168.1.240".to_string(),
                local_port: 55000,
                remote_addr: Some("140.82.121.4".to_string()),
                remote_port: Some(443),
                remote_hostname: None,
                state: "ESTABLISHED".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                active: true,
                last_seen_ms: None,
            }],
        );
        monitor.record_tick(now_ms, HashMap::new(), &procs, sockets);
        assert_eq!(
            monitor.collect_ips_needing_dns(),
            vec![IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4))]
        );
        monitor.store_dns_result(
            IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)),
            Some("lb-140-82-121-4-fra.github.com".to_string()),
        );
        let snap = monitor.snapshot_at(now_ms, 300, TrafficFilterMode::None);
        assert_eq!(
            snap.processes[0].connections[0].remote_hostname.as_deref(),
            Some("lb-140-82-121-4-fra.github.com")
        );
    }

    #[test]
    fn excludes_loopback_bind_and_mixed_wildcard_listener_when_filtering_local() {
        let local_ips = HashSet::from([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 240)),
        ]);

        let monitor = ProcessTrafficMonitor::with_local_ips(local_ips);
        monitor.set_etw_state(true, None, 0);

        let eproc_srv = 0x5555u64;
        let ep_bind_loopback = 0xD001u64;
        let ep_preexisting = 0xD002u64;

        // 1030 AfdBindWithAddress on 127.0.0.1 -> must mark endpoint as Local
        let bind_loop = build_afd_connect_with_addr(
            eproc_srv,
            ep_bind_loopback,
            &build_sockaddr_v4([127, 0, 0, 1], 5173),
        );
        monitor.handle_etw_event(1030, 0x04, 77, &bind_loop);
        monitor.handle_etw_event(
            1004,
            0x16,
            77,
            &build_afd_user_data(1, 1, eproc_srv, ep_bind_loopback, 4096, 0),
        );

        // Pre-existing socket transfer with unknown endpoint IP
        monitor.handle_etw_event(
            1003,
            0x16,
            77,
            &build_afd_user_data(1, 2, eproc_srv, ep_preexisting, 2048, 0),
        );

        let pending = monitor.drain_pending_bytes();
        let now_ms = 1_700_000_000_000i64;
        let mut live_procs = HashMap::new();
        live_procs.insert(77, "vite_dev.exe".to_string());

        // Server holds a wildcard LISTEN on 0.0.0.0 PLUS loopback connections (IPv4 + zone-suffixed IPv6 + v4-mapped)
        let mut sockets = HashMap::new();
        sockets.insert(
            77,
            vec![
                ProcessConnection {
                    protocol: "TCP".to_string(),
                    local_addr: "0.0.0.0".to_string(),
                    local_port: 5173,
                    remote_addr: None,
                    remote_port: None,
                    remote_hostname: None,
                    state: "LISTEN".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    active: true,
                    last_seen_ms: None,
                },
                ProcessConnection {
                    protocol: "TCP".to_string(),
                    local_addr: "127.0.0.1".to_string(),
                    local_port: 5173,
                    remote_addr: Some("127.0.0.1".to_string()),
                    remote_port: Some(54321),
                    remote_hostname: None,
                    state: "ESTABLISHED".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    active: true,
                    last_seen_ms: None,
                },
                ProcessConnection {
                    protocol: "TCP".to_string(),
                    local_addr: "::1%1".to_string(),
                    local_port: 5173,
                    remote_addr: Some("::1%1".to_string()),
                    remote_port: Some(54322),
                    remote_hostname: None,
                    state: "ESTABLISHED".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    active: true,
                    last_seen_ms: None,
                },
                ProcessConnection {
                    protocol: "TCP".to_string(),
                    local_addr: "::ffff:127.0.0.1".to_string(),
                    local_port: 5173,
                    remote_addr: Some("::ffff:127.0.0.1".to_string()),
                    remote_port: Some(54323),
                    remote_hostname: None,
                    state: "ESTABLISHED".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    active: true,
                    last_seen_ms: None,
                },
            ],
        );

        monitor.record_tick(now_ms, pending, &live_procs, sockets);

        // Unfiltered shows all 6144 bytes and all 4 sockets
        let snap_all = monitor.snapshot_at(now_ms, 300, TrafficFilterMode::None);
        assert_eq!(snap_all.processes.len(), 1);
        assert_eq!(snap_all.processes[0].total_5m_bytes, 4096 + 2048);
        assert_eq!(snap_all.processes[0].connections.len(), 4);

        // NO_LOC (Localhost) excludes both loopback ETW bytes AND all 3 loopback sockets (keeping wildcard listener)
        let snap_no_loc = monitor.snapshot_at(now_ms, 300, TrafficFilterMode::Localhost);
        assert_eq!(snap_no_loc.processes.len(), 1);
        assert_eq!(snap_no_loc.processes[0].total_5m_bytes, 0);
        assert_eq!(snap_no_loc.processes[0].connections.len(), 1);
        assert_eq!(snap_no_loc.processes[0].connections[0].state, "LISTEN");

        // NO_LAN (Intranet) also excludes all loopback traffic and loopback sockets identically
        let snap_no_lan = monitor.snapshot_at(now_ms, 300, TrafficFilterMode::Intranet);
        assert_eq!(snap_no_lan.processes.len(), 1);
        assert_eq!(snap_no_lan.processes[0].total_5m_bytes, 0);
        assert_eq!(snap_no_lan.processes[0].connections.len(), 1);
    }

    #[test]
    fn enumerates_live_windows_processes_and_sockets() {
        let procs = enumerate_processes();
        assert!(!procs.is_empty(), "expected live Windows processes");
        let my_pid = std::process::id();
        assert!(procs.contains_key(&my_pid), "expected current test PID in snapshot");
        let _sockets = enumerate_active_sockets();
    }

    #[test]
    fn sparkline_buckets_stay_stable_as_timeline_advances() {
        let base_ms = 1_700_000_000_000i64; // divisible by 5_000
        let mut history = VecDeque::new();
        for sec in 0..320i64 {
            let ts_ms = base_ms + sec * 1_000;
            // Create distinct spikes every 7 seconds so sliding buckets would merge/split them
            let rx_bytes = if sec % 7 == 0 { (sec as u64 + 1) * 1_000 } else { 100 };
            history.push_back(ProcessStoredSample {
                ts_ms,
                rx_bytes,
                tx_bytes: rx_bytes / 2,
                non_local_rx_bytes: rx_bytes,
                non_local_tx_bytes: rx_bytes / 2,
                ext_rx_bytes: rx_bytes,
                ext_tx_bytes: rx_bytes / 2,
            });
        }

        let t0 = base_ms + 310_000;
        let b0 = build_sparkline_buckets(&history, t0 - 300_000, t0, SPARKLINE_BUCKETS, TrafficFilterMode::None);

        // Advance by 1s, 2s, 3s, 4s: all interior completed buckets in the past must retain exact timestamps and values
        for delta_s in 1..=4i64 {
            let t = t0 + delta_s * 1_000;
            let b = build_sparkline_buckets(&history, t - 300_000, t, SPARKLINE_BUCKETS, TrafficFilterMode::None);
            // Any bucket with ts_ms < t0 - (t0 % 5_000) that is still >= (t - 300_000) must match identically
            for sample in &b0 {
                if sample.ts_ms > t - 295_000 && sample.ts_ms < t0 - 5_000 {
                    let matching = b.iter().find(|s| s.ts_ms == sample.ts_ms);
                    assert_eq!(
                        matching.map(|s| (s.rx_bps, s.tx_bps)),
                        Some((sample.rx_bps, sample.tx_bps)),
                        "historical bucket at ts_ms={} changed when advancing by {}s",
                        sample.ts_ms,
                        delta_s
                    );
                }
            }
        }
    }

    #[test]
    fn accumulates_per_socket_traffic_across_ticks() {
        let local_ips = HashSet::from([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 240)),
        ]);
        let monitor = ProcessTrafficMonitor::with_local_ips(local_ips);
        let pid = 777;
        let eproc = 0x7777;
        let ep_a = 0xAA01;
        let ep_b = 0xAA02;

        let bind_a = build_afd_connect_with_addr(
            eproc,
            ep_a,
            &build_sockaddr_v4([192, 168, 1, 240], 52001),
        );
        let conn_a = build_afd_connect_with_addr(
            eproc,
            ep_a,
            &build_sockaddr_v4([8, 8, 8, 8], 443),
        );
        let conn_b = build_afd_connect_with_addr(
            eproc,
            ep_b,
            &build_sockaddr_v4([1, 1, 1, 1], 443),
        );
        monitor.handle_etw_event(1030, 0, pid, &bind_a);
        monitor.handle_etw_event(1018, 0, pid, &conn_a);
        monitor.handle_etw_event(1018, 0, pid, &conn_b);

        let rx_a = build_afd_user_data(1, 1, eproc, ep_a, 1500, 0);
        let tx_a = build_afd_user_data(1, 2, eproc, ep_a, 500, 0);
        let rx_b = build_afd_user_data(1, 3, eproc, ep_b, 900, 0);
        monitor.handle_etw_event(1004, 0, pid, &rx_a);
        monitor.handle_etw_event(1003, 0, pid, &tx_a);
        monitor.handle_etw_event(1004, 0, pid, &rx_b);

        let mut live_procs = HashMap::new();
        live_procs.insert(pid, "browser.exe".to_string());
        let make_sockets = || {
            let mut m = HashMap::new();
            m.insert(
                pid,
                vec![
                    ProcessConnection {
                        protocol: "TCP".to_string(),
                        local_addr: "192.168.1.240".to_string(),
                        local_port: 52001,
                        remote_addr: Some("8.8.8.8".to_string()),
                        remote_port: Some(443),
                        remote_hostname: None,
                        state: "ESTABLISHED".to_string(),
                        rx_bytes: 0,
                        tx_bytes: 0,
                        active: true,
                        last_seen_ms: None,
                    },
                    ProcessConnection {
                        protocol: "TCP".to_string(),
                        local_addr: "192.168.1.240".to_string(),
                        local_port: 52002,
                        remote_addr: Some("1.1.1.1".to_string()),
                        remote_port: Some(443),
                        remote_hostname: None,
                        state: "ESTABLISHED".to_string(),
                        rx_bytes: 0,
                        tx_bytes: 0,
                        active: true,
                        last_seen_ms: None,
                    },
                ],
            );
            m
        };

        let pending1 = monitor.drain_pending_bytes();
        monitor.record_tick(1_700_000_000_000, pending1, &live_procs, make_sockets());

        monitor.handle_etw_event(1004, 0, pid, &rx_a);
        let pending2 = monitor.drain_pending_bytes();
        monitor.record_tick(1_700_000_001_000, pending2, &live_procs, make_sockets());

        let snap = monitor.snapshot_at(1_700_000_001_000, 300, TrafficFilterMode::None);
        assert_eq!(snap.processes.len(), 1);
        let conns = &snap.processes[0].connections;
        assert_eq!(conns[0].rx_bytes, 3000);
        assert_eq!(conns[0].tx_bytes, 500);
        assert_eq!(conns[1].rx_bytes, 900);
        assert_eq!(conns[1].tx_bytes, 0);
    }

    #[test]
    fn retains_closed_sockets_for_30_minutes_with_last_seen_and_prunes_after() {
        let local_ips = HashSet::from([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 240)),
        ]);
        let monitor = ProcessTrafficMonitor::with_local_ips(local_ips);
        let pid = 888;
        let mut live_procs = HashMap::new();
        live_procs.insert(pid, "client.exe".to_string());

        let t0 = 1_700_000_000_000i64;
        let mut s0 = HashMap::new();
        s0.insert(
            pid,
            vec![ProcessConnection {
                protocol: "TCP".to_string(),
                local_addr: "192.168.1.240".to_string(),
                local_port: 53000,
                remote_addr: Some("8.8.8.8".to_string()),
                remote_port: Some(443),
                remote_hostname: None,
                state: "ESTABLISHED".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                active: true,
                last_seen_ms: None,
            }],
        );
        monitor.record_tick(t0, HashMap::new(), &live_procs, s0);

        let t1 = t0 + 10_000;
        monitor.record_tick(t1, HashMap::new(), &live_procs, HashMap::new());
        let snap1 = monitor.snapshot_at(t1, 300, TrafficFilterMode::None);
        assert_eq!(snap1.processes.len(), 1);
        assert_eq!(snap1.processes[0].connections.len(), 1);
        assert!(!snap1.processes[0].connections[0].active);
        assert_eq!(snap1.processes[0].connections[0].last_seen_ms, Some(t0));
        assert_eq!(snap1.processes[0].established_count, 0);

        let t2 = t0 + 29 * 60 * 1000 + 59 * 1000;
        monitor.record_tick(t2, HashMap::new(), &live_procs, HashMap::new());
        let snap2 = monitor.snapshot_at(t2, 300, TrafficFilterMode::None);
        assert_eq!(snap2.processes[0].connections.len(), 1);

        let t3 = t0 + 30 * 60 * 1000 + 1000;
        monitor.record_tick(t3, HashMap::new(), &live_procs, HashMap::new());
        let snap3 = monitor.snapshot_at(t3, 300, TrafficFilterMode::None);
        assert!(snap3.processes.is_empty() || snap3.processes[0].connections.is_empty());
    }

    #[test]
    fn wildcard_listener_excludes_lan_and_unknown_traffic_under_no_lan() {
        let local_ips = HashSet::from([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 240)),
        ]);
        let monitor = ProcessTrafficMonitor::with_local_ips(local_ips);
        let pid = 999;
        let eproc = 0x9999;
        let ep_v4 = 0xBB01;
        let ep_unk = 0xBB02;

        // Bind wildcard 0.0.0.0:28198 and receive LAN bytes (192.168.1.50) + unknown-locality bytes
        let bind_v4 = build_afd_connect_with_addr(
            eproc,
            ep_v4,
            &build_sockaddr_v4([0, 0, 0, 0], 28198),
        );
        let lan_conn = build_afd_connect_with_addr(
            eproc,
            ep_v4,
            &build_sockaddr_v4([192, 168, 1, 50], 55555),
        );
        monitor.handle_etw_event(1030, 0, pid, &bind_v4);
        monitor.handle_etw_event(1018, 0, pid, &lan_conn);
        monitor.handle_etw_event(1004, 0, pid, &build_afd_user_data(1, 1, eproc, ep_v4, 2048, 0));

        // Unknown-locality bytes on a pre-existing endpoint
        monitor.handle_etw_event(1003, 0, pid, &build_afd_user_data(0, 2, eproc, ep_unk, 0, 0));
        monitor.handle_etw_event(1004, 0, pid, &build_afd_user_data(1, 3, eproc, ep_unk, 4096, 0));

        let mut live_procs = HashMap::new();
        live_procs.insert(pid, "streamdeck.exe".to_string());
        let mut sockets = HashMap::new();
        sockets.insert(
            pid,
            vec![
                ProcessConnection {
                    protocol: "UDP".to_string(),
                    local_addr: "0.0.0.0".to_string(),
                    local_port: 28198,
                    remote_addr: None,
                    remote_port: None,
                    remote_hostname: None,
                    state: "BOUND".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    active: true,
                    last_seen_ms: None,
                },
                ProcessConnection {
                    protocol: "TCP".to_string(),
                    local_addr: "0.0.0.0".to_string(),
                    local_port: 28198,
                    remote_addr: None,
                    remote_port: None,
                    remote_hostname: None,
                    state: "LISTEN".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    active: true,
                    last_seen_ms: None,
                },
                ProcessConnection {
                    protocol: "TCP".to_string(),
                    local_addr: "::".to_string(),
                    local_port: 28198,
                    remote_addr: None,
                    remote_port: None,
                    remote_hostname: None,
                    state: "LISTEN".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    active: true,
                    last_seen_ms: None,
                },
            ],
        );

        let now_ms = 1_700_000_000_000i64;
        let pending = monitor.drain_pending_bytes();
        monitor.record_tick(now_ms, pending, &live_procs, sockets);

        // ALL_IP sees both LAN (2048) and unknown (4096) traffic attributed to the sole non-LISTEN socket
        let snap_all = monitor.snapshot_at(now_ms, 300, TrafficFilterMode::None);
        assert_eq!(snap_all.processes[0].total_5m_bytes, 6144);
        assert_eq!(snap_all.processes[0].connections[0].rx_bytes, 6144);

        // NO_LAN must exclude the LAN bytes on the wildcard socket
        let snap_no_lan = monitor.snapshot_at(now_ms, 300, TrafficFilterMode::Intranet);
        assert_eq!(snap_no_lan.processes[0].connections[0].rx_bytes, 0);
        // And when only LISTEN-only wildcard sockets exist, unknown-locality bytes are excluded too
        let mut listen_only = HashMap::new();
        listen_only.insert(
            pid,
            vec![ProcessConnection {
                protocol: "TCP".to_string(),
                local_addr: "::".to_string(),
                local_port: 28198,
                remote_addr: None,
                remote_port: None,
                remote_hostname: None,
                state: "LISTEN".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                active: true,
                last_seen_ms: None,
            }],
        );
        let mon2 = ProcessTrafficMonitor::with_local_ips(HashSet::from([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 240)),
        ]));
        mon2.handle_etw_event(1003, 0, pid, &build_afd_user_data(0, 1, eproc, ep_unk, 0, 0));
        mon2.handle_etw_event(1004, 0, pid, &build_afd_user_data(1, 2, eproc, ep_unk, 4096, 0));
        let p2 = mon2.drain_pending_bytes();
        mon2.record_tick(now_ms, p2, &live_procs, listen_only);
        let snap2_no_lan = mon2.snapshot_at(now_ms, 300, TrafficFilterMode::Intranet);
        assert_eq!(snap2_no_lan.processes[0].total_5m_bytes, 0);
    }

    #[test]
    fn converts_nt_device_paths_to_dos_paths_with_boundary_safety() {
        let map = vec![
            (r"\device\harddiskvolume10".to_string(), "D:".to_string()),
            (r"\device\harddiskvolume1".to_string(), "C:".to_string()),
        ];
        assert_eq!(
            nt_device_path_to_dos(r"\Device\HarddiskVolume1\Windows\System32\svchost.exe", &map),
            r"C:\Windows\System32\svchost.exe"
        );
        assert_eq!(
            nt_device_path_to_dos(r"\Device\HarddiskVolume10\Games\app.exe", &map),
            r"D:\Games\app.exe"
        );
        assert_eq!(
            nt_device_path_to_dos(r"\??\C:\Program Files\App\test.exe", &map),
            r"C:\Program Files\App\test.exe"
        );
        let sysroot_res = nt_device_path_to_dos(r"\SystemRoot\System32\ntoskrnl.exe", &map);
        assert!(sysroot_res.to_ascii_lowercase().ends_with(r"\system32\ntoskrnl.exe"));
    }

    #[test]
    fn enumerates_live_windows_services_and_resolves_system_paths() {
        // PID 4 -> ntoskrnl.exe
        let pid4_path = query_process_exe_path(4).expect("PID 4 should resolve to ntoskrnl.exe");
        assert!(
            pid4_path.to_ascii_lowercase().ends_with(r"\system32\ntoskrnl.exe"),
            "Unexpected PID 4 path: {pid4_path}"
        );

        // SystemProcessIdInformation on current PID should return DOS path
        let self_pid = std::process::id();
        let nt_res = query_process_nt_image_path(self_pid).expect("Current PID should resolve via SystemProcessIdInformation");
        assert!(Path::new(&nt_res).exists(), "Resolved path should exist: {nt_res}");

        // Windows SCM enumeration & svchost path resolution without admin
        let svcs = enumerate_services_by_pid();
        assert!(!svcs.is_empty(), "Expected active Windows services mapped by PID");
        if let Some((&svc_pid, _)) = svcs.iter().next() {
            let svc_exe = query_process_exe_path(svc_pid);
            assert!(svc_exe.is_some(), "Expected service PID {svc_pid} to resolve exe_path via SystemProcessIdInformation fallback");
        }
    }
}
