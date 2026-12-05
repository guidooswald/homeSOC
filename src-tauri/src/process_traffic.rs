use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::models::{
    ProcessConnection, ProcessTrafficInfo, ProcessTrafficSample, ProcessTrafficSnapshot,
};

const MAX_HISTORY_SECS: i64 = 3600;
const FIVE_MIN_MS: i64 = 300_000;
const SPARKLINE_BUCKETS: usize = 60;
const MAX_CONNECTIONS_PER_PROC: usize = 100;
const MAX_ENDPOINT_MAP_LEN: usize = 16_384;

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
pub struct AfdParsedEvent {
    pub direction: AfdDirection,
    pub enter_exit: u32,
    pub eprocess: u64,
    pub endpoint: u64,
    pub length: u32,
    pub status: u32,
    pub is_buffered: bool,
}

pub fn parse_afd_event(event_id: u16, keyword: u64, user_data: &[u8]) -> Option<AfdParsedEvent> {
    let direction = match event_id {
        1003 | 1005 | 1007 | 1011 | 1013 => AfdDirection::Tx,
        1004 | 1006 | 1009 | 1012 | 1015 => AfdDirection::Rx,
        1000 | 1017 | 1018 | 1020 | 1021 | 1029 | 1030 => AfdDirection::ContextOnly,
        _ => return None,
    };

    if user_data.len() < 24 {
        return None;
    }

    let enter_exit = u32::from_le_bytes(user_data[0..4].try_into().ok()?);
    let eprocess = u64::from_le_bytes(user_data[8..16].try_into().ok()?);
    let endpoint = u64::from_le_bytes(user_data[16..24].try_into().ok()?);

    if direction == AfdDirection::ContextOnly {
        return Some(AfdParsedEvent {
            direction,
            enter_exit,
            eprocess,
            endpoint,
            length: 0,
            status: 0,
            is_buffered: false,
        });
    }

    if user_data.len() < 44 {
        return None;
    }

    let length = u32::from_le_bytes(user_data[36..40].try_into().ok()?);
    let status = u32::from_le_bytes(user_data[40..44].try_into().ok()?);

    Some(AfdParsedEvent {
        direction,
        enter_exit,
        eprocess,
        endpoint,
        length,
        status,
        is_buffered: (keyword & AFD_KW_BUFFERED) != 0,
    })
}

#[derive(Default)]
pub struct EtwEndpointTracker {
    eprocess_to_pid: HashMap<u64, u32>,
    endpoint_to_pid: HashMap<u64, u32>,
}

impl EtwEndpointTracker {
    pub fn process_record(
        &mut self,
        event_id: u16,
        keyword: u64,
        header_pid: u32,
        user_data: &[u8],
    ) -> Option<(u32, u64, u64)> {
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
        }

        if ev.direction == AfdDirection::ContextOnly {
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

        let bytes = ev.length as u64;
        match ev.direction {
            AfdDirection::Rx => Some((resolved_pid, bytes, 0)),
            AfdDirection::Tx => Some((resolved_pid, 0, bytes)),
            AfdDirection::ContextOnly => None,
        }
    }
}

#[derive(Debug, Clone)]
struct ProcessStoredSample {
    ts_ms: i64,
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Debug, Clone)]
struct ProcessRecordState {
    pid: u32,
    name: String,
    exe_path: Option<String>,
    exe_queried: bool,
    alive: bool,
    last_seen_ms: i64,
    connections: Vec<ProcessConnection>,
    history: VecDeque<ProcessStoredSample>,
}

struct MonitorInner {
    started_at: Instant,
    etw_active: bool,
    etw_status: Option<String>,
    session_handle: u64,
    tracker: EtwEndpointTracker,
    pending_bytes: HashMap<u32, (u64, u64)>,
    processes: HashMap<u32, ProcessRecordState>,
}

pub struct ProcessTrafficMonitor {
    inner: Mutex<MonitorInner>,
    stop_requested: AtomicBool,
}

impl ProcessTrafficMonitor {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MonitorInner {
                started_at: Instant::now(),
                etw_active: false,
                etw_status: Some("Initializing per-process network capture...".to_string()),
                session_handle: 0,
                tracker: EtwEndpointTracker::default(),
                pending_bytes: HashMap::new(),
                processes: HashMap::new(),
            }),
            stop_requested: AtomicBool::new(false),
        }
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
        if let Some((pid, rx, tx)) =
            guard
                .tracker
                .process_record(event_id, keyword, header_pid, user_data)
        {
            let entry = guard.pending_bytes.entry(pid).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(rx);
            entry.1 = entry.1.saturating_add(tx);
        }
    }

    pub fn drain_pending_bytes(&self) -> HashMap<u32, (u64, u64)> {
        let Ok(mut guard) = self.inner.lock() else {
            return HashMap::new();
        };
        std::mem::take(&mut guard.pending_bytes)
    }

    pub fn record_tick(
        &self,
        now_ms: i64,
        pending: HashMap<u32, (u64, u64)>,
        live_procs: &HashMap<u32, String>,
        mut live_sockets: HashMap<u32, Vec<ProcessConnection>>,
    ) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };

        let cutoff_1h = now_ms - MAX_HISTORY_SECS * 1000;

        for (pid, proc_name) in live_procs {
            let has_sockets = live_sockets.contains_key(pid);
            let has_traffic = pending.contains_key(pid);
            if has_sockets || has_traffic || guard.processes.contains_key(pid) {
                let rec = guard
                    .processes
                    .entry(*pid)
                    .or_insert_with(|| ProcessRecordState {
                        pid: *pid,
                        name: proc_name.clone(),
                        exe_path: None,
                        exe_queried: false,
                        alive: true,
                        last_seen_ms: now_ms,
                        connections: Vec::new(),
                        history: VecDeque::new(),
                    });
                if rec.name != *proc_name {
                    rec.name = proc_name.clone();
                    rec.exe_queried = false;
                }
                rec.alive = true;
                rec.last_seen_ms = now_ms;
            }
        }

        // Collect PIDs that still need an exe path lookup before dropping lock?
        // Calling OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) takes ~microseconds once per PID.
        for rec in guard.processes.values_mut() {
            let is_live = live_procs.contains_key(&rec.pid);
            rec.alive = is_live;
            if is_live && !rec.exe_queried {
                rec.exe_path = query_process_exe_path(rec.pid);
                rec.exe_queried = true;
            }
            rec.connections = live_sockets.remove(&rec.pid).unwrap_or_default();
        }

        // Attribute any pending traffic for short-lived processes that already exited before the tick
        for (&pid, &(rx, tx)) in &pending {
            if (rx > 0 || tx > 0) && !guard.processes.contains_key(&pid) {
                let fallback_name = live_procs
                    .get(&pid)
                    .cloned()
                    .unwrap_or_else(|| format!("pid-{pid}"));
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
                        exe_queried: true,
                        alive,
                        last_seen_ms: now_ms,
                        connections: Vec::new(),
                        history: VecDeque::new(),
                    },
                );
            }
        }

        for rec in guard.processes.values_mut() {
            let (rx_bytes, tx_bytes) = pending.get(&rec.pid).copied().unwrap_or((0, 0));
            let has_sockets = !rec.connections.is_empty();
            let had_history = !rec.history.is_empty();

            if rx_bytes > 0 || tx_bytes > 0 || has_sockets || had_history {
                rec.history.push_back(ProcessStoredSample {
                    ts_ms: now_ms,
                    rx_bytes,
                    tx_bytes,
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

    pub fn snapshot(&self, window_secs: u64) -> ProcessTrafficSnapshot {
        let clamped_window = window_secs.clamp(60, 3600);
        let now_ms = Utc::now().timestamp_millis();
        self.snapshot_at(now_ms, clamped_window)
    }

    pub fn snapshot_at(&self, now_ms: i64, window_secs: u64) -> ProcessTrafficSnapshot {
        let clamped_window = window_secs.clamp(60, 3600);
        let cutoff_win = now_ms - (clamped_window as i64 * 1000);
        let cutoff_5m = now_ms - FIVE_MIN_MS;

        let Ok(guard) = self.inner.lock() else {
            return ProcessTrafficSnapshot {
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
                if s.ts_ms >= cutoff_5m {
                    sum_5m_rx = sum_5m_rx.saturating_add(s.rx_bytes);
                    sum_5m_tx = sum_5m_tx.saturating_add(s.tx_bytes);
                }
                if s.ts_ms >= cutoff_win {
                    sum_win_rx = sum_win_rx.saturating_add(s.rx_bytes);
                    sum_win_tx = sum_win_tx.saturating_add(s.tx_bytes);
                    peak_rx_bps = peak_rx_bps.max(s.rx_bytes);
                    peak_tx_bps = peak_tx_bps.max(s.tx_bytes);
                }
            }

            let total_5m_bytes = sum_5m_rx.saturating_add(sum_5m_tx);
            let window_total_bytes = sum_win_rx.saturating_add(sum_win_tx);
            let has_sockets = !rec.connections.is_empty();

            if !(rec.alive && has_sockets) && window_total_bytes == 0 && total_5m_bytes == 0 {
                continue;
            }

            let (current_rx_bps, current_tx_bps) = rec
                .history
                .back()
                .filter(|last| (now_ms - last.ts_ms) <= 2_500)
                .map(|last| (last.rx_bytes, last.tx_bytes))
                .unwrap_or((0, 0));

            total_rx_bps = total_rx_bps.saturating_add(current_rx_bps);
            total_tx_bps = total_tx_bps.saturating_add(current_tx_bps);
            total_5m_rx_bytes = total_5m_rx_bytes.saturating_add(sum_5m_rx);
            total_5m_tx_bytes = total_5m_tx_bytes.saturating_add(sum_5m_tx);

            let mut tcp_count = 0usize;
            let mut udp_count = 0usize;
            let mut established_count = 0usize;
            let mut listen_count = 0usize;
            for c in &rec.connections {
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

            let samples =
                build_sparkline_buckets(&rec.history, cutoff_win, now_ms, SPARKLINE_BUCKETS);

            let connections = rec
                .connections
                .iter()
                .take(MAX_CONNECTIONS_PER_PROC)
                .cloned()
                .collect();

            out_procs.push(ProcessTrafficInfo {
                pid: rec.pid,
                name: rec.name.clone(),
                exe_path: rec.exe_path.clone(),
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
                connections,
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

fn build_sparkline_buckets(
    history: &VecDeque<ProcessStoredSample>,
    cutoff_ms: i64,
    now_ms: i64,
    buckets: usize,
) -> Vec<ProcessTrafficSample> {
    let in_win: Vec<&ProcessStoredSample> =
        history.iter().filter(|s| s.ts_ms >= cutoff_ms).collect();
    if in_win.is_empty() || buckets == 0 {
        return Vec::new();
    }

    if in_win.len() <= buckets {
        return in_win
            .into_iter()
            .map(|s| ProcessTrafficSample {
                ts_ms: s.ts_ms,
                rx_bps: s.rx_bytes,
                tx_bps: s.tx_bytes,
            })
            .collect();
    }

    let span = (now_ms - cutoff_ms).max(1) as f64;
    let mut bucket_max_rx = vec![0u64; buckets];
    let mut bucket_max_tx = vec![0u64; buckets];
    let mut bucket_has_data = vec![false; buckets];

    for s in in_win {
        let ratio = ((s.ts_ms - cutoff_ms) as f64 / span).clamp(0.0, 0.999999);
        let idx = ((ratio * buckets as f64) as usize).min(buckets - 1);
        bucket_has_data[idx] = true;
        bucket_max_rx[idx] = bucket_max_rx[idx].max(s.rx_bytes);
        bucket_max_tx[idx] = bucket_max_tx[idx].max(s.tx_bytes);
    }

    let bucket_ms = span / buckets as f64;
    let mut out = Vec::with_capacity(buckets);
    let mut seen_any = false;
    for i in 0..buckets {
        if bucket_has_data[i] {
            seen_any = true;
        }
        if seen_any {
            let ts_ms = cutoff_ms + (((i as f64) + 1.0) * bucket_ms).round() as i64;
            out.push(ProcessTrafficSample {
                ts_ms,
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

pub fn query_process_exe_path(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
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
        None
    }
}

pub fn enumerate_processes() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    map.insert(0, "System Idle Process".to_string());
    map.insert(4, "System".to_string());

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
                    map.insert(entry.th32ProcessID, name);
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
) -> Result<Vec<u8>, u32> {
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
        let mut buf = vec![0u8; (size as usize).max(64)];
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
            if buf.len() >= size_of::<u32>() {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_fit = buf.len().saturating_sub(4) / size_of::<MIB_TCPROW_OWNER_PID>();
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
                        state,
                    });
                }
            }
        }

        // TCP IPv6
        if let Ok(buf) = fetch_ip_helper_table(true, AF_INET6 as u32) {
            if buf.len() >= size_of::<u32>() {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_fit = buf.len().saturating_sub(4) / size_of::<MIB_TCP6ROW_OWNER_PID>();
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
                        state,
                    });
                }
            }
        }

        // UDP IPv4
        if let Ok(buf) = fetch_ip_helper_table(false, AF_INET as u32) {
            if buf.len() >= size_of::<u32>() {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_fit = buf.len().saturating_sub(4) / size_of::<MIB_UDPROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_fit));
                for r in rows {
                    map.entry(r.dwOwningPid).or_default().push(ProcessConnection {
                        protocol: "UDP".to_string(),
                        local_addr: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).to_string(),
                        local_port: u16::from_be(r.dwLocalPort as u16),
                        remote_addr: None,
                        remote_port: None,
                        state: "BOUND".to_string(),
                    });
                }
            }
        }

        // UDP IPv6
        if let Ok(buf) = fetch_ip_helper_table(false, AF_INET6 as u32) {
            if buf.len() >= size_of::<u32>() {
                let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_fit = buf.len().saturating_sub(4) / size_of::<MIB_UDP6ROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_fit));
                for r in rows {
                    map.entry(r.dwOwningPid).or_default().push(ProcessConnection {
                        protocol: "UDP".to_string(),
                        local_addr: Ipv6Addr::from(r.ucLocalAddr).to_string(),
                        local_port: u16::from_be(r.dwLocalPort as u16),
                        remote_addr: None,
                        remote_port: None,
                        state: "BOUND".to_string(),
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
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            if sampler_monitor.stop_requested.load(Ordering::Relaxed) {
                break;
            }
            let pending = sampler_monitor.drain_pending_bytes();
            if let Ok((live_procs, live_sockets)) = tokio::task::spawn_blocking(|| {
                let procs = enumerate_processes();
                let sockets = enumerate_active_sockets();
                (procs, sockets)
            })
            .await
            {
                let now_ms = Utc::now().timestamp_millis();
                sampler_monitor.record_tick(now_ms, pending, &live_procs, live_sockets);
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

    #[test]
    fn afd_parser_counts_only_non_buffered_exit_and_maps_eprocess_pid() {
        let mut tracker = EtwEndpointTracker::default();
        let eproc = 0xFFFF_9081_36A6_40C0u64;
        let endp = 0xFFFF_908F_C83E_B050u64;

        // Enter TX (1003) on PID 4242 establishes eprocess/endpoint -> 4242, emits no bytes
        let enter_tx = build_afd_user_data(0, 1, eproc, endp, 1200, 0);
        assert_eq!(
            tracker.process_record(1003, 0x16, 4242, &enter_tx),
            None
        );

        // Exit TX (1003) on worker thread (header_pid = 0) attributes 1200 TX bytes to 4242
        let exit_tx = build_afd_user_data(1, 2, eproc, endp, 1200, 0);
        assert_eq!(
            tracker.process_record(1003, 0x16, 0, &exit_tx),
            Some((4242, 0, 1200))
        );

        // Duplicate buffered event (keyword 0x26 = AFD_KW_BUFFERED | FASTPATH/WINSOCK) is ignored
        assert_eq!(tracker.process_record(1003, 0x26, 4242, &exit_tx), None);

        // Non-zero status event is ignored
        let err_rx = build_afd_user_data(1, 3, eproc, endp, 512, 0xC000_020C);
        assert_eq!(tracker.process_record(1004, 0x16, 4242, &err_rx), None);

        // Successful RX completion (1012 AfdReceiveMessage) attributes RX bytes to 4242
        let exit_rx = build_afd_user_data(1, 4, eproc, endp, 4096, 0);
        assert_eq!(
            tracker.process_record(1012, 0x16, 0, &exit_rx),
            Some((4242, 4096, 0))
        );
    }

    #[test]
    fn aggregates_5m_totals_sorts_top_consumers_and_downsamples() {
        let monitor = ProcessTrafficMonitor::new();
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
                pending.insert(202, (50_000, 50_000));
            }
            // alpha.exe had steady traffic in the last 5 minutes
            if sec < 300 {
                pending.insert(101, (2_000, 1_000));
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
                        state: "LISTEN".to_string(),
                    }],
                );
            }
            monitor.record_tick(ts, pending, &live_procs, sockets);
        }

        let snap_15m = monitor.snapshot_at(now_ms, 900);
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
    fn enumerates_live_windows_processes_and_sockets() {
        let procs = enumerate_processes();
        assert!(!procs.is_empty(), "expected live Windows processes");
        let my_pid = std::process::id();
        assert!(procs.contains_key(&my_pid), "expected current test PID in snapshot");
        let _sockets = enumerate_active_sockets();
    }
}
