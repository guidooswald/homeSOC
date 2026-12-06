use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use windows_sys::Win32::Foundation::{FILETIME, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, MIB_IF_TABLE2,
};
use windows_sys::Win32::System::Threading::GetSystemTimes;

use crate::models::{CpuSample, TrafficSample, TrafficSnapshot};

const MAX_HISTORY_SAMPLES: usize = 3600; // 1 hour at 1 Hz
const MAX_CHART_POINTS: usize = 300;

#[derive(Debug, Clone)]
pub struct InterfaceCounter {
    pub alias: String,
    pub in_octets: u64,
    pub out_octets: u64,
    pub in_packets: u64,
    pub out_packets: u64,
    pub link_speed_bps: u64,
    pub is_hardware: bool,
}

#[derive(Debug, Clone)]
struct StoredSample {
    sample: TrafficSample,
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Debug, Clone)]
struct PrevCounter {
    ts_ms: i64,
    in_octets: u64,
    out_octets: u64,
    in_packets: u64,
    out_packets: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CpuTimes {
    pub idle: u64,
    pub kernel: u64,
    pub user: u64,
}

#[derive(Default)]
struct TrafficState {
    prev: HashMap<String, PrevCounter>,
    history: HashMap<String, VecDeque<StoredSample>>,
    link_speeds: HashMap<String, u64>,
    prev_cpu: Option<CpuTimes>,
    cpu_history: VecDeque<CpuSample>,
}

pub struct TrafficMonitor {
    state: Mutex<TrafficState>,
    cpu_cores: u32,
}

fn decode_utf16_z(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

pub fn read_interface_counters() -> Result<Vec<InterfaceCounter>, String> {
    let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    let status = unsafe { GetIfTable2(&mut table_ptr) };
    if status != NO_ERROR || table_ptr.is_null() {
        return Err(format!("GetIfTable2 failed with Windows error {status}"));
    }

    let mut out = Vec::new();
    unsafe {
        let table = &*table_ptr;
        let rows = std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);
        for row in rows {
            // IfOperStatusUp == 1, IF_TYPE_SOFTWARE_LOOPBACK == 24
            if row.OperStatus != 1 || row.Type == 24 {
                continue;
            }
            // Bit 1 (0x02) in InterfaceAndOperStatusFlags is FilterInterface
            if (row.InterfaceAndOperStatusFlags._bitfield & 0x02) != 0 {
                continue;
            }
            let alias = decode_utf16_z(&row.Alias);
            if alias.is_empty() {
                continue;
            }
            let is_hardware = (row.InterfaceAndOperStatusFlags._bitfield & 0x01) != 0;
            let link_speed_bps = row.ReceiveLinkSpeed.max(row.TransmitLinkSpeed);
            out.push(InterfaceCounter {
                alias,
                in_octets: row.InOctets,
                out_octets: row.OutOctets,
                in_packets: row.InUcastPkts.saturating_add(row.InNUcastPkts),
                out_packets: row.OutUcastPkts.saturating_add(row.OutNUcastPkts),
                link_speed_bps,
                is_hardware,
            });
        }
        FreeMibTable(table_ptr as *const core::ffi::c_void);
    }
    Ok(out)
}

impl TrafficMonitor {
    pub fn new() -> Self {
        let cpu_cores = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1);
        Self {
            state: Mutex::new(TrafficState::default()),
            cpu_cores,
        }
    }

    pub fn record_counters(&self, now_ms: i64, counters: &[InterfaceCounter]) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };

        let mut all_rx_bytes = 0u64;
        let mut all_tx_bytes = 0u64;
        let mut all_rx_pkts = 0u64;
        let mut all_tx_pkts = 0u64;
        let mut all_max_dt = 0.0f64;
        let mut all_has_prev = false;
        let mut all_link_speed = 0u64;

        let has_hw = counters.iter().any(|c| c.is_hardware);

        for c in counters {
            if c.link_speed_bps > 0 && c.link_speed_bps != u64::MAX {
                guard.link_speeds.insert(c.alias.clone(), c.link_speed_bps);
            }

            if let Some(prev) = guard.prev.get(&c.alias).cloned() {
                let dt_ms = (now_ms - prev.ts_ms).max(100);
                let dt = dt_ms as f64 / 1000.0;
                let rx_bytes = c.in_octets.saturating_sub(prev.in_octets);
                let tx_bytes = c.out_octets.saturating_sub(prev.out_octets);
                let rx_pkts = c.in_packets.saturating_sub(prev.in_packets);
                let tx_pkts = c.out_packets.saturating_sub(prev.out_packets);

                let rx_bps = ((rx_bytes as f64) / dt).round() as u64;
                let tx_bps = ((tx_bytes as f64) / dt).round() as u64;
                let rx_pps = ((rx_pkts as f64) / dt).round() as u64;
                let tx_pps = ((tx_pkts as f64) / dt).round() as u64;

                let queue = guard.history.entry(c.alias.clone()).or_default();
                queue.push_back(StoredSample {
                    sample: TrafficSample {
                        ts_ms: now_ms,
                        rx_bps,
                        tx_bps,
                        rx_pps,
                        tx_pps,
                    },
                    rx_bytes,
                    tx_bytes,
                });
                while queue.len() > MAX_HISTORY_SAMPLES {
                    queue.pop_front();
                }

                if !has_hw || c.is_hardware {
                    all_has_prev = true;
                    all_rx_bytes = all_rx_bytes.saturating_add(rx_bytes);
                    all_tx_bytes = all_tx_bytes.saturating_add(tx_bytes);
                    all_rx_pkts = all_rx_pkts.saturating_add(rx_pkts);
                    all_tx_pkts = all_tx_pkts.saturating_add(tx_pkts);
                    if dt > all_max_dt {
                        all_max_dt = dt;
                    }
                    if c.link_speed_bps != u64::MAX {
                        all_link_speed = all_link_speed.max(c.link_speed_bps);
                    }
                }
            }

            guard.prev.insert(
                c.alias.clone(),
                PrevCounter {
                    ts_ms: now_ms,
                    in_octets: c.in_octets,
                    out_octets: c.out_octets,
                    in_packets: c.in_packets,
                    out_packets: c.out_packets,
                },
            );
        }

        if all_has_prev && all_max_dt > 0.0 {
            if all_link_speed > 0 {
                guard
                    .link_speeds
                    .insert("ALL".to_string(), all_link_speed);
            }
            let queue = guard.history.entry("ALL".to_string()).or_default();
            queue.push_back(StoredSample {
                sample: TrafficSample {
                    ts_ms: now_ms,
                    rx_bps: ((all_rx_bytes as f64) / all_max_dt).round() as u64,
                    tx_bps: ((all_tx_bytes as f64) / all_max_dt).round() as u64,
                    rx_pps: ((all_rx_pkts as f64) / all_max_dt).round() as u64,
                    tx_pps: ((all_tx_pkts as f64) / all_max_dt).round() as u64,
                },
                rx_bytes: all_rx_bytes,
                tx_bytes: all_tx_bytes,
            });
            while queue.len() > MAX_HISTORY_SAMPLES {
                queue.pop_front();
            }
        }
    }

    pub fn record_cpu_times(&self, now_ms: i64, times: CpuTimes) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };

        let Some(prev) = guard.prev_cpu else {
            guard.prev_cpu = Some(times);
            return;
        };
        guard.prev_cpu = Some(times);

        // Windows GetSystemTimes reports lpKernelTime inclusive of lpIdleTime.
        let d_idle = times.idle.saturating_sub(prev.idle);
        let d_kernel = times.kernel.saturating_sub(prev.kernel);
        let d_user = times.user.saturating_sub(prev.user);
        let total = d_kernel.saturating_add(d_user);
        if total == 0 {
            return;
        }

        let kernel_busy = d_kernel.saturating_sub(d_idle);
        let busy = d_user.saturating_add(kernel_busy);

        let to_pct = |num: u64| -> f32 {
            let raw = (num as f64 / total as f64) * 100.0;
            ((raw.clamp(0.0, 100.0) * 10.0).round() / 10.0) as f32
        };

        let sample = CpuSample {
            ts_ms: now_ms,
            total_pct: to_pct(busy),
            user_pct: to_pct(d_user),
            kernel_pct: to_pct(kernel_busy),
        };
        guard.cpu_history.push_back(sample);
        while guard.cpu_history.len() > MAX_HISTORY_SAMPLES {
            guard.cpu_history.pop_front();
        }
    }

    pub fn snapshot(&self, interface_name: Option<&str>, window_secs: u64) -> TrafficSnapshot {
        let clamped_window = window_secs.clamp(60, 3600);
        let requested = interface_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ALL");

        let Ok(guard) = self.state.lock() else {
            return empty_snapshot(requested, clamped_window, self.cpu_cores, CpuSummary::default());
        };

        let resolved_key = if requested.eq_ignore_ascii_case("ALL") {
            "ALL".to_string()
        } else if guard.history.contains_key(requested) {
            requested.to_string()
        } else {
            guard
                .history
                .keys()
                .find(|k| k.eq_ignore_ascii_case(requested))
                .cloned()
                .unwrap_or_else(|| requested.to_string())
        };

        let now_ms = Utc::now().timestamp_millis();
        let cutoff_ms = now_ms - (clamped_window as i64 * 1000);
        let cpu = collect_cpu_summary(&guard.cpu_history, cutoff_ms);

        let link_speed_bps = guard.link_speeds.get(&resolved_key).copied();
        let Some(queue) = guard.history.get(&resolved_key) else {
            return TrafficSnapshot {
                link_speed_bps,
                ..empty_snapshot(&resolved_key, clamped_window, self.cpu_cores, cpu)
            };
        };

        let windowed: Vec<&StoredSample> = queue
            .iter()
            .filter(|s| s.sample.ts_ms >= cutoff_ms)
            .collect();

        if windowed.is_empty() {
            return TrafficSnapshot {
                link_speed_bps,
                ..empty_snapshot(&resolved_key, clamped_window, self.cpu_cores, cpu)
            };
        }

        let last = &windowed.last().expect("non-empty").sample;
        let mut peak_rx_bps = 0u64;
        let mut peak_tx_bps = 0u64;
        let mut total_rx_bytes = 0u64;
        let mut total_tx_bytes = 0u64;

        for item in &windowed {
            peak_rx_bps = peak_rx_bps.max(item.sample.rx_bps);
            peak_tx_bps = peak_tx_bps.max(item.sample.tx_bps);
            total_rx_bytes = total_rx_bytes.saturating_add(item.rx_bytes);
            total_tx_bytes = total_tx_bytes.saturating_add(item.tx_bytes);
        }

        let samples = downsample_max(&windowed, MAX_CHART_POINTS);

        TrafficSnapshot {
            interface_name: resolved_key,
            window_secs: clamped_window,
            current_rx_bps: last.rx_bps,
            current_tx_bps: last.tx_bps,
            current_rx_pps: last.rx_pps,
            current_tx_pps: last.tx_pps,
            peak_rx_bps,
            peak_tx_bps,
            total_rx_bytes,
            total_tx_bytes,
            link_speed_bps,
            samples,
            current_cpu_pct: cpu.current_cpu_pct,
            current_user_pct: cpu.current_user_pct,
            current_kernel_pct: cpu.current_kernel_pct,
            peak_cpu_pct: cpu.peak_cpu_pct,
            avg_cpu_pct: cpu.avg_cpu_pct,
            cpu_cores: self.cpu_cores,
            cpu_samples: cpu.cpu_samples,
        }
    }
}

impl Default for TrafficMonitor {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
struct CpuSummary {
    current_cpu_pct: f32,
    current_user_pct: f32,
    current_kernel_pct: f32,
    peak_cpu_pct: f32,
    avg_cpu_pct: f32,
    cpu_samples: Vec<CpuSample>,
}

fn collect_cpu_summary(history: &VecDeque<CpuSample>, cutoff_ms: i64) -> CpuSummary {
    let windowed: Vec<CpuSample> = history
        .iter()
        .filter(|s| s.ts_ms >= cutoff_ms)
        .cloned()
        .collect();
    if windowed.is_empty() {
        return CpuSummary::default();
    }

    let last = windowed.last().cloned().expect("non-empty windowed slice");
    let peak_cpu_pct = windowed
        .iter()
        .map(|s| s.total_pct)
        .fold(0.0_f32, f32::max);
    let sum_pct: f64 = windowed.iter().map(|s| s.total_pct as f64).sum();
    let avg_cpu_pct = ((sum_pct / windowed.len() as f64) * 10.0).round() as f32 / 10.0;
    let cpu_samples = downsample_cpu_max(windowed, MAX_CHART_POINTS);

    CpuSummary {
        current_cpu_pct: last.total_pct,
        current_user_pct: last.user_pct,
        current_kernel_pct: last.kernel_pct,
        peak_cpu_pct,
        avg_cpu_pct,
        cpu_samples,
    }
}

fn empty_snapshot(name: &str, window_secs: u64, cpu_cores: u32, cpu: CpuSummary) -> TrafficSnapshot {
    TrafficSnapshot {
        interface_name: name.to_string(),
        window_secs,
        current_rx_bps: 0,
        current_tx_bps: 0,
        current_rx_pps: 0,
        current_tx_pps: 0,
        peak_rx_bps: 0,
        peak_tx_bps: 0,
        total_rx_bytes: 0,
        total_tx_bytes: 0,
        link_speed_bps: None,
        samples: Vec::new(),
        current_cpu_pct: cpu.current_cpu_pct,
        current_user_pct: cpu.current_user_pct,
        current_kernel_pct: cpu.current_kernel_pct,
        peak_cpu_pct: cpu.peak_cpu_pct,
        avg_cpu_pct: cpu.avg_cpu_pct,
        cpu_cores,
        cpu_samples: cpu.cpu_samples,
    }
}

fn downsample_max(items: &[&StoredSample], max_points: usize) -> Vec<TrafficSample> {
    if items.len() <= max_points || max_points == 0 {
        return items.iter().map(|i| i.sample.clone()).collect();
    }
    let mut out = Vec::with_capacity(max_points);
    for bucket_idx in 0..max_points {
        let start = (bucket_idx * items.len()) / max_points;
        let end = (((bucket_idx + 1) * items.len()) / max_points).max(start + 1);
        let slice = &items[start..end.min(items.len())];
        let mut rx_bps = 0u64;
        let mut tx_bps = 0u64;
        let mut rx_pps = 0u64;
        let mut tx_pps = 0u64;
        for s in slice {
            rx_bps = rx_bps.max(s.sample.rx_bps);
            tx_bps = tx_bps.max(s.sample.tx_bps);
            rx_pps = rx_pps.max(s.sample.rx_pps);
            tx_pps = tx_pps.max(s.sample.tx_pps);
        }
        let ts_ms = slice[slice.len() - 1].sample.ts_ms;
        out.push(TrafficSample {
            ts_ms,
            rx_bps,
            tx_bps,
            rx_pps,
            tx_pps,
        });
    }
    out
}

fn downsample_cpu_max(samples: Vec<CpuSample>, max_points: usize) -> Vec<CpuSample> {
    if samples.len() <= max_points || max_points == 0 {
        return samples;
    }

    let n = samples.len();
    let mut out = Vec::with_capacity(max_points);
    for bucket in 0..max_points {
        let start = (bucket * n) / max_points;
        let end = (((bucket + 1) * n) / max_points).max(start + 1).min(n);
        let slice = &samples[start..end];
        let peak = slice
            .iter()
            .max_by(|a, b| a.total_pct.total_cmp(&b.total_pct))
            .expect("non-empty bucket");
        let ts_ms = slice[slice.len() - 1].ts_ms;
        out.push(CpuSample {
            ts_ms,
            total_pct: peak.total_pct,
            user_pct: peak.user_pct,
            kernel_pct: peak.kernel_pct,
        });
    }
    out
}

#[inline]
fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

pub fn read_system_cpu_times() -> Result<CpuTimes, String> {
    let mut idle = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut kernel = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut user = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
    if ok == 0 {
        return Err("GetSystemTimes failed".to_string());
    }
    Ok(CpuTimes {
        idle: filetime_to_u64(idle),
        kernel: filetime_to_u64(kernel),
        user: filetime_to_u64(user),
    })
}

pub fn start_background_sampler(monitor: Arc<TrafficMonitor>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            let mon = monitor.clone();
            if let Ok((counters_res, cpu_res)) = tokio::task::spawn_blocking(|| {
                (read_interface_counters(), read_system_cpu_times())
            })
            .await
            {
                let now_ms = Utc::now().timestamp_millis();
                if let Ok(counters) = counters_res {
                    mon.record_counters(now_ms, &counters);
                }
                if let Ok(cpu_times) = cpu_res {
                    mon.record_cpu_times(now_ms, cpu_times);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_window_slicing_peaks_totals_and_downsampling() {
        let monitor = TrafficMonitor::new();
        let now_ms = Utc::now().timestamp_millis();
        let start_ms = now_ms - 700_000;

        for i in 0..=700 {
            let t = start_ms + (i * 1000);
            let counters = vec![InterfaceCounter {
                alias: "Ethernet 2".to_string(),
                in_octets: (i as u64) * 1000,
                out_octets: (i as u64) * 500,
                in_packets: (i as u64) * 10,
                out_packets: (i as u64) * 5,
                link_speed_bps: 2_500_000_000,
                is_hardware: true,
            }];
            monitor.record_counters(t, &counters);
        }

        // 5m window (300s) should have ~300 samples and exact totals
        let snap_5m = monitor.snapshot(Some("Ethernet 2"), 300);
        assert_eq!(snap_5m.window_secs, 300);
        assert_eq!(snap_5m.interface_name, "Ethernet 2");
        assert_eq!(snap_5m.current_rx_bps, 1000);
        assert_eq!(snap_5m.current_tx_bps, 500);
        assert_eq!(snap_5m.peak_rx_bps, 1000);
        assert_eq!(snap_5m.peak_tx_bps, 500);
        assert!(snap_5m.samples.len() <= MAX_CHART_POINTS);
        assert!(snap_5m.total_rx_bytes >= 299_000);

        // 15m window (900s) has 700 samples -> downsampled to <= 300
        let snap_15m = monitor.snapshot(Some("ALL"), 900);
        assert_eq!(snap_15m.interface_name, "ALL");
        assert_eq!(snap_15m.samples.len(), MAX_CHART_POINTS);
    }

    #[test]
    fn reads_live_windows_if_table2_counters() {
        let counters = read_interface_counters().expect("GetIfTable2 succeeds");
        assert!(
            !counters.is_empty(),
            "expected at least one active non-loopback interface"
        );
    }

    #[test]
    fn computes_cpu_utilization_from_system_times_deltas() {
        let mon = TrafficMonitor::new();
        let t0 = Utc::now().timestamp_millis() - 2_000;

        // First call establishes baseline only.
        mon.record_cpu_times(
            t0,
            CpuTimes {
                idle: 1_000,
                kernel: 1_500, // kernel includes 1000 idle -> 500 kernel busy
                user: 500,
            },
        );
        // Delta: +700 idle, +800 kernel (so 100 kernel busy), +200 user => total 1000, busy 300 (30.0%)
        mon.record_cpu_times(
            t0 + 1_000,
            CpuTimes {
                idle: 1_700,
                kernel: 2_300,
                user: 700,
            },
        );

        let snap = mon.snapshot(None, 300);
        assert_eq!(snap.cpu_samples.len(), 1);
        assert!((snap.current_cpu_pct - 30.0).abs() < 0.05);
        assert!((snap.current_user_pct - 20.0).abs() < 0.05);
        assert!((snap.current_kernel_pct - 10.0).abs() < 0.05);
        assert!((snap.peak_cpu_pct - 30.0).abs() < 0.05);
        assert!(snap.cpu_cores >= 1);
    }

    #[test]
    fn reads_live_windows_system_cpu_times() {
        let times = read_system_cpu_times().expect("GetSystemTimes should succeed on Windows");
        assert!(times.kernel >= times.idle);
    }
}
