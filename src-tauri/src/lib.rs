pub mod baseline;
pub mod browser;
pub mod dhcp_sniffer;
pub mod investigator;
pub mod models;
pub mod port_intel;
pub mod process_security;
pub mod process_traffic;
pub mod scanner;
pub mod store;
pub mod traffic;
pub mod watchdog;
pub mod wifi;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::Utc;
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::Mutex;

use crate::browser::{detect_installed_browsers, open_url_in_browser as launch_browser_url};
use crate::dhcp_sniffer::{start_dhcp_listener, DhcpMonitor};
use crate::models::{
    BaselineInfo, BaselineSaveResult, DeepInvestigationRequest, DeepInvestigationResult,
    DeleteUpnpMappingRequest, DeviceMetaUpdate, DhcpProbeResult, DnsVerifyResult,
    ImportInventoryResult, InstalledBrowser, InventoryInfo, NetworkInterface,
    ProcessHashCheckResult, ProcessTrafficSnapshot, ScanRequest, ScanResult, StoredDeviceRecord,
    ThreatIntelKeyStatus, ThreatIntelKeysUpdate, TrafficSnapshot, WatchdogSnapshot,
    WifiScanSnapshot,
};
use crate::process_security::ProcessSecurityEngine;
use crate::process_traffic::{
    start_process_traffic_monitor, ProcessTrafficGuard, ProcessTrafficMonitor, TrafficFilterMode,
};
use crate::store::InventoryStore;
use crate::traffic::{start_background_sampler, TrafficMonitor};
use crate::watchdog::{start_watchdog_monitor, WatchdogEngine};

pub struct AppState {
    pub active_cancel: Mutex<Option<Arc<AtomicBool>>>,
    pub store_lock: Mutex<()>,
    pub data_dir: PathBuf,
    pub traffic: Arc<TrafficMonitor>,
    pub process_traffic: Arc<ProcessTrafficMonitor>,
    pub process_security: Arc<ProcessSecurityEngine>,
    pub dhcp_monitor: Arc<DhcpMonitor>,
    pub watchdog: Arc<WatchdogEngine>,
    pub _process_traffic_guard: ProcessTrafficGuard,
}

#[tauri::command]
async fn list_interfaces() -> Result<Vec<NetworkInterface>, String> {
    tokio::task::spawn_blocking(scanner::interfaces::list_network_interfaces)
        .await
        .map_err(|e| format!("Failed to join interface enumeration task: {e}"))?
}

#[tauri::command]
async fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    request: ScanRequest,
) -> Result<ScanResult, String> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    {
        let mut active = state.active_cancel.lock().await;
        if let Some(prev) = active.take() {
            prev.store(true, Ordering::Relaxed);
        }
        *active = Some(cancel_flag.clone());
    }

    let _guard = state.store_lock.lock().await;
    let mut store = InventoryStore::load_from_dir(&state.data_dir)?;
    let prev_scan = InventoryStore::load_last_scan(&state.data_dir, &store).ok().flatten();

    let app_handle = app.clone();
    let mut result = scanner::run_network_scan(
        request,
        cancel_flag.clone(),
        &mut store,
        Some(state.dhcp_monitor.clone()),
        move |prog| {
            let _ = app_handle.emit("scan-progress", &prog);
        },
    )
    .await;

    let mut active = state.active_cancel.lock().await;
    if active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &cancel_flag)) {
        *active = None;
    }

    if let Ok(ref mut res) = result {
        baseline::evaluate_scan_drift_from_dir(&state.data_dir, res, prev_scan.as_ref());
        let _ = InventoryStore::save_last_scan(&state.data_dir, res);
        state.watchdog.invalidate_host_cache();
    }

    result
}

#[tauri::command]
async fn cancel_scan(state: State<'_, AppState>) -> Result<(), String> {
    let active = state.active_cancel.lock().await;
    if let Some(flag) = active.as_ref() {
        flag.store(true, Ordering::Relaxed);
    }
    Ok(())
}

#[tauri::command]
async fn update_device_meta(
    state: State<'_, AppState>,
    update: DeviceMetaUpdate,
) -> Result<(), String> {
    let _guard = state.store_lock.lock().await;
    let mut store = InventoryStore::load_from_dir(&state.data_dir)?;
    let now = Utc::now().to_rfc3339();
    let res = store.update_meta(&update, &now);
    if res.is_ok() {
        state.watchdog.invalidate_host_cache();
    }
    res
}

#[tauri::command]
async fn get_saved_inventory(state: State<'_, AppState>) -> Result<Vec<StoredDeviceRecord>, String> {
    let _guard = state.store_lock.lock().await;
    let store = InventoryStore::load_from_dir(&state.data_dir)?;
    Ok(store.all_records())
}

#[tauri::command]
async fn get_inventory_info(state: State<'_, AppState>) -> Result<InventoryInfo, String> {
    let _guard = state.store_lock.lock().await;
    let store = InventoryStore::load_from_dir(&state.data_dir)?;
    Ok(InventoryInfo {
        path: store.file_path().display().to_string(),
        record_count: store.len(),
    })
}

#[tauri::command]
async fn get_last_scan(state: State<'_, AppState>) -> Result<Option<ScanResult>, String> {
    let _guard = state.store_lock.lock().await;
    let store = InventoryStore::load_from_dir(&state.data_dir)?;
    InventoryStore::load_last_scan(&state.data_dir, &store)
}

#[tauri::command]
async fn get_baseline_info(state: State<'_, AppState>) -> Result<Option<BaselineInfo>, String> {
    let _guard = state.store_lock.lock().await;
    baseline::get_baseline_info(&state.data_dir)
}

#[tauri::command]
async fn save_baseline(
    state: State<'_, AppState>,
    scan: Option<ScanResult>,
) -> Result<BaselineSaveResult, String> {
    let _guard = state.store_lock.lock().await;
    let store = InventoryStore::load_from_dir(&state.data_dir)?;
    let watchdog_snap = state.watchdog.current_baseline_snapshot();
    let target_scan = match scan {
        Some(s) => Some(s),
        None => InventoryStore::load_last_scan(&state.data_dir, &store)?,
    };
    let res = if let Some(mut updated_scan) = target_scan {
        let net_base =
            baseline::baseline_from_scan_with_watchdog(&updated_scan, Some(watchdog_snap));
        let info = baseline::save_baseline(&state.data_dir, &net_base)?;
        baseline::evaluate_scan_drift_from_dir(&state.data_dir, &mut updated_scan, None);
        let _ = InventoryStore::save_last_scan(&state.data_dir, &updated_scan);
        BaselineSaveResult {
            info,
            scan: Some(updated_scan),
        }
    } else {
        let info = baseline::save_watchdog_baseline_only(&state.data_dir, watchdog_snap, "LAN")?;
        BaselineSaveResult { info, scan: None }
    };
    state.watchdog.sync_baseline_from_disk();
    Ok(res)
}

#[tauri::command]
async fn clear_baseline(state: State<'_, AppState>) -> Result<bool, String> {
    let _guard = state.store_lock.lock().await;
    let cleared = baseline::clear_baseline(&state.data_dir)?;
    state.watchdog.sync_baseline_from_disk();
    Ok(cleared)
}

#[tauri::command]
async fn get_watchdog_snapshot(state: State<'_, AppState>) -> Result<WatchdogSnapshot, String> {
    Ok(state.watchdog.snapshot())
}

#[tauri::command]
async fn refresh_watchdog(
    state: State<'_, AppState>,
    include_upnp: Option<bool>,
) -> Result<WatchdogSnapshot, String> {
    let snap = state.watchdog.trigger_fast_check().await;
    if include_upnp.unwrap_or(false) {
        return Ok(state.watchdog.trigger_upnp_refresh().await);
    }
    Ok(snap)
}

#[tauri::command]
async fn verify_watchdog_dns(state: State<'_, AppState>) -> Result<DnsVerifyResult, String> {
    state.watchdog.verify_dns_online().await
}

#[tauri::command]
async fn probe_watchdog_dhcp(state: State<'_, AppState>) -> Result<DhcpProbeResult, String> {
    Ok(state.watchdog.probe_dhcp_online().await)
}

#[tauri::command]
async fn delete_upnp_mapping(
    state: State<'_, AppState>,
    request: DeleteUpnpMappingRequest,
) -> Result<WatchdogSnapshot, String> {
    state.watchdog.delete_upnp_mapping(request).await
}

#[tauri::command]
async fn ack_watchdog_alert(
    state: State<'_, AppState>,
    id: String,
) -> Result<WatchdogSnapshot, String> {
    Ok(state.watchdog.ack_alert(&id))
}

#[tauri::command]
async fn ignore_watchdog_alert(
    state: State<'_, AppState>,
    id: String,
) -> Result<WatchdogSnapshot, String> {
    Ok(state.watchdog.ignore_alert(&id))
}

#[tauri::command]
async fn remove_watchdog_ignore(
    state: State<'_, AppState>,
    fingerprint: String,
) -> Result<WatchdogSnapshot, String> {
    Ok(state.watchdog.remove_ignore_rule(&fingerprint))
}

#[tauri::command]
async fn clear_watchdog_alerts(state: State<'_, AppState>) -> Result<WatchdogSnapshot, String> {
    Ok(state.watchdog.clear_acknowledged_alerts())
}

pub const MICROSOFT_STORE_REVIEW_URI: &str = "ms-windows-store://review/?ProductId=9NFLDWLSMKF4";
pub const MICROSOFT_STORE_WEB_URL: &str = "https://apps.microsoft.com/detail/9NFLDWLSMKF4";

pub fn open_microsoft_store_review_native() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let op: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
        let store_uri: Vec<u16> = MICROSOFT_STORE_REVIEW_URI
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                store_uri.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if (rc as isize) > 32 {
            return Ok(());
        }

        let web_url: Vec<u16> = MICROSOFT_STORE_WEB_URL
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let rc_web = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                web_url.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if (rc_web as isize) > 32 {
            Ok(())
        } else {
            Err("Could not open Microsoft Store review page".to_string())
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Microsoft Store review URI is only supported on Windows".to_string())
    }
}

#[tauri::command]
async fn open_microsoft_store_review() -> Result<(), String> {
    tokio::task::spawn_blocking(open_microsoft_store_review_native)
        .await
        .map_err(|e| format!("Failed to launch Store review: {e}"))?
}

#[tauri::command]
async fn set_watchdog_settings(
    state: State<'_, AppState>,
    toast_enabled: bool,
) -> Result<WatchdogSnapshot, String> {
    Ok(state.watchdog.set_toast_enabled(toast_enabled))
}

#[tauri::command]
async fn import_inventory(
    state: State<'_, AppState>,
    payload: serde_json::Value,
) -> Result<ImportInventoryResult, String> {
    let _guard = state.store_lock.lock().await;
    let mut store = InventoryStore::load_from_dir(&state.data_dir)?;
    store.import_from_value(&payload)
}

#[tauri::command]
async fn get_traffic_history(
    state: State<'_, AppState>,
    interface_name: Option<String>,
    window_secs: u64,
) -> Result<TrafficSnapshot, String> {
    Ok(state
        .traffic
        .snapshot(interface_name.as_deref(), window_secs))
}

#[tauri::command]
async fn get_process_traffic(
    state: State<'_, AppState>,
    window_secs: u64,
    traffic_filter: Option<String>,
    exclude_local: Option<bool>,
) -> Result<ProcessTrafficSnapshot, String> {
    let mode = TrafficFilterMode::from_str_opt(traffic_filter.as_deref(), exclude_local);
    Ok(state.process_traffic.snapshot(window_secs, mode))
}

#[tauri::command]
async fn check_process_hash(
    state: State<'_, AppState>,
    pid: u32,
    force_refresh: Option<bool>,
) -> Result<ProcessHashCheckResult, String> {
    let (name, exe_opt, parent_pid, parent_name, has_external) = state
        .process_traffic
        .resolve_process_for_security(pid)
        .ok_or_else(|| format!("Process PID {pid} is not currently tracked"))?;
    let exe_path = exe_opt.ok_or_else(|| {
        format!("Executable path unavailable for '{name}' (PID {pid}) — protected/kernel image cannot be hashed.")
    })?;
    state
        .process_security
        .check_process_hash(
            pid,
            name,
            exe_path,
            parent_pid,
            parent_name,
            has_external,
            force_refresh.unwrap_or(false),
        )
        .await
}

#[tauri::command]
async fn get_process_hash_cache(
    state: State<'_, AppState>,
    pid: u32,
) -> Result<Option<ProcessHashCheckResult>, String> {
    let exe_opt = state
        .process_traffic
        .resolve_process_for_security(pid)
        .and_then(|(_, exe, _, _, _)| exe);
    Ok(state
        .process_security
        .get_cached_hash_check(pid, exe_opt.as_deref()))
}

#[tauri::command]
async fn get_threat_intel_key_status(
    state: State<'_, AppState>,
) -> Result<ThreatIntelKeyStatus, String> {
    Ok(state.process_security.get_key_status())
}

#[tauri::command]
async fn save_threat_intel_keys(
    state: State<'_, AppState>,
    update: ThreatIntelKeysUpdate,
) -> Result<ThreatIntelKeyStatus, String> {
    state.process_security.save_keys(update)
}

#[tauri::command]
async fn start_deep_investigation(
    app: AppHandle,
    state: State<'_, AppState>,
    request: DeepInvestigationRequest,
) -> Result<DeepInvestigationResult, String> {
    let cancel = investigator::register_investigation_cancel(&request.device_id);
    investigator::run_deep_investigation(
        request,
        cancel,
        Some(state.dhcp_monitor.clone()),
        |progress| {
            let _ = app.emit("investigation-progress", progress);
        },
    )
    .await
}

#[tauri::command]
async fn cancel_deep_investigation(device_id: String) -> Result<bool, String> {
    Ok(investigator::cancel_deep_investigation(&device_id))
}

#[tauri::command]
async fn scan_wifi(
    active: Option<bool>,
    wait_ms: Option<u64>,
) -> Result<WifiScanSnapshot, String> {
    let active_scan = active.unwrap_or(false);
    let wait = wait_ms.unwrap_or(0);
    tokio::task::spawn_blocking(move || wifi::scan_wifi(active_scan, wait))
        .await
        .map_err(|e| format!("Failed to join Wi-Fi scan task: {e}"))?
}

#[cfg(target_os = "windows")]
#[link(name = "dwmapi")]
extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: *mut core::ffi::c_void,
        dw_attribute: u32,
        pv_attribute: *const core::ffi::c_void,
        cb_attribute: u32,
    ) -> i32;
}

fn normalize_theme(theme: &str) -> &'static str {
    if theme.eq_ignore_ascii_case("bright") || theme.eq_ignore_ascii_case("light") {
        "bright"
    } else {
        "dark"
    }
}

#[inline]
const fn rgb_to_colorref(r: u8, g: u8, b: u8) -> u32 {
    ((b as u32) << 16) | ((g as u32) << 8) | (r as u32)
}

fn theme_window_colors(theme: &str) -> (bool, u32, u32, u32) {
    if normalize_theme(theme) == "bright" {
        (
            false,
            rgb_to_colorref(0xea, 0xe4, 0xd8),
            rgb_to_colorref(0x1e, 0x1a, 0x14),
            rgb_to_colorref(0xb7, 0xac, 0x98),
        )
    } else {
        (
            true,
            rgb_to_colorref(0x1e, 0x1b, 0x17),
            rgb_to_colorref(0xec, 0xe4, 0xd4),
            rgb_to_colorref(0x4a, 0x41, 0x34),
        )
    }
}

fn read_saved_theme(data_dir: &Path) -> String {
    fs::read_to_string(data_dir.join("ui_theme.txt"))
        .ok()
        .map(|s| normalize_theme(s.trim()).to_string())
        .unwrap_or_else(|| "dark".to_string())
}

fn write_saved_theme(data_dir: &Path, theme: &str) {
    let _ = fs::create_dir_all(data_dir);
    let _ = fs::write(data_dir.join("ui_theme.txt"), normalize_theme(theme));
}

fn apply_window_theme(window: &tauri::WebviewWindow, theme: &str) {
    let (is_dark, caption_color, text_color, border_color) = theme_window_colors(theme);
    let _ = window.set_theme(Some(if is_dark {
        tauri::Theme::Dark
    } else {
        tauri::Theme::Light
    }));

    #[cfg(target_os = "windows")]
    if let Ok(hwnd) = window.hwnd() {
        const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
        const DWMWA_BORDER_COLOR: u32 = 34;
        const DWMWA_CAPTION_COLOR: u32 = 35;
        const DWMWA_TEXT_COLOR: u32 = 36;

        let hwnd_ptr = hwnd.0 as *mut core::ffi::c_void;
        let dark_val: u32 = if is_dark { 1 } else { 0 };
        unsafe {
            DwmSetWindowAttribute(
                hwnd_ptr,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&dark_val as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            );
            DwmSetWindowAttribute(
                hwnd_ptr,
                DWMWA_BORDER_COLOR,
                (&border_color as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            );
            DwmSetWindowAttribute(
                hwnd_ptr,
                DWMWA_CAPTION_COLOR,
                (&caption_color as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            );
            DwmSetWindowAttribute(
                hwnd_ptr,
                DWMWA_TEXT_COLOR,
                (&text_color as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            );
        }
    }
}

#[tauri::command]
fn set_window_theme(
    app: AppHandle,
    state: State<'_, AppState>,
    theme: String,
) -> Result<(), String> {
    let normalized = normalize_theme(&theme);
    write_saved_theme(&state.data_dir, normalized);
    if let Some(window) = app.get_webview_window("main") {
        apply_window_theme(&window, normalized);
    }
    Ok(())
}

#[tauri::command]
async fn list_installed_browsers() -> Result<Vec<InstalledBrowser>, String> {
    tokio::task::spawn_blocking(detect_installed_browsers)
        .await
        .map_err(|e| format!("Failed to enumerate browsers: {e}"))
}

#[tauri::command]
async fn open_url_in_browser(
    url: String,
    browser_id: String,
    incognito: bool,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || launch_browser_url(&url, &browser_id, incognito))
        .await
        .map_err(|e| format!("Failed to launch browser task: {e}"))?
}

#[cfg(target_os = "windows")]
fn show_windows_save_json_dialog(
    hwnd_raw: usize,
    default_name: &str,
) -> Result<Option<std::path::PathBuf>, String> {
    use windows_sys::Win32::UI::Controls::Dialogs::{
        CommDlgExtendedError, GetSaveFileNameW, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
        OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    let mut file_buf = vec![0u16; 1024];
    let clean_name: String = default_name
        .chars()
        .filter(|c| !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'))
        .collect();
    let initial: Vec<u16> = clean_name.encode_utf16().collect();
    let copy_len = initial.len().min(file_buf.len() - 1);
    file_buf[..copy_len].copy_from_slice(&initial[..copy_len]);

    let filter: Vec<u16> = "JSON Files (*.json)\0*.json\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Export HomeSOC Inventory & Scan JSON\0"
        .encode_utf16()
        .collect();
    let def_ext: Vec<u16> = "json\0".encode_utf16().collect();

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = hwnd_raw as *mut core::ffi::c_void;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.lpstrDefExt = def_ext.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    if ok == 0 {
        let err = unsafe { CommDlgExtendedError() };
        if err == 0 {
            return Ok(None);
        }
        return Err(format!("Save dialog failed (code 0x{err:X})"));
    }

    let len = file_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buf.len());
    let path_str = String::from_utf16_lossy(&file_buf[..len]);
    if path_str.trim().is_empty() {
        Ok(None)
    } else {
        Ok(Some(std::path::PathBuf::from(path_str)))
    }
}

#[tauri::command]
async fn save_json_file(
    app: AppHandle,
    default_name: String,
    content: String,
) -> Result<Option<String>, String> {
    const MAX_EXPORT_BYTES: usize = 50 * 1024 * 1024;
    if content.len() > MAX_EXPORT_BYTES {
        return Err("Export payload exceeds maximum allowed size (50 MiB)".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        let hwnd_raw = app
            .get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0 as usize)
            .unwrap_or(0);

        let chosen = tokio::task::spawn_blocking(move || {
            show_windows_save_json_dialog(hwnd_raw, &default_name)
        })
        .await
        .map_err(|e| format!("Failed to open save dialog: {e}"))??;

        let Some(path) = chosen else {
            return Ok(None);
        };

        std::fs::write(&path, content.as_bytes())
            .map_err(|e| format!("Failed to write {}: {e}", path.display()))?;
        Ok(Some(path.to_string_lossy().to_string()))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (app, default_name, content);
        Err("Native save dialog is only supported on Windows".to_string())
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
#[allow(deprecated)]
pub fn run() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    tauri::Builder::default()
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| PathBuf::from("."));
            let initial_theme = read_saved_theme(&data_dir);
            let rt_handle = tauri::async_runtime::handle();
            let _rt_guard = rt_handle.inner().enter();
            let traffic = Arc::new(TrafficMonitor::new());
            start_background_sampler(traffic.clone());
            let process_security = Arc::new(ProcessSecurityEngine::new(data_dir.clone()));
            let process_traffic =
                Arc::new(ProcessTrafficMonitor::with_security(process_security.clone()));
            let process_traffic_guard = start_process_traffic_monitor(process_traffic.clone());
            let dhcp_monitor = DhcpMonitor::load_from_dir(data_dir.clone());
            start_dhcp_listener(dhcp_monitor.clone());
            let watchdog = WatchdogEngine::new(data_dir.clone(), dhcp_monitor.clone());
            start_watchdog_monitor(watchdog.clone());
            drop(_rt_guard);
            app.manage(AppState {
                active_cancel: Mutex::new(None),
                store_lock: Mutex::new(()),
                data_dir,
                traffic,
                process_traffic,
                process_security,
                dhcp_monitor,
                watchdog,
                _process_traffic_guard: process_traffic_guard,
            });
            if let Some(window) = app.get_webview_window("main") {
                if let Ok(Some(monitor)) = window.current_monitor() {
                    let scale = monitor.scale_factor().max(1.0);
                    let work = monitor.work_area();
                    let max_w = (work.size.width as f64 / scale) * 0.96;
                    let max_h = (work.size.height as f64 / scale) * 0.96;
                    let target_w = 1768.0_f64.min(max_w).max(1024.0);
                    let target_h = 1118.0_f64.min(max_h).max(680.0);
                    if target_w < 1768.0 || target_h < 1118.0 {
                        let _ = window.set_size(tauri::LogicalSize::new(target_w, target_h));
                        let _ = window.center();
                    }
                }
                apply_window_theme(&window, &initial_theme);
                let title = format!(
                    "HomeSOC v{} (build {} · {}) — Home Network Security Operations Center",
                    env!("CARGO_PKG_VERSION"),
                    env!("HOMESOC_BUILD_NUMBER"),
                    env!("HOMESOC_BUILD_HASH")
                );
                let _ = window.set_title(&title);
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_always_on_top(true);
                let _ = window.set_focus();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    let _ = window.set_always_on_top(false);
                });
                println!("[HomeSOC] Native window initialized.");
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_interfaces,
            start_scan,
            cancel_scan,
            update_device_meta,
            get_saved_inventory,
            get_inventory_info,
            get_last_scan,
            get_baseline_info,
            save_baseline,
            clear_baseline,
            get_watchdog_snapshot,
            refresh_watchdog,
            verify_watchdog_dns,
            probe_watchdog_dhcp,
            delete_upnp_mapping,
            ack_watchdog_alert,
            ignore_watchdog_alert,
            remove_watchdog_ignore,
            clear_watchdog_alerts,
            set_watchdog_settings,
            open_microsoft_store_review,
            import_inventory,
            get_traffic_history,
            get_process_traffic,
            check_process_hash,
            get_process_hash_cache,
            get_threat_intel_key_status,
            save_threat_intel_keys,
            start_deep_investigation,
            cancel_deep_investigation,
            scan_wifi,
            set_window_theme,
            list_installed_browsers,
            open_url_in_browser,
            save_json_file,
        ])
        .run(tauri::generate_context!())
        .expect("error while running HomeSOC Tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_dwm_colorref_and_theme_colors() {
        assert_eq!(rgb_to_colorref(0x1e, 0x1b, 0x17), 0x0017_1b1e);
        assert_eq!(rgb_to_colorref(0xea, 0xe4, 0xd8), 0x00d8_e4ea);

        let (dark_flag, dark_cap, _, _) = theme_window_colors("dark");
        assert!(dark_flag);
        assert_eq!(dark_cap, 0x0017_1b1e);

        let (bright_flag, bright_cap, bright_text, _) = theme_window_colors("bright");
        assert!(!bright_flag);
        assert_eq!(bright_cap, 0x00d8_e4ea);
        assert_eq!(bright_text, 0x0014_1a1e);
    }
}
