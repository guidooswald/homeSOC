pub mod dhcp_sniffer;
pub mod investigator;
pub mod models;
pub mod port_intel;
pub mod process_traffic;
pub mod scanner;
pub mod store;
pub mod traffic;
pub mod wifi;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::Utc;
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::Mutex;

use crate::dhcp_sniffer::{start_dhcp_listener, DhcpMonitor};
use crate::models::{
    DeepInvestigationRequest, DeepInvestigationResult, DeviceMetaUpdate, ImportInventoryResult,
    InventoryInfo, NetworkInterface, ProcessTrafficSnapshot, ScanRequest, ScanResult,
    StoredDeviceRecord, TrafficSnapshot, WifiScanSnapshot,
};
use crate::process_traffic::{
    start_process_traffic_monitor, ProcessTrafficGuard, ProcessTrafficMonitor, TrafficFilterMode,
};
use crate::store::InventoryStore;
use crate::traffic::{start_background_sampler, TrafficMonitor};

pub struct AppState {
    pub active_cancel: Mutex<Option<Arc<AtomicBool>>>,
    pub store_lock: Mutex<()>,
    pub data_dir: PathBuf,
    pub traffic: Arc<TrafficMonitor>,
    pub process_traffic: Arc<ProcessTrafficMonitor>,
    pub dhcp_monitor: Arc<DhcpMonitor>,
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

    let app_handle = app.clone();
    let result = scanner::run_network_scan(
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

    if let Ok(ref res) = result {
        let _ = InventoryStore::save_last_scan(&state.data_dir, res);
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
    store.update_meta(&update, &now)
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
            let rt_handle = tauri::async_runtime::handle();
            let _rt_guard = rt_handle.inner().enter();
            let traffic = Arc::new(TrafficMonitor::new());
            start_background_sampler(traffic.clone());
            let process_traffic = Arc::new(ProcessTrafficMonitor::new());
            let process_traffic_guard = start_process_traffic_monitor(process_traffic.clone());
            let dhcp_monitor = DhcpMonitor::load_from_dir(data_dir.clone());
            start_dhcp_listener(dhcp_monitor.clone());
            drop(_rt_guard);
            app.manage(AppState {
                active_cancel: Mutex::new(None),
                store_lock: Mutex::new(()),
                data_dir,
                traffic,
                process_traffic,
                dhcp_monitor,
                _process_traffic_guard: process_traffic_guard,
            });
            if let Some(window) = app.get_webview_window("main") {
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
            import_inventory,
            get_traffic_history,
            get_process_traffic,
            start_deep_investigation,
            cancel_deep_investigation,
            scan_wifi,
        ])
        .run(tauri::generate_context!())
        .expect("error while running HomeSOC Tauri application");
}
