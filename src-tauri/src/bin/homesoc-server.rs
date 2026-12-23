use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{broadcast, Mutex};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

use homesoc_lib::baseline;
use homesoc_lib::browser::{detect_installed_browsers, open_url_in_browser as launch_browser_url};
use homesoc_lib::dhcp_sniffer::{start_dhcp_listener, DhcpMonitor};
use homesoc_lib::investigator;
use homesoc_lib::models::{
    BaselineInfo, BaselineSaveResult, DeepInvestigationProgress, DeepInvestigationRequest,
    DeepInvestigationResult, DeleteUpnpMappingRequest, DeviceMetaUpdate, DhcpProbeResult,
    DnsVerifyResult, ImportInventoryResult, InstalledBrowser, InventoryInfo, NetworkInterface,
    ProcessHashCheckResult, ProcessTrafficSnapshot, ScanProgress, ScanRequest, ScanResult,
    StoredDeviceRecord, ThreatIntelKeyStatus, ThreatIntelKeysUpdate, TrafficSnapshot,
    WatchdogSnapshot, WifiScanSnapshot,
};
use homesoc_lib::process_security::ProcessSecurityEngine;
use homesoc_lib::watchdog::{start_watchdog_monitor, WatchdogEngine};
use homesoc_lib::wifi;
use homesoc_lib::process_traffic::{
    start_process_traffic_monitor, ProcessTrafficMonitor, TrafficFilterMode,
};
use homesoc_lib::scanner;
use homesoc_lib::store::InventoryStore;
use homesoc_lib::traffic::{start_background_sampler, TrafficMonitor};

struct WebState {
    active_cancel: Mutex<Option<Arc<AtomicBool>>>,
    store_lock: Mutex<()>,
    data_dir: PathBuf,
    progress_tx: broadcast::Sender<ScanProgress>,
    investigate_progress_tx: broadcast::Sender<DeepInvestigationProgress>,
    traffic: Arc<TrafficMonitor>,
    process_traffic: Arc<ProcessTrafficMonitor>,
    process_security: Arc<ProcessSecurityEngine>,
    dhcp_monitor: Arc<DhcpMonitor>,
    watchdog: Arc<WatchdogEngine>,
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }

    fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: msg.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

fn resolve_data_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        let trimmed = appdata.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("com.guidooswald.homesoc");
        }
    }
    PathBuf::from(".homesoc-data")
}

async fn health_handler() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "mode": "web" }))
}

async fn list_interfaces_handler() -> Result<Json<Vec<NetworkInterface>>, ApiError> {
    let list = tokio::task::spawn_blocking(scanner::interfaces::list_network_interfaces)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to join interface task: {e}")))?
        .map_err(ApiError::internal)?;
    Ok(Json(list))
}

async fn start_scan_handler(
    State(state): State<Arc<WebState>>,
    Json(request): Json<ScanRequest>,
) -> Result<Json<ScanResult>, ApiError> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    {
        let mut active = state.active_cancel.lock().await;
        if let Some(prev) = active.take() {
            prev.store(true, Ordering::Relaxed);
        }
        *active = Some(cancel_flag.clone());
    }

    let _guard = state.store_lock.lock().await;
    let mut store =
        InventoryStore::load_from_dir(&state.data_dir).map_err(ApiError::internal)?;
    let prev_scan = InventoryStore::load_last_scan(&state.data_dir, &store)
        .ok()
        .flatten();

    let tx = state.progress_tx.clone();
    let result = scanner::run_network_scan(
        request,
        cancel_flag.clone(),
        &mut store,
        Some(state.dhcp_monitor.clone()),
        move |prog| {
            let _ = tx.send(prog);
        },
    )
    .await;

    let mut active = state.active_cancel.lock().await;
    if active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &cancel_flag)) {
        *active = None;
    }

    match result {
        Ok(mut res) => {
            baseline::evaluate_scan_drift_from_dir(&state.data_dir, &mut res, prev_scan.as_ref());
            let _ = InventoryStore::save_last_scan(&state.data_dir, &res);
            state.watchdog.invalidate_host_cache();
            Ok(Json(res))
        }
        Err(msg) if msg.to_ascii_lowercase().contains("cancelled") => {
            Err(ApiError::bad_request(msg))
        }
        Err(msg) if msg.contains("CIDR") || msg.contains("Subnet") || msg.contains("Prefix") => {
            Err(ApiError::bad_request(msg))
        }
        Err(msg) => Err(ApiError::internal(msg)),
    }
}

async fn cancel_scan_handler(State(state): State<Arc<WebState>>) -> Json<serde_json::Value> {
    let active = state.active_cancel.lock().await;
    if let Some(flag) = active.as_ref() {
        flag.store(true, Ordering::Relaxed);
    }
    Json(json!({ "ok": true }))
}

async fn scan_events_handler(
    State(state): State<Arc<WebState>>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.progress_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(progress) => serde_json::to_string(&progress)
            .ok()
            .map(|data| Ok(Event::default().event("scan-progress").data(data))),
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn update_device_meta_handler(
    State(state): State<Arc<WebState>>,
    Json(update): Json<DeviceMetaUpdate>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _guard = state.store_lock.lock().await;
    let mut store =
        InventoryStore::load_from_dir(&state.data_dir).map_err(ApiError::internal)?;
    let now = Utc::now().to_rfc3339();
    store
        .update_meta(&update, &now)
        .map_err(ApiError::internal)?;
    state.watchdog.invalidate_host_cache();
    Ok(Json(json!({ "ok": true })))
}

async fn get_inventory_handler(
    State(state): State<Arc<WebState>>,
) -> Result<Json<Vec<StoredDeviceRecord>>, ApiError> {
    let _guard = state.store_lock.lock().await;
    let store = InventoryStore::load_from_dir(&state.data_dir).map_err(ApiError::internal)?;
    Ok(Json(store.all_records()))
}

async fn get_inventory_info_handler(
    State(state): State<Arc<WebState>>,
) -> Result<Json<InventoryInfo>, ApiError> {
    let _guard = state.store_lock.lock().await;
    let store = InventoryStore::load_from_dir(&state.data_dir).map_err(ApiError::internal)?;
    Ok(Json(InventoryInfo {
        path: store.file_path().display().to_string(),
        record_count: store.len(),
    }))
}

async fn get_last_scan_handler(
    State(state): State<Arc<WebState>>,
) -> Result<Json<Option<ScanResult>>, ApiError> {
    let _guard = state.store_lock.lock().await;
    let store = InventoryStore::load_from_dir(&state.data_dir).map_err(ApiError::internal)?;
    let last = InventoryStore::load_last_scan(&state.data_dir, &store).map_err(ApiError::internal)?;
    Ok(Json(last))
}

#[derive(Deserialize, Default)]
struct SaveBaselineBody {
    scan: Option<ScanResult>,
}

async fn get_baseline_handler(
    State(state): State<Arc<WebState>>,
) -> Result<Json<Option<BaselineInfo>>, ApiError> {
    let _guard = state.store_lock.lock().await;
    let info = baseline::get_baseline_info(&state.data_dir).map_err(ApiError::internal)?;
    Ok(Json(info))
}

async fn save_baseline_handler(
    State(state): State<Arc<WebState>>,
    Json(body): Json<SaveBaselineBody>,
) -> Result<Json<BaselineSaveResult>, ApiError> {
    let _guard = state.store_lock.lock().await;
    let store = InventoryStore::load_from_dir(&state.data_dir).map_err(ApiError::internal)?;
    let watchdog_snap = state.watchdog.current_baseline_snapshot();
    let target_scan = match body.scan {
        Some(s) => Some(s),
        None => InventoryStore::load_last_scan(&state.data_dir, &store)
            .map_err(ApiError::internal)?,
    };
    let res = if let Some(mut updated_scan) = target_scan {
        let net_base =
            baseline::baseline_from_scan_with_watchdog(&updated_scan, Some(watchdog_snap));
        let info =
            baseline::save_baseline(&state.data_dir, &net_base).map_err(ApiError::internal)?;
        baseline::evaluate_scan_drift_from_dir(&state.data_dir, &mut updated_scan, None);
        let _ = InventoryStore::save_last_scan(&state.data_dir, &updated_scan);
        BaselineSaveResult {
            info,
            scan: Some(updated_scan),
        }
    } else {
        let info = baseline::save_watchdog_baseline_only(&state.data_dir, watchdog_snap, "LAN")
            .map_err(ApiError::internal)?;
        BaselineSaveResult { info, scan: None }
    };
    state.watchdog.sync_baseline_from_disk();
    Ok(Json(res))
}

async fn clear_baseline_handler(
    State(state): State<Arc<WebState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _guard = state.store_lock.lock().await;
    let cleared = baseline::clear_baseline(&state.data_dir).map_err(ApiError::internal)?;
    state.watchdog.sync_baseline_from_disk();
    Ok(Json(json!({ "ok": true, "cleared": cleared })))
}

#[derive(Deserialize, Default)]
struct WatchdogRefreshBody {
    include_upnp: Option<bool>,
}

#[derive(Deserialize)]
struct AlertIdBody {
    id: String,
}

#[derive(Deserialize)]
struct FingerprintBody {
    fingerprint: String,
}

#[derive(Deserialize)]
struct WatchdogSettingsBody {
    toast_enabled: bool,
}

async fn get_watchdog_handler(
    State(state): State<Arc<WebState>>,
) -> Json<WatchdogSnapshot> {
    Json(state.watchdog.snapshot())
}

async fn refresh_watchdog_handler(
    State(state): State<Arc<WebState>>,
    Json(body): Json<WatchdogRefreshBody>,
) -> Json<WatchdogSnapshot> {
    let snap = state.watchdog.trigger_fast_check().await;
    if body.include_upnp.unwrap_or(false) {
        return Json(state.watchdog.trigger_upnp_refresh().await);
    }
    Json(snap)
}

async fn verify_watchdog_dns_handler(
    State(state): State<Arc<WebState>>,
) -> Result<Json<DnsVerifyResult>, ApiError> {
    state
        .watchdog
        .verify_dns_online()
        .await
        .map(Json)
        .map_err(ApiError::internal)
}

async fn probe_watchdog_dhcp_handler(
    State(state): State<Arc<WebState>>,
) -> Json<DhcpProbeResult> {
    Json(state.watchdog.probe_dhcp_online().await)
}

async fn delete_upnp_mapping_handler(
    State(state): State<Arc<WebState>>,
    Json(req): Json<DeleteUpnpMappingRequest>,
) -> Result<Json<WatchdogSnapshot>, ApiError> {
    state
        .watchdog
        .delete_upnp_mapping(req)
        .await
        .map(Json)
        .map_err(ApiError::bad_request)
}

async fn ack_watchdog_alert_handler(
    State(state): State<Arc<WebState>>,
    Json(body): Json<AlertIdBody>,
) -> Json<WatchdogSnapshot> {
    Json(state.watchdog.ack_alert(&body.id))
}

async fn ignore_watchdog_alert_handler(
    State(state): State<Arc<WebState>>,
    Json(body): Json<AlertIdBody>,
) -> Json<WatchdogSnapshot> {
    Json(state.watchdog.ignore_alert(&body.id))
}

async fn unignore_watchdog_alert_handler(
    State(state): State<Arc<WebState>>,
    Json(body): Json<FingerprintBody>,
) -> Json<WatchdogSnapshot> {
    Json(state.watchdog.remove_ignore_rule(&body.fingerprint))
}

async fn clear_watchdog_alerts_handler(
    State(state): State<Arc<WebState>>,
) -> Json<WatchdogSnapshot> {
    Json(state.watchdog.clear_acknowledged_alerts())
}

async fn open_store_review_handler() -> Result<Json<serde_json::Value>, ApiError> {
    tokio::task::spawn_blocking(homesoc_lib::open_microsoft_store_review_native)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to launch Store review: {e}")))?
        .map_err(ApiError::internal)?;
    Ok(Json(json!({ "ok": true })))
}

async fn set_watchdog_settings_handler(
    State(state): State<Arc<WebState>>,
    Json(body): Json<WatchdogSettingsBody>,
) -> Json<WatchdogSnapshot> {
    Json(state.watchdog.set_toast_enabled(body.toast_enabled))
}

async fn import_inventory_handler(
    State(state): State<Arc<WebState>>,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<ImportInventoryResult>, ApiError> {
    let _guard = state.store_lock.lock().await;
    let mut store =
        InventoryStore::load_from_dir(&state.data_dir).map_err(ApiError::internal)?;
    let res = store
        .import_from_value(&payload)
        .map_err(ApiError::bad_request)?;
    Ok(Json(res))
}

async fn list_browsers_handler() -> Result<Json<Vec<InstalledBrowser>>, ApiError> {
    let browsers = tokio::task::spawn_blocking(detect_installed_browsers)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to enumerate browsers: {e}")))?;
    Ok(Json(browsers))
}

#[derive(Deserialize)]
struct OpenUrlRequest {
    url: String,
    browser_id: String,
    #[serde(default)]
    incognito: bool,
}

async fn open_url_handler(
    Json(req): Json<OpenUrlRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    tokio::task::spawn_blocking(move || launch_browser_url(&req.url, &req.browser_id, req.incognito))
        .await
        .map_err(|e| ApiError::internal(format!("Failed to launch browser task: {e}")))?
        .map_err(ApiError::bad_request)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct TrafficQuery {
    interface: Option<String>,
    window: Option<u64>,
}

async fn get_traffic_handler(
    State(state): State<Arc<WebState>>,
    Query(query): Query<TrafficQuery>,
) -> Json<TrafficSnapshot> {
    let window_secs = query.window.unwrap_or(300);
    Json(
        state
            .traffic
            .snapshot(query.interface.as_deref(), window_secs),
    )
}

#[derive(Deserialize)]
struct ProcessTrafficQuery {
    window: Option<u64>,
    traffic_filter: Option<String>,
    exclude_local: Option<bool>,
}

async fn get_process_traffic_handler(
    State(state): State<Arc<WebState>>,
    Query(query): Query<ProcessTrafficQuery>,
) -> Json<ProcessTrafficSnapshot> {
    let window_secs = query.window.unwrap_or(300);
    let mode = TrafficFilterMode::from_str_opt(
        query.traffic_filter.as_deref(),
        query.exclude_local,
    );
    Json(state.process_traffic.snapshot(window_secs, mode))
}

#[derive(Deserialize)]
struct HashCheckBody {
    pid: u32,
    #[serde(default)]
    force_refresh: bool,
}

async fn check_process_hash_handler(
    State(state): State<Arc<WebState>>,
    Json(body): Json<HashCheckBody>,
) -> Result<Json<ProcessHashCheckResult>, ApiError> {
    let (name, exe_opt, parent_pid, parent_name, has_external) = state
        .process_traffic
        .resolve_process_for_security(body.pid)
        .ok_or_else(|| {
            ApiError::bad_request(format!("Process PID {} is not currently tracked", body.pid))
        })?;
    let exe_path = exe_opt.ok_or_else(|| {
        ApiError::bad_request(format!(
            "Executable path unavailable for '{name}' (PID {}) — protected/kernel image cannot be hashed.",
            body.pid
        ))
    })?;
    let res = state
        .process_security
        .check_process_hash(
            body.pid,
            name,
            exe_path,
            parent_pid,
            parent_name,
            has_external,
            body.force_refresh,
        )
        .await
        .map_err(ApiError::bad_request)?;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct HashCacheQuery {
    pid: u32,
}

async fn get_process_hash_cache_handler(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashCacheQuery>,
) -> Json<Option<ProcessHashCheckResult>> {
    let exe_opt = state
        .process_traffic
        .resolve_process_for_security(query.pid)
        .and_then(|(_, exe, _, _, _)| exe);
    Json(
        state
            .process_security
            .get_cached_hash_check(query.pid, exe_opt.as_deref()),
    )
}

async fn get_threat_intel_keys_handler(
    State(state): State<Arc<WebState>>,
) -> Json<ThreatIntelKeyStatus> {
    Json(state.process_security.get_key_status())
}

async fn save_threat_intel_keys_handler(
    State(state): State<Arc<WebState>>,
    Json(update): Json<ThreatIntelKeysUpdate>,
) -> Result<Json<ThreatIntelKeyStatus>, ApiError> {
    let status = state
        .process_security
        .save_keys(update)
        .map_err(ApiError::bad_request)?;
    Ok(Json(status))
}

#[derive(Deserialize)]
struct WifiScanQuery {
    active: Option<String>,
    wait_ms: Option<u64>,
}

async fn scan_wifi_handler(
    Query(query): Query<WifiScanQuery>,
) -> Result<Json<WifiScanSnapshot>, ApiError> {
    let active_scan = matches!(
        query.active.as_deref().map(str::trim),
        Some("1" | "true" | "TRUE" | "yes")
    );
    let wait_ms = query.wait_ms.unwrap_or(0);
    let snapshot = tokio::task::spawn_blocking(move || wifi::scan_wifi(active_scan, wait_ms))
        .await
        .map_err(|e| ApiError::internal(format!("Failed to join Wi-Fi scan task: {e}")))?
        .map_err(ApiError::internal)?;
    Ok(Json(snapshot))
}

#[derive(Deserialize)]
struct CancelInvestigationBody {
    device_id: String,
}

async fn start_deep_investigation_handler(
    State(state): State<Arc<WebState>>,
    Json(request): Json<DeepInvestigationRequest>,
) -> Result<Json<DeepInvestigationResult>, ApiError> {
    let cancel = investigator::register_investigation_cancel(&request.device_id);
    let tx = state.investigate_progress_tx.clone();
    let res = investigator::run_deep_investigation(
        request,
        cancel,
        Some(state.dhcp_monitor.clone()),
        |progress| {
            let _ = tx.send(progress);
        },
    )
    .await
    .map_err(ApiError::bad_request)?;
    Ok(Json(res))
}

async fn cancel_deep_investigation_handler(
    Json(body): Json<CancelInvestigationBody>,
) -> Json<serde_json::Value> {
    let cancelled = investigator::cancel_deep_investigation(&body.device_id);
    Json(json!({ "ok": true, "cancelled": cancelled }))
}

async fn investigate_events_handler(
    State(state): State<Arc<WebState>>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.investigate_progress_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(progress) => serde_json::to_string(&progress)
            .ok()
            .map(|data| Ok(Event::default().event("investigation-progress").data(data))),
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn validate_local_request(
    State(expected_port): State<u16>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if let Some(host_val) = req.headers().get(header::HOST) {
        let host = host_val.to_str().unwrap_or("").trim().to_ascii_lowercase();
        let allowed = host == format!("127.0.0.1:{expected_port}")
            || host == format!("localhost:{expected_port}")
            || host == "127.0.0.1"
            || host == "localhost";
        if !allowed {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    if let Some(origin_val) = req.headers().get(header::ORIGIN) {
        let origin = origin_val.to_str().unwrap_or("").trim().to_ascii_lowercase();
        let allowed = origin == format!("http://127.0.0.1:{expected_port}")
            || origin == format!("http://localhost:{expected_port}")
            || origin == "http://127.0.0.1:1420"
            || origin == "http://localhost:1420";
        if !allowed {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(next.run(req).await)
}

#[allow(deprecated)]
#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let port: u16 = std::env::var("HOMESOC_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1421);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let data_dir = resolve_data_dir();
    let (progress_tx, _) = broadcast::channel::<ScanProgress>(128);
    let (investigate_progress_tx, _) = broadcast::channel::<DeepInvestigationProgress>(256);
    let traffic = Arc::new(TrafficMonitor::new());
    start_background_sampler(traffic.clone());
    let process_security = Arc::new(ProcessSecurityEngine::new(data_dir.clone()));
    let process_traffic =
        Arc::new(ProcessTrafficMonitor::with_security(process_security.clone()));
    let _etw_guard = start_process_traffic_monitor(process_traffic.clone());
    let dhcp_monitor = DhcpMonitor::load_from_dir(data_dir.clone());
    start_dhcp_listener(dhcp_monitor.clone());
    let watchdog = WatchdogEngine::new(data_dir.clone(), dhcp_monitor.clone());
    start_watchdog_monitor(watchdog.clone());

    let state = Arc::new(WebState {
        active_cancel: Mutex::new(None),
        store_lock: Mutex::new(()),
        data_dir: data_dir.clone(),
        progress_tx,
        investigate_progress_tx,
        traffic,
        process_traffic: process_traffic.clone(),
        process_security,
        dhcp_monitor,
        watchdog,
    });

    let app = Router::new()
        .route("/api/health", get(health_handler))
        .route("/api/interfaces", get(list_interfaces_handler))
        .route("/api/scan", post(start_scan_handler))
        .route("/api/scan/last", get(get_last_scan_handler))
        .route(
            "/api/baseline",
            get(get_baseline_handler)
                .post(save_baseline_handler)
                .delete(clear_baseline_handler)
                .layer(DefaultBodyLimit::max(5 * 1024 * 1024)),
        )
        .route("/api/scan/cancel", post(cancel_scan_handler))
        .route("/api/scan/events", get(scan_events_handler))
        .route("/api/device/meta", post(update_device_meta_handler))
        .route("/api/inventory", get(get_inventory_handler))
        .route("/api/inventory/info", get(get_inventory_info_handler))
        .route(
            "/api/inventory/import",
            post(import_inventory_handler).layer(DefaultBodyLimit::max(5 * 1024 * 1024)),
        )
        .route("/api/traffic", get(get_traffic_handler))
        .route("/api/processes/traffic", get(get_process_traffic_handler))
        .route("/api/processes/hash-check", post(check_process_hash_handler))
        .route("/api/processes/hash-cache", get(get_process_hash_cache_handler))
        .route(
            "/api/settings/threat-intel-keys",
            get(get_threat_intel_keys_handler).post(save_threat_intel_keys_handler),
        )
        .route("/api/wifi/scan", get(scan_wifi_handler))
        .route("/api/browsers", get(list_browsers_handler))
        .route("/api/open-url", post(open_url_handler))
        .route("/api/investigate", post(start_deep_investigation_handler))
        .route(
            "/api/investigate/cancel",
            post(cancel_deep_investigation_handler),
        )
        .route("/api/investigate/events", get(investigate_events_handler))
        .route("/api/watchdog", get(get_watchdog_handler))
        .route("/api/watchdog/refresh", post(refresh_watchdog_handler))
        .route("/api/watchdog/verify-dns", post(verify_watchdog_dns_handler))
        .route("/api/watchdog/probe-dhcp", post(probe_watchdog_dhcp_handler))
        .route("/api/watchdog/upnp/delete", post(delete_upnp_mapping_handler))
        .route("/api/watchdog/alerts/ack", post(ack_watchdog_alert_handler))
        .route("/api/watchdog/alerts/ignore", post(ignore_watchdog_alert_handler))
        .route("/api/watchdog/alerts/unignore", post(unignore_watchdog_alert_handler))
        .route("/api/watchdog/alerts/clear", post(clear_watchdog_alerts_handler))
        .route("/api/watchdog/settings", post(set_watchdog_settings_handler))
        .route("/api/open-store-review", post(open_store_review_handler))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn_with_state(port, validate_local_request))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|e| panic!("Failed to bind HomeSOC web server on {addr}: {e}"));

    println!(
        "[HomeSOC-Server] Listening on http://{addr} (data dir: {})",
        data_dir.display()
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            println!("\n[HomeSOC-Server] Shutting down cleanly...");
        })
        .await
        .expect("HomeSOC web server exited unexpectedly");

    process_traffic.stop_etw();
}
