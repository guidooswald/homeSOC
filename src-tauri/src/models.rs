use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub id: String,
    pub name: String,
    pub description: String,
    pub ip: String,
    pub prefix_len: u8,
    pub cidr: String,
    pub mac: Option<String>,
    pub gateway: Option<String>,
    pub dns_servers: Vec<String>,
    pub is_up: bool,
    pub is_virtual: bool,
    pub is_default_recommended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ScanProfile {
    Quick,
    Standard,
    Custom { ports: Vec<u16> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRequest {
    pub cidr: String,
    pub interface_ip: Option<String>,
    pub gateway_ip: Option<String>,
    pub local_mac: Option<String>,
    pub profile: ScanProfile,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub stage: String,
    pub message: String,
    pub percent: u8,
    pub hosts_found: usize,
    pub hosts_enriched: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrustStatus {
    #[default]
    Unknown,
    Safe,
    Suspicious,
    Untrusted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCertInfo {
    pub subject_cn: Option<String>,
    pub subject_org: Option<String>,
    pub issuer_cn: Option<String>,
    pub sans: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub is_self_signed: bool,
    pub is_expired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortInfo {
    pub port: u16,
    pub protocol: String,
    pub service: String,
    pub banner: Option<String>,
    pub http_status: Option<u16>,
    pub http_server: Option<String>,
    pub http_title: Option<String>,
    pub tls: Option<TlsCertInfo>,
    pub risk_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MdnsService {
    pub service_type: String,
    pub instance_name: String,
    pub hostname: Option<String>,
    pub port: u16,
    pub txt: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpnpInfo {
    pub server: Option<String>,
    pub usn: Option<String>,
    pub location: Option<String>,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub device_type: Option<String>,
    pub serial_number: Option<String>,
    pub presentation_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetbiosInfo {
    pub computer_name: Option<String>,
    pub workgroup: Option<String>,
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub severity: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: String,
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub is_randomized_mac: bool,
    pub is_gateway: bool,
    pub is_local_host: bool,
    pub hostname: Option<String>,
    pub display_name: String,
    pub device_category: String,
    pub os_hint: Option<String>,
    pub latency_ms: Option<u32>,
    pub ttl: Option<u8>,
    pub open_ports: Vec<PortInfo>,
    pub mdns_hostname: Option<String>,
    pub mdns_services: Vec<MdnsService>,
    pub upnp: Option<UpnpInfo>,
    pub netbios: Option<NetbiosInfo>,
    #[serde(default)]
    pub dhcp: Option<DhcpFingerprint>,
    #[serde(default)]
    pub unicast_mdns: Option<UnicastMdnsProbe>,
    pub findings: Vec<SecurityFinding>,
    pub trust_status: TrustStatus,
    pub custom_name: Option<String>,
    #[serde(default)]
    pub custom_category: Option<String>,
    pub notes: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaselineTlsSnapshot {
    pub port: u16,
    pub subject_cn: Option<String>,
    pub issuer_cn: Option<String>,
    pub not_after: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineDeviceSnapshot {
    pub id: String,
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub display_name: String,
    pub hostname: Option<String>,
    pub mdns_hostname: Option<String>,
    pub netbios_name: Option<String>,
    pub trust_status: TrustStatus,
    pub is_gateway: bool,
    pub open_ports: Vec<u16>,
    pub tls_certs: Vec<BaselineTlsSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkBaseline {
    pub saved_at: String,
    pub cidr: String,
    pub devices: Vec<BaselineDeviceSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineInfo {
    pub saved_at: String,
    pub cidr: String,
    pub device_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineSaveResult {
    pub info: BaselineInfo,
    pub scan: Option<ScanResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftChange {
    pub device_id: String,
    pub device_name: String,
    pub ip: String,
    pub mac: Option<String>,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftReport {
    pub source: String,
    pub baseline_saved_at: Option<String>,
    pub baseline_cidr: Option<String>,
    pub compared_at: String,
    pub total_changes: usize,
    pub high_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub new_devices: usize,
    pub missing_devices: usize,
    pub changed_devices: usize,
    pub changes: Vec<DriftChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub cidr: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub devices: Vec<DeviceInfo>,
    #[serde(default)]
    pub drift: Option<DriftReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceMetaUpdate {
    pub device_id: String,
    pub trust_status: TrustStatus,
    pub custom_name: Option<String>,
    #[serde(default)]
    pub custom_category: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDeviceRecord {
    pub id: String,
    pub trust_status: TrustStatus,
    pub custom_name: Option<String>,
    #[serde(default)]
    pub custom_category: Option<String>,
    pub notes: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub last_ip: Option<String>,
    pub last_mac: Option<String>,
    pub last_vendor: Option<String>,
    pub last_display_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventoryInfo {
    pub path: String,
    pub record_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportInventoryResult {
    pub imported_count: usize,
    pub added_count: usize,
    pub updated_count: usize,
    pub total_records: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficSample {
    pub ts_ms: i64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_pps: u64,
    pub tx_pps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuSample {
    pub ts_ms: i64,
    pub total_pct: f32,
    pub user_pct: f32,
    pub kernel_pct: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub interface_name: String,
    pub window_secs: u64,
    pub current_rx_bps: u64,
    pub current_tx_bps: u64,
    pub current_rx_pps: u64,
    pub current_tx_pps: u64,
    pub peak_rx_bps: u64,
    pub peak_tx_bps: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub link_speed_bps: Option<u64>,
    pub samples: Vec<TrafficSample>,
    #[serde(default)]
    pub current_cpu_pct: f32,
    #[serde(default)]
    pub current_user_pct: f32,
    #[serde(default)]
    pub current_kernel_pct: f32,
    #[serde(default)]
    pub peak_cpu_pct: f32,
    #[serde(default)]
    pub avg_cpu_pct: f32,
    #[serde(default)]
    pub cpu_cores: u32,
    #[serde(default)]
    pub cpu_samples: Vec<CpuSample>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessConnection {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    #[serde(default)]
    pub remote_hostname: Option<String>,
    pub state: String,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default)]
    pub last_seen_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTrafficSample {
    pub ts_ms: i64,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessRiskFactor {
    pub severity: String,
    pub code: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSecuritySummary {
    pub rating: String,
    pub score: u8,
    pub signature_status: String,
    pub signer: Option<String>,
    pub signature_detail: Option<String>,
    pub is_lotl_binary: bool,
    pub suspicious_path: bool,
    pub masquerading: bool,
    pub online_checked: bool,
    pub online_verdict: Option<String>,
    pub sha256: Option<String>,
    pub reasons: Vec<ProcessRiskFactor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashProviderResult {
    pub provider: String,
    pub display_name: String,
    pub status: String,
    pub summary: String,
    pub detail: Option<String>,
    pub detections: Option<u32>,
    pub total_engines: Option<u32>,
    pub detection_pct: Option<u8>,
    pub trust_score: Option<u8>,
    pub tags: Vec<String>,
    pub permalink: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessHashCheckResult {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub file_size: u64,
    pub sha256: String,
    pub checked_at: String,
    pub from_cache: bool,
    pub security: ProcessSecuritySummary,
    pub providers: Vec<HashProviderResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelKeyStatus {
    pub has_virustotal_key: bool,
    pub has_malwarebazaar_key: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelKeysUpdate {
    #[serde(default)]
    pub virustotal_api_key: Option<String>,
    #[serde(default)]
    pub malwarebazaar_auth_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessServiceInfo {
    pub name: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTrafficInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    #[serde(default)]
    pub parent_pid: Option<u32>,
    #[serde(default)]
    pub parent_name: Option<String>,
    #[serde(default)]
    pub services: Vec<ProcessServiceInfo>,
    #[serde(default)]
    pub security: Option<ProcessSecuritySummary>,
    pub alive: bool,
    pub current_rx_bps: u64,
    pub current_tx_bps: u64,
    pub peak_rx_bps: u64,
    pub peak_tx_bps: u64,
    pub total_5m_rx_bytes: u64,
    pub total_5m_tx_bytes: u64,
    pub total_5m_bytes: u64,
    pub window_rx_bytes: u64,
    pub window_tx_bytes: u64,
    pub window_total_bytes: u64,
    pub tcp_count: usize,
    pub udp_count: usize,
    pub established_count: usize,
    pub listen_count: usize,
    pub connections: Vec<ProcessConnection>,
    pub samples: Vec<ProcessTrafficSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTrafficSnapshot {
    pub now_ms: i64,
    pub window_secs: u64,
    pub uptime_secs: u64,
    pub etw_active: bool,
    pub etw_status: Option<String>,
    pub total_rx_bps: u64,
    pub total_tx_bps: u64,
    pub total_5m_rx_bytes: u64,
    pub total_5m_tx_bytes: u64,
    pub processes: Vec<ProcessTrafficInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepInvestigationRequest {
    pub device_id: String,
    pub ip: String,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub os_hint: Option<String>,
    #[serde(default)]
    pub is_gateway: bool,
    #[serde(default)]
    pub is_randomized_mac: bool,
    #[serde(default)]
    pub trust_status: TrustStatus,
    #[serde(default)]
    pub upnp: Option<UpnpInfo>,
    #[serde(default)]
    pub netbios: Option<NetbiosInfo>,
    #[serde(default)]
    pub mdns_services: Vec<MdnsService>,
    #[serde(default)]
    pub gateway_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepInvestigationProgress {
    pub device_id: String,
    pub stage: String,
    pub message: String,
    pub percent: u8,
    pub ports_scanned: u32,
    pub total_ports: u32,
    pub open_ports_found: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial: Option<Box<DeepInvestigationResult>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SnmpInfo {
    pub sys_descr: Option<String>,
    pub sys_object_id: Option<String>,
    pub sys_name: Option<String>,
    pub sys_location: Option<String>,
    pub sys_contact: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WsDiscoveryInfo {
    pub types: Vec<String>,
    pub scopes: Vec<String>,
    pub xaddrs: Vec<String>,
    pub endpoint_reference: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SmbInfo {
    pub dialect: String,
    pub signing_required: bool,
    pub signing_enabled: bool,
    pub server_guid: Option<String>,
    pub os_guess: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpDeepFingerprint {
    pub port: u16,
    pub scheme: String,
    pub status: Option<u16>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub www_authenticate: Option<String>,
    pub title: Option<String>,
    pub generator: Option<String>,
    pub location: Option<String>,
    pub cookie_names: Vec<String>,
    pub favicon_mmh3: Option<i32>,
    pub favicon_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnlineMacLookup {
    pub mac_prefix: Option<String>,
    pub company: Option<String>,
    pub address: Option<String>,
    pub country: Option<String>,
    pub block_type: Option<String>,
    pub updated: Option<String>,
    pub is_rand: bool,
    pub is_private: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebIntelItem {
    pub source: String,
    pub query: String,
    pub title: String,
    pub snippet: String,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceHypothesis {
    pub label: String,
    pub category: String,
    pub confidence: u8,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DhcpFingerprint {
    pub mac: String,
    pub last_ip: Option<String>,
    pub hostname: Option<String>,
    pub vendor_class: Option<String>,
    pub param_req_list: Vec<u8>,
    pub os_guess: Option<String>,
    pub device_guess: Option<String>,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UnicastMdnsProbe {
    pub hostname: Option<String>,
    pub device_model: Option<String>,
    pub friendly_name: Option<String>,
    pub os_guess: Option<String>,
    pub txt_records: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortInsight {
    pub port: u16,
    pub protocol: String,
    pub best_guess: String,
    pub likely_usage: String,
    pub confidence: u8,
    pub source: String,
    pub iana_service: Option<String>,
    pub iana_description: Option<String>,
    pub nmap_service: Option<String>,
    pub evidence: Vec<String>,
    pub web_sources: Vec<WebIntelItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepInvestigationResult {
    pub device_id: String,
    pub ip: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub cancelled: bool,
    pub ports_scanned: u32,
    pub open_ports: Vec<PortInfo>,
    pub reverse_dns: Option<String>,
    pub ping_rtt_ms: Option<u32>,
    pub ping_ttl: Option<u8>,
    pub os_hint: Option<String>,
    pub netbios: Option<NetbiosInfo>,
    pub snmp: Option<SnmpInfo>,
    pub ws_discovery: Option<WsDiscoveryInfo>,
    pub smb: Option<SmbInfo>,
    pub http_fingerprints: Vec<HttpDeepFingerprint>,
    pub mac_lookup: Option<OnlineMacLookup>,
    pub web_intel: Vec<WebIntelItem>,
    pub hypotheses: Vec<DeviceHypothesis>,
    pub suggested_category: Option<String>,
    #[serde(default)]
    pub port_insights: Vec<PortInsight>,
    #[serde(default)]
    pub gateway_ptr: Option<String>,
    #[serde(default)]
    pub unicast_mdns: Option<UnicastMdnsProbe>,
    #[serde(default)]
    pub dhcp: Option<DhcpFingerprint>,
    pub findings: Vec<SecurityFinding>,
    pub probe_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiAdapterInfo {
    pub guid: String,
    pub description: String,
    pub state: String,
    pub supported_phys: Vec<String>,
    pub supported_bands: Vec<String>,
    pub connected_ssid: Option<String>,
    pub connected_bssid: Option<String>,
    pub connected_channel: Option<u16>,
    pub connected_band: Option<String>,
    pub connected_rssi_dbm: Option<i32>,
    pub connected_signal_pct: Option<u8>,
    pub connected_rx_kbps: Option<u32>,
    pub connected_tx_kbps: Option<u32>,
    pub connected_phy: Option<String>,
    pub connected_auth: Option<String>,
    pub connected_cipher: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiNetworkEntry {
    pub id: String,
    pub ssid: String,
    pub hidden: bool,
    pub bssid: String,
    pub vendor: Option<String>,
    pub is_randomized_mac: bool,
    pub connected: bool,
    pub band: String,
    pub channel: u16,
    pub center_channel: u16,
    pub primary_freq_mhz: u32,
    pub center_freq_mhz: u32,
    pub channel_width_mhz: u16,
    pub freq_start_mhz: f64,
    pub freq_end_mhz: f64,
    pub rssi_dbm: i32,
    pub signal_pct: u8,
    pub phy_type: String,
    pub wifi_generation: String,
    pub bss_type: String,
    pub security: String,
    pub auth_suite: Option<String>,
    pub cipher_suite: Option<String>,
    pub pmf_status: Option<String>,
    pub wps_enabled: bool,
    pub country_code: Option<String>,
    pub beacon_interval_ms: u16,
    pub max_rate_mbps: f32,
    pub bss_load_stations: Option<u16>,
    pub channel_utilization_pct: Option<u8>,
    pub roaming_standards: Vec<String>,
    pub overlapping_bssids: Vec<String>,
    pub overlap_severity: String,
    pub ap_uptime_secs: u64,
    #[serde(default)]
    pub last_seen_secs_ago: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiOverlapPair {
    pub band: String,
    pub bssid_a: String,
    pub ssid_a: String,
    pub channel_a: u16,
    pub width_a: u16,
    pub rssi_a: i32,
    pub bssid_b: String,
    pub ssid_b: String,
    pub channel_b: u16,
    pub width_b: u16,
    pub rssi_b: i32,
    pub overlap_type: String,
    pub overlap_mhz: f64,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiChannelScore {
    pub channel: u16,
    pub freq_mhz: u32,
    pub score: u8,
    pub co_channel_count: usize,
    pub adjacent_count: usize,
    pub strongest_interference_dbm: Option<i32>,
    pub is_dfs: bool,
    pub is_preferred: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiBandRecommendation {
    pub band: String,
    pub supported: bool,
    pub network_count: usize,
    pub overlap_count: usize,
    pub current_channel: Option<u16>,
    pub current_width_mhz: Option<u16>,
    pub current_score: Option<u8>,
    pub recommended_channel: u16,
    pub recommended_width_mhz: u16,
    pub recommended_score: u8,
    pub should_switch: bool,
    pub reason: String,
    pub channel_scores: Vec<WifiChannelScore>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiScanSnapshot {
    pub scanned_at: String,
    pub scan_triggered: bool,
    pub adapter: Option<WifiAdapterInfo>,
    pub adapters: Vec<WifiAdapterInfo>,
    pub networks: Vec<WifiNetworkEntry>,
    pub overlaps: Vec<WifiOverlapPair>,
    pub recommendations: Vec<WifiBandRecommendation>,
    pub status_note: Option<String>,
    #[serde(default)]
    pub retention_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledBrowser {
    pub id: String,
    pub name: String,
    pub exe_path: String,
    pub supports_incognito: bool,
    pub incognito_flag: String,
}
