export type TrustStatus = "unknown" | "safe" | "suspicious" | "untrusted";

export interface NetworkInterface {
  id: string;
  name: string;
  description: string;
  ip: string;
  prefix_len: number;
  cidr: string;
  mac: string | null;
  gateway: string | null;
  dns_servers: string[];
  is_up: boolean;
  is_virtual: boolean;
  is_default_recommended: boolean;
}

export type ScanProfile =
  | { mode: "quick" }
  | { mode: "standard" }
  | { mode: "custom"; ports: number[] };

export interface ScanRequest {
  cidr: string;
  interface_ip: string | null;
  gateway_ip: string | null;
  local_mac: string | null;
  profile: ScanProfile;
  timeout_ms: number | null;
}

export interface ScanProgress {
  stage: string;
  message: string;
  percent: number;
  hosts_found: number;
  hosts_enriched: number;
}

export interface TlsCertInfo {
  subject_cn: string | null;
  subject_org: string | null;
  issuer_cn: string | null;
  sans: string[];
  not_before: string;
  not_after: string;
  is_self_signed: boolean;
  is_expired: boolean;
}

export interface PortInfo {
  port: number;
  protocol: string;
  service: string;
  banner: string | null;
  http_status: number | null;
  http_server: string | null;
  http_title: string | null;
  tls: TlsCertInfo | null;
  risk_note: string | null;
}

export interface MdnsService {
  service_type: string;
  instance_name: string;
  hostname: string | null;
  port: number;
  txt: [string, string][];
}

export interface UpnpInfo {
  server: string | null;
  usn: string | null;
  location: string | null;
  friendly_name: string | null;
  manufacturer: string | null;
  model_name: string | null;
  model_number: string | null;
  device_type: string | null;
  serial_number: string | null;
  presentation_url: string | null;
}

export interface NetbiosInfo {
  computer_name: string | null;
  workgroup: string | null;
  names: string[];
}

export interface SecurityFinding {
  severity: "info" | "warning" | "high" | string;
  title: string;
  detail: string;
}

export interface DhcpFingerprint {
  mac: string;
  last_ip: string | null;
  hostname: string | null;
  vendor_class: string | null;
  param_req_list: number[];
  os_guess: string | null;
  device_guess: string | null;
  last_seen: string;
}

export interface UnicastMdnsProbe {
  hostname: string | null;
  device_model: string | null;
  friendly_name: string | null;
  os_guess: string | null;
  txt_records: [string, string][];
}

export interface DeviceInfo {
  id: string;
  ip: string;
  mac: string | null;
  vendor: string | null;
  is_randomized_mac: boolean;
  is_gateway: boolean;
  is_local_host: boolean;
  hostname: string | null;
  display_name: string;
  device_category: string;
  os_hint: string | null;
  latency_ms: number | null;
  ttl: number | null;
  open_ports: PortInfo[];
  mdns_hostname: string | null;
  mdns_services: MdnsService[];
  upnp: UpnpInfo | null;
  netbios: NetbiosInfo | null;
  dhcp?: DhcpFingerprint | null;
  unicast_mdns?: UnicastMdnsProbe | null;
  findings: SecurityFinding[];
  trust_status: TrustStatus;
  custom_name: string | null;
  custom_category?: string | null;
  notes: string | null;
  first_seen: string;
  last_seen: string;
  online: boolean;
}

export interface BaselineInfo {
  saved_at: string;
  cidr: string;
  device_count: number;
}

export interface DriftChange {
  device_id: string;
  device_name: string;
  ip: string;
  mac: string | null;
  kind: string;
  severity: "high" | "warning" | "info";
  title: string;
  detail: string;
}

export interface DriftReport {
  source: "baseline" | "previous_scan" | "none";
  baseline_saved_at: string | null;
  baseline_cidr: string | null;
  compared_at: string;
  total_changes: number;
  high_count: number;
  warning_count: number;
  info_count: number;
  new_devices: number;
  missing_devices: number;
  changed_devices: number;
  changes: DriftChange[];
}

export interface ScanResult {
  cidr: string;
  started_at: string;
  finished_at: string;
  duration_ms: number;
  devices: DeviceInfo[];
  drift?: DriftReport | null;
}

export interface BaselineSaveResult {
  info: BaselineInfo;
  scan: ScanResult | null;
}

export interface DeviceMetaUpdate {
  device_id: string;
  trust_status: TrustStatus;
  custom_name: string | null;
  custom_category?: string | null;
  notes: string | null;
}

export interface StoredDeviceRecord {
  id: string;
  trust_status: TrustStatus;
  custom_name: string | null;
  custom_category?: string | null;
  notes: string | null;
  first_seen: string;
  last_seen: string;
  last_ip: string | null;
  last_mac: string | null;
  last_vendor: string | null;
  last_display_name: string | null;
}

export interface InventoryInfo {
  path: string;
  record_count: number;
}

export interface ImportInventoryResult {
  imported_count: number;
  added_count: number;
  updated_count: number;
  total_records: number;
}

export interface HomeSocExportBundle {
  app: "HomeSOC";
  schema_version: 1;
  exported_at: string;
  cidr: string;
  inventory: StoredDeviceRecord[];
  scan_devices: DeviceInfo[];
}

export type TrafficWindow = 60 | 300 | 900 | 1800 | 3600;

export interface TrafficSample {
  ts_ms: number;
  rx_bps: number;
  tx_bps: number;
  rx_pps: number;
  tx_pps: number;
}

export interface CpuSample {
  ts_ms: number;
  total_pct: number;
  user_pct: number;
  kernel_pct: number;
}

export interface TrafficSnapshot {
  interface_name: string;
  window_secs: number;
  current_rx_bps: number;
  current_tx_bps: number;
  current_rx_pps: number;
  current_tx_pps: number;
  peak_rx_bps: number;
  peak_tx_bps: number;
  total_rx_bytes: number;
  total_tx_bytes: number;
  link_speed_bps: number | null;
  samples: TrafficSample[];
  current_cpu_pct?: number;
  current_user_pct?: number;
  current_kernel_pct?: number;
  peak_cpu_pct?: number;
  avg_cpu_pct?: number;
  cpu_cores?: number;
  cpu_samples?: CpuSample[];
}

export interface ProcessConnection {
  protocol: string;
  local_addr: string;
  local_port: number;
  remote_addr: string | null;
  remote_port: number | null;
  remote_hostname?: string | null;
  state: string;
  rx_bytes?: number;
  tx_bytes?: number;
  active?: boolean;
  last_seen_ms?: number | null;
}

export interface ProcessTrafficSample {
  ts_ms: number;
  rx_bps: number;
  tx_bps: number;
}

export interface ProcessRiskFactor {
  severity: "info" | "warning" | "high" | "critical";
  code: string;
  title: string;
  detail: string;
}

export type ProcessRating =
  | "verified"
  | "unverified"
  | "suspicious"
  | "malicious"
  | "system";

export type ProcessSignatureStatus =
  | "trusted"
  | "catalog_trusted"
  | "untrusted"
  | "unsigned"
  | "unavailable"
  | "pending";

export interface ProcessSecuritySummary {
  rating: ProcessRating;
  score: number;
  signature_status: ProcessSignatureStatus;
  signer: string | null;
  signature_detail: string | null;
  is_lotl_binary: boolean;
  suspicious_path: boolean;
  masquerading: boolean;
  online_checked: boolean;
  online_verdict: string | null;
  sha256: string | null;
  reasons: ProcessRiskFactor[];
}

export interface HashProviderResult {
  provider: string;
  display_name: string;
  status:
    | "malicious"
    | "suspicious"
    | "known_good"
    | "not_found"
    | "skipped"
    | "rate_limited"
    | "error";
  summary: string;
  detail: string | null;
  detections: number | null;
  total_engines: number | null;
  detection_pct: number | null;
  trust_score: number | null;
  tags: string[];
  permalink: string | null;
}

export interface ProcessHashCheckResult {
  pid: number;
  name: string;
  exe_path: string;
  file_size: number;
  sha256: string;
  checked_at: string;
  from_cache: boolean;
  security: ProcessSecuritySummary;
  providers: HashProviderResult[];
}

export interface ThreatIntelKeyStatus {
  has_virustotal_key: boolean;
  has_malwarebazaar_key: boolean;
}

export interface ThreatIntelKeysUpdate {
  virustotal_api_key?: string | null;
  malwarebazaar_auth_key?: string | null;
}

export interface ProcessServiceInfo {
  name: string;
  display_name: string;
}

export interface ProcessTrafficInfo {
  pid: number;
  name: string;
  exe_path: string | null;
  parent_pid?: number | null;
  parent_name?: string | null;
  services?: ProcessServiceInfo[];
  security?: ProcessSecuritySummary | null;
  alive: boolean;
  current_rx_bps: number;
  current_tx_bps: number;
  peak_rx_bps: number;
  peak_tx_bps: number;
  total_5m_rx_bytes: number;
  total_5m_tx_bytes: number;
  total_5m_bytes: number;
  window_rx_bytes: number;
  window_tx_bytes: number;
  window_total_bytes: number;
  tcp_count: number;
  udp_count: number;
  established_count: number;
  listen_count: number;
  connections: ProcessConnection[];
  samples: ProcessTrafficSample[];
}

export interface ProcessTrafficSnapshot {
  now_ms?: number;
  window_secs: number;
  uptime_secs: number;
  etw_active: boolean;
  etw_status: string | null;
  total_rx_bps: number;
  total_tx_bps: number;
  total_5m_rx_bytes: number;
  total_5m_tx_bytes: number;
  processes: ProcessTrafficInfo[];
}

export type ProcTrafficFilter = "none" | "localhost" | "intranet";

export interface DeepInvestigationRequest {
  device_id: string;
  ip: string;
  mac?: string | null;
  vendor?: string | null;
  hostname?: string | null;
  display_name?: string | null;
  os_hint?: string | null;
  is_gateway: boolean;
  is_randomized_mac: boolean;
  trust_status: TrustStatus;
  upnp?: UpnpInfo | null;
  netbios?: NetbiosInfo | null;
  mdns_services?: MdnsService[];
  gateway_ip?: string | null;
}

export interface DeepInvestigationProgress {
  device_id: string;
  stage: string;
  message: string;
  percent: number;
  ports_scanned: number;
  total_ports: number;
  open_ports_found: number;
  partial?: DeepInvestigationResult | null;
}

export interface SnmpInfo {
  sys_descr: string | null;
  sys_object_id: string | null;
  sys_name: string | null;
  sys_location: string | null;
  sys_contact: string | null;
}

export interface WsDiscoveryInfo {
  types: string[];
  scopes: string[];
  xaddrs: string[];
  endpoint_reference: string | null;
}

export interface SmbInfo {
  dialect: string;
  signing_required: boolean;
  signing_enabled: boolean;
  server_guid: string | null;
  os_guess: string | null;
}

export interface HttpDeepFingerprint {
  port: number;
  scheme: string;
  status: number | null;
  server: string | null;
  powered_by: string | null;
  www_authenticate: string | null;
  title: string | null;
  generator: string | null;
  location: string | null;
  cookie_names: string[];
  favicon_mmh3: number | null;
  favicon_sha256: string | null;
}

export interface OnlineMacLookup {
  mac_prefix: string | null;
  company: string | null;
  address: string | null;
  country: string | null;
  block_type: string | null;
  updated: string | null;
  is_rand: boolean;
  is_private: boolean;
}

export interface WebIntelItem {
  source: string;
  query: string;
  title: string;
  snippet: string;
  url: string | null;
}

export interface DeviceHypothesis {
  label: string;
  category: string;
  confidence: number;
  evidence: string[];
}

export interface PortInsight {
  port: number;
  protocol: string;
  best_guess: string;
  likely_usage: string;
  confidence: number;
  source: string;
  iana_service: string | null;
  iana_description: string | null;
  nmap_service: string | null;
  evidence: string[];
  web_sources: WebIntelItem[];
}

export interface DeepInvestigationResult {
  device_id: string;
  ip: string;
  started_at: string;
  finished_at: string;
  duration_ms: number;
  cancelled: boolean;
  ports_scanned: number;
  open_ports: PortInfo[];
  reverse_dns: string | null;
  ping_rtt_ms: number | null;
  ping_ttl: number | null;
  os_hint: string | null;
  netbios: NetbiosInfo | null;
  snmp: SnmpInfo | null;
  ws_discovery: WsDiscoveryInfo | null;
  smb: SmbInfo | null;
  http_fingerprints: HttpDeepFingerprint[];
  mac_lookup: OnlineMacLookup | null;
  web_intel: WebIntelItem[];
  hypotheses: DeviceHypothesis[];
  suggested_category: string | null;
  port_insights?: PortInsight[];
  gateway_ptr?: string | null;
  unicast_mdns?: UnicastMdnsProbe | null;
  dhcp?: DhcpFingerprint | null;
  findings: SecurityFinding[];
  probe_notes: string[];
}

export type WifiBand = "2.4ghz" | "5ghz" | "6ghz";
export type WifiScanMode = "once" | "1s" | "5s" | "10s";

export interface WifiAdapterInfo {
  guid: string;
  description: string;
  state: string;
  supported_phys: string[];
  supported_bands: string[];
  connected_ssid: string | null;
  connected_bssid: string | null;
  connected_channel: number | null;
  connected_band: string | null;
  connected_rssi_dbm: number | null;
  connected_signal_pct: number | null;
  connected_rx_kbps: number | null;
  connected_tx_kbps: number | null;
  connected_phy: string | null;
  connected_auth: string | null;
  connected_cipher: string | null;
}

export interface WifiNetworkEntry {
  id: string;
  ssid: string;
  hidden: boolean;
  bssid: string;
  vendor: string | null;
  is_randomized_mac: boolean;
  connected: boolean;
  band: string;
  channel: number;
  center_channel: number;
  primary_freq_mhz: number;
  center_freq_mhz: number;
  channel_width_mhz: number;
  freq_start_mhz: number;
  freq_end_mhz: number;
  rssi_dbm: number;
  signal_pct: number;
  phy_type: string;
  wifi_generation: string;
  bss_type: string;
  security: string;
  auth_suite: string | null;
  cipher_suite: string | null;
  pmf_status: string | null;
  wps_enabled: boolean;
  country_code: string | null;
  beacon_interval_ms: number;
  max_rate_mbps: number;
  bss_load_stations: number | null;
  channel_utilization_pct: number | null;
  roaming_standards: string[];
  overlapping_bssids: string[];
  overlap_severity: "none" | "adjacent" | "co-channel" | string;
  ap_uptime_secs: number;
  last_seen_secs_ago?: number;
}

export interface WifiOverlapPair {
  band: string;
  bssid_a: string;
  ssid_a: string;
  channel_a: number;
  width_a: number;
  rssi_a: number;
  bssid_b: string;
  ssid_b: string;
  channel_b: number;
  width_b: number;
  rssi_b: number;
  overlap_type: "co-channel" | "adjacent" | string;
  overlap_mhz: number;
  severity: "high" | "medium" | "low" | string;
}

export interface WifiChannelScore {
  channel: number;
  freq_mhz: number;
  score: number;
  co_channel_count: number;
  adjacent_count: number;
  strongest_interference_dbm: number | null;
  is_dfs: boolean;
  is_preferred: boolean;
}

export interface WifiBandRecommendation {
  band: string;
  supported: boolean;
  network_count: number;
  overlap_count: number;
  current_channel: number | null;
  current_width_mhz: number | null;
  current_score: number | null;
  recommended_channel: number;
  recommended_width_mhz: number;
  recommended_score: number;
  should_switch: boolean;
  reason: string;
  channel_scores: WifiChannelScore[];
}

export interface WifiScanSnapshot {
  scanned_at: string;
  scan_triggered: boolean;
  adapter: WifiAdapterInfo | null;
  adapters: WifiAdapterInfo[];
  networks: WifiNetworkEntry[];
  overlaps: WifiOverlapPair[];
  recommendations: WifiBandRecommendation[];
  status_note: string | null;
  retention_secs?: number;
}

export interface InstalledBrowser {
  id: string;
  name: string;
  exe_path: string;
  supports_incognito: boolean;
  incognito_flag: string;
}

export interface HostsFileEntry {
  ip: string;
  hostnames: string[];
  suspicious: boolean;
  reason: string | null;
}

export interface WatchdogHostContext {
  ip: string | null;
  mac: string | null;
  display_name: string | null;
  custom_name: string | null;
  dhcp_host: string | null;
  hostname: string | null;
  vendor: string | null;
  category: string | null;
  trust_status: string | null;
  is_randomized_mac?: boolean;
}

export interface ArpNeighborEntry {
  ip: string;
  mac: string;
  state: string;
  is_gateway: boolean;
  interface_index: number;
  vendor: string | null;
  display_name?: string | null;
  dhcp_host?: string | null;
  is_randomized_mac?: boolean;
}

export interface ArpDuplicateMac {
  mac: string;
  ips: string[];
  vendor: string | null;
}

export interface ArpGuardState {
  checked_at: string;
  interface_name: string | null;
  local_ip: string | null;
  gateway_ip: string | null;
  gateway_mac: string | null;
  expected_gateway_mac: string | null;
  baseline_source: string;
  neighbor_count: number;
  duplicate_macs: ArpDuplicateMac[];
  neighbors: ArpNeighborEntry[];
  status: "ok" | "warning" | "alert" | string;
}

export interface UpnpPortMapping {
  id: string;
  gateway_ip: string;
  gateway_name: string | null;
  control_url: string;
  service_type: string;
  protocol: string;
  external_port: number;
  internal_client: string;
  internal_port: number;
  enabled: boolean;
  description: string;
  lease_duration_secs: number;
  remote_host: string;
  is_new_vs_baseline: boolean;
  is_risky_port: boolean;
  risk_reason: string | null;
}

export interface UpnpIgdState {
  checked_at: string | null;
  gateway_ip: string | null;
  gateway_name: string | null;
  external_ip: string | null;
  control_url: string | null;
  service_type: string | null;
  available: boolean;
  status_message: string;
  mappings: UpnpPortMapping[];
}

export interface DnsCheckItem {
  domain: string;
  local_ips: string[];
  doh_ips: string[];
  doh_provider: string;
  matched: boolean;
  note: string;
}

export interface DnsVerifyResult {
  checked_at: string;
  doh_provider: string;
  nxdomain_hijacked: boolean;
  nxdomain_ips: string[];
  checks: DnsCheckItem[];
  summary: string;
  status: "ok" | "alert" | "error" | string;
}

export interface DnsGuardState {
  checked_at: string;
  interface_name: string | null;
  dns_servers: string[];
  expected_dns_servers: string[];
  vpn_active: boolean;
  vpn_interfaces: string[];
  hosts_path: string;
  hosts_sha256: string | null;
  expected_hosts_sha256: string | null;
  hosts_entry_count: number;
  hosts_entries: HostsFileEntry[];
  last_verify: DnsVerifyResult | null;
  status: "ok" | "warning" | "alert" | string;
}

export interface ObservedDhcpServer {
  server_ip: string;
  source: string;
  first_seen: string;
  last_seen: string;
  lease_count: number;
  offered_gateway: string | null;
  offered_dns: string[];
  expected: boolean;
}

export interface DhcpProbeResult {
  probed_at: string;
  offers: ObservedDhcpServer[];
  status: "ok" | "rogue_detected" | "unavailable" | string;
  message: string;
}

export interface DhcpGuardState {
  checked_at: string;
  adapter_dhcp_server: string | null;
  expected_dhcp_server: string | null;
  passive_listener_active: boolean;
  passive_listener_status: string | null;
  observed_servers: ObservedDhcpServer[];
  last_probe: DhcpProbeResult | null;
  status: "ok" | "warning" | "alert" | string;
}

export interface WatchdogAlert {
  id: string;
  fingerprint: string;
  category: string;
  severity: "high" | "warning" | "info" | string;
  title: string;
  detail: string;
  first_seen: string;
  last_seen: string;
  occurrences: number;
  acknowledged: boolean;
  ignored: boolean;
  active: boolean;
  hosts?: WatchdogHostContext[];
  likely_causes?: string[];
}

export interface WatchdogIgnoreRule {
  fingerprint: string;
  category: string;
  label: string;
  created_at: string;
}

export interface WatchdogSettings {
  toast_enabled: boolean;
  arp_poll_secs: number;
  upnp_poll_secs: number;
}

export interface WatchdogSnapshot {
  running: boolean;
  baseline_source: "baseline" | "auto_learned" | "none" | string;
  baseline_saved_at: string | null;
  last_fast_tick: string | null;
  last_upnp_tick: string | null;
  active_high_count: number;
  active_warning_count: number;
  unacked_count: number;
  arp: ArpGuardState;
  upnp: UpnpIgdState;
  dns: DnsGuardState;
  dhcp: DhcpGuardState;
  alerts: WatchdogAlert[];
  ignore_rules: WatchdogIgnoreRule[];
  settings: WatchdogSettings;
}

export interface DeleteUpnpMappingRequest {
  control_url: string;
  service_type: string;
  remote_host: string;
  external_port: number;
  protocol: string;
}
