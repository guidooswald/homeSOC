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

export interface ScanResult {
  cidr: string;
  started_at: string;
  finished_at: string;
  duration_ms: number;
  devices: DeviceInfo[];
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
}

export interface ProcessConnection {
  protocol: string;
  local_addr: string;
  local_port: number;
  remote_addr: string | null;
  remote_port: number | null;
  remote_hostname?: string | null;
  state: string;
}

export interface ProcessTrafficSample {
  ts_ms: number;
  rx_bps: number;
  tx_bps: number;
}

export interface ProcessTrafficInfo {
  pid: number;
  name: string;
  exe_path: string | null;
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
