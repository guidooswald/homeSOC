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
