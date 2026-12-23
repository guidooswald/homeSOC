import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  BaselineInfo,
  BaselineSaveResult,
  DeepInvestigationProgress,
  DeepInvestigationRequest,
  DeepInvestigationResult,
  DeleteUpnpMappingRequest,
  DeviceMetaUpdate,
  DhcpProbeResult,
  DnsVerifyResult,
  ImportInventoryResult,
  InstalledBrowser,
  InventoryInfo,
  NetworkInterface,
  ProcessHashCheckResult,
  ProcessTrafficSnapshot,
  ProcTrafficFilter,
  ScanProgress,
  ScanRequest,
  ScanResult,
  StoredDeviceRecord,
  ThreatIntelKeyStatus,
  ThreatIntelKeysUpdate,
  TrafficSnapshot,
  WatchdogSnapshot,
  WifiScanSnapshot,
} from "../types/network";

export type RuntimeMode = "tauri" | "web";

export function getRuntimeMode(): RuntimeMode {
  return isTauri() ? "tauri" : "web";
}

async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(init?.headers ?? {}),
      },
    });
  } catch {
    throw new Error(
      "Local backend not reachable. Start web mode with 'npm run web'."
    );
  }

  const text = await response.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!response.ok) {
    const errMsg =
      parsed &&
      typeof parsed === "object" &&
      "error" in parsed &&
      typeof (parsed as { error: unknown }).error === "string"
        ? (parsed as { error: string }).error
        : `HTTP ${response.status}: ${text || response.statusText}`;
    throw new Error(errMsg);
  }

  return parsed as T;
}

export async function listInterfaces(): Promise<NetworkInterface[]> {
  if (isTauri()) {
    return invoke<NetworkInterface[]>("list_interfaces");
  }
  return apiRequest<NetworkInterface[]>("/api/interfaces");
}

export async function startScan(request: ScanRequest): Promise<ScanResult> {
  if (isTauri()) {
    return invoke<ScanResult>("start_scan", { request });
  }
  return apiRequest<ScanResult>("/api/scan", {
    method: "POST",
    body: JSON.stringify(request),
  });
}

export async function cancelScan(): Promise<void> {
  if (isTauri()) {
    await invoke("cancel_scan");
    return;
  }
  await apiRequest<{ ok: boolean }>("/api/scan/cancel", { method: "POST" });
}

export async function updateDeviceMeta(update: DeviceMetaUpdate): Promise<void> {
  if (isTauri()) {
    await invoke("update_device_meta", { update });
    return;
  }
  await apiRequest<{ ok: boolean }>("/api/device/meta", {
    method: "POST",
    body: JSON.stringify(update),
  });
}

export async function getSavedInventory(): Promise<StoredDeviceRecord[]> {
  if (isTauri()) {
    return invoke<StoredDeviceRecord[]>("get_saved_inventory");
  }
  return apiRequest<StoredDeviceRecord[]>("/api/inventory");
}

export async function getInventoryInfo(): Promise<InventoryInfo> {
  if (isTauri()) {
    return invoke<InventoryInfo>("get_inventory_info");
  }
  return apiRequest<InventoryInfo>("/api/inventory/info");
}

export async function getLastScan(): Promise<ScanResult | null> {
  if (isTauri()) {
    return invoke<ScanResult | null>("get_last_scan");
  }
  return apiRequest<ScanResult | null>("/api/scan/last");
}

export async function importInventory(
  payload: unknown
): Promise<ImportInventoryResult> {
  if (isTauri()) {
    return invoke<ImportInventoryResult>("import_inventory", { payload });
  }
  return apiRequest<ImportInventoryResult>("/api/inventory/import", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function getTrafficHistory(
  interfaceName: string | null,
  windowSecs: number
): Promise<TrafficSnapshot> {
  if (isTauri()) {
    return invoke<TrafficSnapshot>("get_traffic_history", {
      interfaceName,
      windowSecs,
    });
  }
  const params = new URLSearchParams();
  if (interfaceName) params.set("interface", interfaceName);
  params.set("window", String(windowSecs));
  return apiRequest<TrafficSnapshot>(`/api/traffic?${params.toString()}`);
}

export async function getProcessTraffic(
  windowSecs: number,
  trafficFilter: ProcTrafficFilter = "none"
): Promise<ProcessTrafficSnapshot> {
  if (isTauri()) {
    return invoke<ProcessTrafficSnapshot>("get_process_traffic", {
      windowSecs,
      trafficFilter,
    });
  }
  const params = new URLSearchParams({
    window: String(windowSecs),
    traffic_filter: trafficFilter,
  });
  return apiRequest<ProcessTrafficSnapshot>(
    `/api/processes/traffic?${params.toString()}`
  );
}

export async function subscribeScanProgress(
  onProgress: (progress: ScanProgress) => void
): Promise<() => void> {
  if (isTauri()) {
    return listen<ScanProgress>("scan-progress", (event) => {
      onProgress(event.payload);
    });
  }

  const source = new EventSource("/api/scan/events");
  const handleProgress = (event: MessageEvent) => {
    try {
      const payload = JSON.parse(event.data) as ScanProgress;
      onProgress(payload);
    } catch {
      // Ignore malformed SSE chunks
    }
  };
  source.addEventListener("scan-progress", handleProgress as EventListener);
  return () => {
    source.removeEventListener("scan-progress", handleProgress as EventListener);
    source.close();
  };
}

export async function startDeepInvestigation(
  request: DeepInvestigationRequest
): Promise<DeepInvestigationResult> {
  if (isTauri()) {
    return invoke<DeepInvestigationResult>("start_deep_investigation", {
      request,
    });
  }
  return apiRequest<DeepInvestigationResult>("/api/investigate", {
    method: "POST",
    body: JSON.stringify(request),
  });
}

export async function cancelDeepInvestigation(deviceId: string): Promise<void> {
  if (isTauri()) {
    await invoke<boolean>("cancel_deep_investigation", { deviceId });
    return;
  }
  await apiRequest<{ ok: boolean }>("/api/investigate/cancel", {
    method: "POST",
    body: JSON.stringify({ device_id: deviceId }),
  });
}

export async function subscribeInvestigationProgress(
  onProgress: (progress: DeepInvestigationProgress) => void
): Promise<() => void> {
  if (isTauri()) {
    return listen<DeepInvestigationProgress>(
      "investigation-progress",
      (event) => {
        onProgress(event.payload);
      }
    );
  }

  const source = new EventSource("/api/investigate/events");
  const handleProgress = (event: MessageEvent) => {
    try {
      const payload = JSON.parse(event.data) as DeepInvestigationProgress;
      onProgress(payload);
    } catch {
      // Ignore malformed SSE chunks
    }
  };
  source.addEventListener(
    "investigation-progress",
    handleProgress as EventListener
  );
  return () => {
    source.removeEventListener(
      "investigation-progress",
      handleProgress as EventListener
    );
    source.close();
  };
}

export async function scanWifi(
  active = false,
  waitMs = 0
): Promise<WifiScanSnapshot> {
  if (isTauri()) {
    return invoke<WifiScanSnapshot>("scan_wifi", { active, waitMs });
  }
  const params = new URLSearchParams({
    active: active ? "true" : "false",
    wait_ms: String(waitMs),
  });
  return apiRequest<WifiScanSnapshot>(`/api/wifi/scan?${params.toString()}`);
}

export type AppTheme = "dark" | "bright";

export async function setWindowTheme(theme: AppTheme): Promise<void> {
  if (!isTauri()) return;
  await invoke("set_window_theme", { theme });
}

export async function listInstalledBrowsers(): Promise<InstalledBrowser[]> {
  if (isTauri()) {
    return invoke<InstalledBrowser[]>("list_installed_browsers");
  }
  return apiRequest<InstalledBrowser[]>("/api/browsers");
}

export async function openUrlInBrowser(
  url: string,
  browserId: string,
  incognito = false
): Promise<void> {
  if (isTauri()) {
    await invoke("open_url_in_browser", { url, browserId, incognito });
    return;
  }
  await apiRequest<{ ok: boolean }>("/api/open-url", {
    method: "POST",
    body: JSON.stringify({ url, browser_id: browserId, incognito }),
  });
}

export async function saveJsonFileNative(
  defaultName: string,
  content: string
): Promise<string | null> {
  if (!isTauri()) {
    throw new Error("saveJsonFileNative is only available in the native app");
  }
  return invoke<string | null>("save_json_file", {
    defaultName,
    content,
  });
}

export async function checkProcessHash(
  pid: number,
  forceRefresh = false
): Promise<ProcessHashCheckResult> {
  if (isTauri()) {
    return invoke<ProcessHashCheckResult>("check_process_hash", {
      pid,
      forceRefresh,
    });
  }
  return apiRequest<ProcessHashCheckResult>("/api/processes/hash-check", {
    method: "POST",
    body: JSON.stringify({ pid, force_refresh: forceRefresh }),
  });
}

export async function getProcessHashCache(
  pid: number
): Promise<ProcessHashCheckResult | null> {
  if (isTauri()) {
    return invoke<ProcessHashCheckResult | null>("get_process_hash_cache", {
      pid,
    });
  }
  return apiRequest<ProcessHashCheckResult | null>(
    `/api/processes/hash-cache?pid=${encodeURIComponent(String(pid))}`
  );
}

export async function getThreatIntelKeyStatus(): Promise<ThreatIntelKeyStatus> {
  if (isTauri()) {
    return invoke<ThreatIntelKeyStatus>("get_threat_intel_key_status");
  }
  return apiRequest<ThreatIntelKeyStatus>("/api/settings/threat-intel-keys");
}

export async function saveThreatIntelKeys(
  update: ThreatIntelKeysUpdate
): Promise<ThreatIntelKeyStatus> {
  if (isTauri()) {
    return invoke<ThreatIntelKeyStatus>("save_threat_intel_keys", { update });
  }
  return apiRequest<ThreatIntelKeyStatus>("/api/settings/threat-intel-keys", {
    method: "POST",
    body: JSON.stringify(update),
  });
}

export async function getBaselineInfo(): Promise<BaselineInfo | null> {
  if (isTauri()) {
    return invoke<BaselineInfo | null>("get_baseline_info");
  }
  return apiRequest<BaselineInfo | null>("/api/baseline");
}

export async function saveBaseline(
  scan: ScanResult | null = null
): Promise<BaselineSaveResult> {
  if (isTauri()) {
    return invoke<BaselineSaveResult>("save_baseline", { scan });
  }
  return apiRequest<BaselineSaveResult>("/api/baseline", {
    method: "POST",
    body: JSON.stringify({ scan }),
  });
}

export async function clearBaseline(): Promise<boolean> {
  if (isTauri()) {
    return invoke<boolean>("clear_baseline");
  }
  const res = await apiRequest<{ ok: boolean; cleared: boolean }>(
    "/api/baseline",
    { method: "DELETE" }
  );
  return res.cleared;
}

export async function getWatchdogSnapshot(): Promise<WatchdogSnapshot> {
  if (isTauri()) {
    return invoke<WatchdogSnapshot>("get_watchdog_snapshot");
  }
  return apiRequest<WatchdogSnapshot>("/api/watchdog");
}

export async function refreshWatchdog(
  includeUpnp = false
): Promise<WatchdogSnapshot> {
  if (isTauri()) {
    return invoke<WatchdogSnapshot>("refresh_watchdog", { includeUpnp });
  }
  return apiRequest<WatchdogSnapshot>("/api/watchdog/refresh", {
    method: "POST",
    body: JSON.stringify({ include_upnp: includeUpnp }),
  });
}

export async function verifyWatchdogDns(): Promise<DnsVerifyResult> {
  if (isTauri()) {
    return invoke<DnsVerifyResult>("verify_watchdog_dns");
  }
  return apiRequest<DnsVerifyResult>("/api/watchdog/verify-dns", {
    method: "POST",
  });
}

export async function probeWatchdogDhcp(): Promise<DhcpProbeResult> {
  if (isTauri()) {
    return invoke<DhcpProbeResult>("probe_watchdog_dhcp");
  }
  return apiRequest<DhcpProbeResult>("/api/watchdog/probe-dhcp", {
    method: "POST",
  });
}

export async function deleteUpnpMapping(
  request: DeleteUpnpMappingRequest
): Promise<WatchdogSnapshot> {
  if (isTauri()) {
    return invoke<WatchdogSnapshot>("delete_upnp_mapping", { request });
  }
  return apiRequest<WatchdogSnapshot>("/api/watchdog/upnp/delete", {
    method: "POST",
    body: JSON.stringify(request),
  });
}

export async function ackWatchdogAlert(id: string): Promise<WatchdogSnapshot> {
  if (isTauri()) {
    return invoke<WatchdogSnapshot>("ack_watchdog_alert", { id });
  }
  return apiRequest<WatchdogSnapshot>("/api/watchdog/alerts/ack", {
    method: "POST",
    body: JSON.stringify({ id }),
  });
}

export async function ignoreWatchdogAlert(
  id: string
): Promise<WatchdogSnapshot> {
  if (isTauri()) {
    return invoke<WatchdogSnapshot>("ignore_watchdog_alert", { id });
  }
  return apiRequest<WatchdogSnapshot>("/api/watchdog/alerts/ignore", {
    method: "POST",
    body: JSON.stringify({ id }),
  });
}

export async function removeWatchdogIgnore(
  fingerprint: string
): Promise<WatchdogSnapshot> {
  if (isTauri()) {
    return invoke<WatchdogSnapshot>("remove_watchdog_ignore", { fingerprint });
  }
  return apiRequest<WatchdogSnapshot>("/api/watchdog/alerts/unignore", {
    method: "POST",
    body: JSON.stringify({ fingerprint }),
  });
}

export async function clearWatchdogAlerts(): Promise<WatchdogSnapshot> {
  if (isTauri()) {
    return invoke<WatchdogSnapshot>("clear_watchdog_alerts");
  }
  return apiRequest<WatchdogSnapshot>("/api/watchdog/alerts/clear", {
    method: "POST",
  });
}

export async function setWatchdogToastEnabled(
  toastEnabled: boolean
): Promise<WatchdogSnapshot> {
  if (isTauri()) {
    return invoke<WatchdogSnapshot>("set_watchdog_settings", { toastEnabled });
  }
  return apiRequest<WatchdogSnapshot>("/api/watchdog/settings", {
    method: "POST",
    body: JSON.stringify({ toast_enabled: toastEnabled }),
  });
}

export const MICROSOFT_STORE_WEB_URL =
  "https://apps.microsoft.com/detail/9NFLDWLSMKF4";

export async function openMicrosoftStoreReview(): Promise<void> {
  if (isTauri()) {
    await invoke("open_microsoft_store_review");
    return;
  }
  try {
    await apiRequest<{ ok: boolean }>("/api/open-store-review", {
      method: "POST",
    });
  } catch {
    window.open(MICROSOFT_STORE_WEB_URL, "_blank", "noopener,noreferrer");
  }
}
