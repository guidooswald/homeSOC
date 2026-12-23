import {
  type CSSProperties,
  type PointerEvent as ReactPointerEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  type AppTheme,
  ackWatchdogAlert,
  cancelDeepInvestigation,
  cancelScan,
  clearBaseline,
  clearWatchdogAlerts,
  deleteUpnpMapping,
  getBaselineInfo,
  getInventoryInfo,
  getLastScan,
  getProcessTraffic,
  getRuntimeMode,
  getSavedInventory,
  getTrafficHistory,
  getWatchdogSnapshot,
  ignoreWatchdogAlert,
  importInventory,
  listInterfaces,
  openMicrosoftStoreReview,
  probeWatchdogDhcp,
  refreshWatchdog,
  removeWatchdogIgnore,
  saveBaseline,
  saveJsonFileNative,
  scanWifi,
  setWatchdogToastEnabled,
  setWindowTheme,
  startDeepInvestigation,
  startScan,
  subscribeInvestigationProgress,
  subscribeScanProgress,
  updateDeviceMeta,
  verifyWatchdogDns,
} from "./api/client";
import {
  BaselineInfo,
  DeepInvestigationProgress,
  DeepInvestigationResult,
  DeleteUpnpMappingRequest,
  DeviceInfo,
  DhcpProbeResult,
  DnsVerifyResult,
  HomeSocExportBundle,
  InventoryInfo,
  NetworkInterface,
  PortInfo,
  ProcessTrafficSnapshot,
  ProcTrafficFilter,
  ScanProfile,
  ScanProgress,
  ScanRequest,
  ScanResult,
  StoredDeviceRecord,
  TrafficSnapshot,
  TrafficWindow,
  TrustStatus,
  WatchdogSnapshot,
  WifiNetworkEntry,
  WifiScanMode,
  WifiScanSnapshot,
} from "./types/network";
import { ActiveView, HeaderBar, ProfileMode } from "./components/HeaderBar";
import { TrafficChart } from "./components/TrafficChart";
import { ProcessTrafficView } from "./components/ProcessTrafficView";
import { WifiRssiSample, WifiView } from "./components/WifiView";
import { WatchdogView } from "./components/WatchdogView";
import { TuiRail } from "./components/TuiRail";
import {
  DeviceTable,
  FilterKey,
  hasDeviceDrift,
  isLaaDevice,
  isMobileDevice,
  SortDir,
  SortKey,
} from "./components/DeviceTable";
import { DeviceDetailPanel } from "./components/DeviceDetailPanel";
import { UrlOpenProvider } from "./context/UrlOpenContext";
import { TuiTooltip } from "./components/TuiTooltip";
import { FIELD_EXPLANATIONS } from "./utils/explanations";

function parsePortsInput(text: string): number[] {
  const ports = new Set<number>();
  for (const raw of text.split(",")) {
    const part = raw.trim();
    if (!part) continue;
    if (part.includes("-")) {
      const [a, b] = part.split("-").map((n) => Number(n.trim()));
      if (!Number.isInteger(a) || !Number.isInteger(b) || a < 1 || b > 65535 || b < a || b - a > 2000) {
        throw new Error(`Invalid port range: "${part}"`);
      }
      for (let p = a; p <= b; p++) ports.add(p);
    } else {
      const p = Number(part);
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        throw new Error(`Invalid port: "${part}"`);
      }
      ports.add(p);
    }
  }
  if (ports.size === 0) {
    throw new Error("Enter at least one valid TCP port (e.g. 22,80,443)");
  }
  return Array.from(ports).sort((a, b) => a - b);
}

function ipToNum(ip: string): number {
  return ip
    .split(".")
    .reduce((acc, oct) => (acc << 8) + (parseInt(oct, 10) || 0), 0) >>> 0;
}

function applyMetaToDevice(
  d: DeviceInfo,
  trustStatus: TrustStatus,
  customName: string | null,
  customCategory: string | null,
  notes: string | null,
  detectedFallback?: string
): DeviceInfo {
  const nextDisplay =
    customName ||
    d.upnp?.friendly_name ||
    d.mdns_hostname?.replace(/\.local$/, "") ||
    d.netbios?.computer_name ||
    d.hostname ||
    (d.vendor ? `${d.vendor} (${d.ip})` : d.ip);
  const filteredFindings = d.findings.filter(
    (f) => f.title !== "Unclassified device" && f.title !== "Flagged by operator"
  );
  if (trustStatus === "unknown" && !d.is_gateway) {
    filteredFindings.unshift({
      severity: "info",
      title: "Unclassified device",
      detail: "Device has not been marked as Safe, Suspicious, or Untrusted yet.",
    });
  } else if (trustStatus === "suspicious" || trustStatus === "untrusted") {
    filteredFindings.unshift({
      severity: "high",
      title: "Flagged by operator",
      detail: `Device is currently marked as ${trustStatus}.`,
    });
  }
  return {
    ...d,
    trust_status: trustStatus,
    custom_name: customName,
    custom_category: customCategory,
    device_category: customCategory || detectedFallback || d.device_category,
    notes,
    display_name: nextDisplay,
    findings: filteredFindings,
  };
}

function deviceFromStoredRecord(rec: StoredDeviceRecord): DeviceInfo {
  const ip = rec.last_ip || "—";
  const display = rec.custom_name || rec.last_display_name || rec.last_vendor || rec.id;
  return applyMetaToDevice(
    {
      id: rec.id,
      ip,
      mac: rec.last_mac ?? (rec.id.includes(":") ? rec.id : null),
      vendor: rec.last_vendor,
      is_randomized_mac: false,
      is_gateway: false,
      is_local_host: false,
      hostname: null,
      display_name: display,
      device_category: rec.custom_category || "Saved Inventory",
      os_hint: null,
      latency_ms: null,
      ttl: null,
      open_ports: [],
      mdns_hostname: null,
      mdns_services: [],
      upnp: null,
      netbios: null,
      findings: [],
      trust_status: rec.trust_status,
      custom_name: rec.custom_name,
      custom_category: rec.custom_category ?? null,
      notes: rec.notes,
      first_seen: rec.first_seen,
      last_seen: rec.last_seen,
      online: false,
    },
    rec.trust_status,
    rec.custom_name,
    rec.custom_category ?? null,
    rec.notes
  );
}

function mergeInvestigationIntoDevice(
  d: DeviceInfo,
  result: DeepInvestigationResult
): DeviceInfo {
  const mergedPortsMap = new Map<number, PortInfo>();
  if (result.cancelled || result.ports_scanned < 65535) {
    for (const p of d.open_ports) mergedPortsMap.set(p.port, p);
  }
  for (const p of result.open_ports) {
    mergedPortsMap.set(p.port, p);
  }
  const mergedPorts = Array.from(mergedPortsMap.values()).sort(
    (a, b) => a.port - b.port
  );

  const resolvedHostname =
    d.hostname ||
    result.gateway_ptr ||
    result.dhcp?.hostname ||
    result.reverse_dns ||
    d.hostname;
  const resolvedMdnsHost =
    d.mdns_hostname || result.unicast_mdns?.hostname || d.mdns_hostname;
  const recoveredName =
    result.unicast_mdns?.friendly_name ||
    (resolvedMdnsHost ? resolvedMdnsHost.replace(/\.local$/i, "") : null) ||
    result.dhcp?.hostname ||
    result.gateway_ptr;
  const isFallbackLabel =
    !d.custom_name &&
    (d.display_name === d.ip ||
      d.display_name.includes(`(${d.ip})`) ||
      d.display_name.startsWith("Private / Randomized"));

  return {
    ...d,
    vendor: d.vendor || result.mac_lookup?.company || d.vendor,
    hostname: resolvedHostname,
    mdns_hostname: resolvedMdnsHost,
    display_name:
      isFallbackLabel && recoveredName ? recoveredName : d.display_name,
    os_hint: result.os_hint || d.os_hint,
    latency_ms: result.ping_rtt_ms ?? d.latency_ms,
    ttl: result.ping_ttl ?? d.ttl,
    netbios: result.netbios ?? d.netbios,
    dhcp: result.dhcp ?? d.dhcp,
    unicast_mdns: result.unicast_mdns ?? d.unicast_mdns,
    open_ports: mergedPorts,
    findings:
      result.findings.length > 0 || !result.cancelled
        ? result.findings
        : d.findings,
  };
}

const HOTKEY_FILTERS: Record<string, FilterKey> = {
  "1": "all",
  "2": "unknown",
  "3": "safe",
  "4": "flagged",
  "5": "ports",
  "6": "alerts",
  "7": "mobile",
  "8": "laa",
  "9": "drift",
};

export function App() {
  const runtimeMode = useMemo(() => getRuntimeMode(), []);
  const [theme, setTheme] = useState<AppTheme>(() => {
    try {
      return localStorage.getItem("homesoc.ui.theme") === "bright" ? "bright" : "dark";
    } catch {
      return "dark";
    }
  });
  const [interfaces, setInterfaces] = useState<NetworkInterface[]>([]);
  const [showVirtual, setShowVirtual] = useState(false);
  const [selectedIfaceId, setSelectedIfaceId] = useState("");
  const [cidr, setCidr] = useState("");
  const [profileMode, setProfileMode] = useState<ProfileMode>("quick");
  const [customPortsText, setCustomPortsText] = useState("22,80,443,445,3389,8080");

  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [inventoryInfo, setInventoryInfo] = useState<InventoryInfo | null>(null);
  const [baselineInfo, setBaselineInfo] = useState<BaselineInfo | null>(null);
  const [showLicenseModal, setShowLicenseModal] = useState(false);

  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [devices, setDevices] = useState<DeviceInfo[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const detectedCategoriesRef = useRef<Map<string, string>>(new Map());

  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<FilterKey>("all");
  const [sortBy, setSortBy] = useState<SortKey>("ip");
  const [sortDir, setSortDir] = useState<SortDir>("asc");
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const handleSortSelect = useCallback(
    (key: SortKey) => {
      if (key === sortBy) {
        setSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
      } else {
        setSortBy(key);
        setSortDir(key === "ports" ? "desc" : "asc");
      }
    },
    [sortBy]
  );

  const [railOpen, setRailOpen] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem("homesoc.ui.railOpen");
      return saved === null ? true : saved === "true";
    } catch {
      return true;
    }
  });
  const [lanInspectorWidth, setLanInspectorWidth] = useState<number>(() => {
    try {
      const raw = Number(localStorage.getItem("homesoc.ui.lanInspectorWidth"));
      return Number.isFinite(raw) && raw >= 260 && raw <= 1200 ? raw : 380;
    } catch {
      return 380;
    }
  });
  const [procInspectorWidth, setProcInspectorWidth] = useState<number>(() => {
    try {
      const isCustom = localStorage.getItem("homesoc.ui.procInspectorWidthCustom") === "1";
      const raw = Number(localStorage.getItem("homesoc.ui.procInspectorWidth"));
      if (Number.isFinite(raw) && raw >= 320 && raw <= 1400 && (isCustom || raw !== 600)) {
        return raw;
      }
      return 750;
    } catch {
      return 750;
    }
  });
  const [wifiInspectorWidth, setWifiInspectorWidth] = useState<number>(() => {
    try {
      const raw = Number(localStorage.getItem("homesoc.ui.wifiInspectorWidth"));
      return Number.isFinite(raw) && raw >= 320 && raw <= 1400 ? raw : 460;
    } catch {
      return 460;
    }
  });
  const [draggingSplit, setDraggingSplit] = useState(false);
  const muxRef = useRef<HTMLElement | null>(null);

  const [trafficOpen, setTrafficOpen] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem("homesoc.ui.trafficOpen");
      return saved === null ? true : saved === "true";
    } catch {
      return true;
    }
  });
  const [trafficHeight, setTrafficHeight] = useState<number>(() => {
    try {
      const raw = Number(localStorage.getItem("homesoc.ui.trafficHeight"));
      return Number.isFinite(raw) && raw >= 72 && raw <= 480 ? raw : 112;
    } catch {
      return 112;
    }
  });
  const [draggingTrafficSplit, setDraggingTrafficSplit] = useState(false);
  const [trafficWindow, setTrafficWindow] = useState<TrafficWindow>(() => {
    try {
      const raw = Number(localStorage.getItem("homesoc.ui.trafficWindow"));
      if (raw === 60 || raw === 300 || raw === 900 || raw === 1800 || raw === 3600) {
        return raw;
      }
      return 300;
    } catch {
      return 300;
    }
  });
  const [trafficScopeAll, setTrafficScopeAll] = useState(false);
  const [trafficSnapshot, setTrafficSnapshot] = useState<TrafficSnapshot | null>(null);
  const [trafficError, setTrafficError] = useState<string | null>(null);

  const [activeView, setActiveView] = useState<ActiveView>("lan");
  const [processWindow, setProcessWindow] = useState<TrafficWindow>(300);
  const [procTrafficFilter, setProcTrafficFilter] = useState<ProcTrafficFilter>(() => {
    try {
      const saved = localStorage.getItem("homesoc.ui.procTrafficFilter");
      if (saved === "none" || saved === "localhost" || saved === "intranet") {
        return saved;
      }
      if (localStorage.getItem("homesoc.ui.procExcludeLocal") === "true") {
        return "localhost";
      }
      return "none";
    } catch {
      return "none";
    }
  });
  const [processSnapshot, setProcessSnapshot] = useState<ProcessTrafficSnapshot | null>(null);
  const [watchdogSnapshot, setWatchdogSnapshot] = useState<WatchdogSnapshot | null>(null);
  const [watchdogError, setWatchdogError] = useState<string | null>(null);
  const [watchdogRefreshing, setWatchdogRefreshing] = useState(false);
  const [watchdogUpnpRefreshing, setWatchdogUpnpRefreshing] = useState(false);
  const [watchdogVerifyingDns, setWatchdogVerifyingDns] = useState(false);
  const [watchdogProbingDhcp, setWatchdogProbingDhcp] = useState(false);

  const pollWatchdog = useCallback(async () => {
    try {
      const snap = await getWatchdogSnapshot();
      setWatchdogSnapshot(snap);
      setWatchdogError(null);
    } catch (err) {
      setWatchdogError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void pollWatchdog();
    const intervalMs = activeView === "watchdog" ? 3000 : 6000;
    const id = window.setInterval(() => {
      void pollWatchdog();
    }, intervalMs);
    return () => window.clearInterval(id);
  }, [activeView, pollWatchdog]);

  const handleWatchdogRefresh = useCallback(async (includeUpnp = false) => {
    if (includeUpnp) {
      setWatchdogUpnpRefreshing(true);
    } else {
      setWatchdogRefreshing(true);
    }
    setWatchdogError(null);
    try {
      const snap = await refreshWatchdog(includeUpnp);
      setWatchdogSnapshot(snap);
    } catch (err) {
      setWatchdogError(err instanceof Error ? err.message : String(err));
    } finally {
      if (includeUpnp) {
        setWatchdogUpnpRefreshing(false);
      } else {
        setWatchdogRefreshing(false);
      }
    }
  }, []);

  const handleVerifyWatchdogDns = useCallback(async (): Promise<DnsVerifyResult | null> => {
    setWatchdogVerifyingDns(true);
    setWatchdogError(null);
    try {
      const res = await verifyWatchdogDns();
      await pollWatchdog();
      return res;
    } catch (err) {
      setWatchdogError(err instanceof Error ? err.message : String(err));
      return null;
    } finally {
      setWatchdogVerifyingDns(false);
    }
  }, [pollWatchdog]);

  const handleProbeWatchdogDhcp = useCallback(async (): Promise<DhcpProbeResult | null> => {
    setWatchdogProbingDhcp(true);
    setWatchdogError(null);
    try {
      const res = await probeWatchdogDhcp();
      await pollWatchdog();
      return res;
    } catch (err) {
      setWatchdogError(err instanceof Error ? err.message : String(err));
      return null;
    } finally {
      setWatchdogProbingDhcp(false);
    }
  }, [pollWatchdog]);

  const handleDeleteUpnpMapping = useCallback(async (req: DeleteUpnpMappingRequest) => {
    setWatchdogError(null);
    try {
      const snap = await deleteUpnpMapping(req);
      setWatchdogSnapshot(snap);
      setNotice(`Deleted UPnP forward ${req.protocol} :${req.external_port}.`);
    } catch (err) {
      setWatchdogError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const handleAckWatchdogAlert = useCallback(async (id: string) => {
    try {
      setWatchdogSnapshot(await ackWatchdogAlert(id));
    } catch (err) {
      setWatchdogError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const handleIgnoreWatchdogAlert = useCallback(async (id: string) => {
    try {
      setWatchdogSnapshot(await ignoreWatchdogAlert(id));
    } catch (err) {
      setWatchdogError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const handleRemoveWatchdogIgnore = useCallback(async (fp: string) => {
    try {
      setWatchdogSnapshot(await removeWatchdogIgnore(fp));
    } catch (err) {
      setWatchdogError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const handleClearWatchdogAcked = useCallback(async () => {
    try {
      setWatchdogSnapshot(await clearWatchdogAlerts());
    } catch (err) {
      setWatchdogError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const handleToggleWatchdogToast = useCallback(async (enabled: boolean) => {
    try {
      setWatchdogSnapshot(await setWatchdogToastEnabled(enabled));
    } catch (err) {
      setWatchdogError(err instanceof Error ? err.message : String(err));
    }
  }, []);
  const [processError, setProcessError] = useState<string | null>(null);

  const [wifiScanMode, setWifiScanMode] = useState<WifiScanMode>(() => {
    try {
      const saved = localStorage.getItem("homesoc.ui.wifiScanMode");
      if (saved === "once" || saved === "1s" || saved === "5s" || saved === "10s") {
        return saved;
      }
      return "5s";
    } catch {
      return "5s";
    }
  });
  const [wifiSnapshot, setWifiSnapshot] = useState<WifiScanSnapshot | null>(null);
  const [wifiError, setWifiError] = useState<string | null>(null);
  const [wifiScanning, setWifiScanning] = useState(false);
  const [wifiNextScanAtMs, setWifiNextScanAtMs] = useState<number | null>(null);
  const [selectedWifiBssid, setSelectedWifiBssid] = useState<string | null>(null);
  const [wifiSignalHistory, setWifiSignalHistory] = useState<Record<string, WifiRssiSample[]>>({});
  const wifiInFlightRef = useRef(false);
  const wifiPollTimerRef = useRef<number | null>(null);
  const activeViewRef = useRef(activeView);
  activeViewRef.current = activeView;
  const wifiScanModeRef = useRef(wifiScanMode);
  wifiScanModeRef.current = wifiScanMode;
  const wifiSeenCacheRef = useRef<
    Map<string, { entry: WifiNetworkEntry; lastSeenMs: number }>
  >(new Map());

  const [investigatingDeviceId, setInvestigatingDeviceId] = useState<string | null>(null);
  const [investigationProgress, setInvestigationProgress] =
    useState<DeepInvestigationProgress | null>(null);
  const [investigationsByDevice, setInvestigationsByDevice] = useState<
    Record<string, DeepInvestigationResult>
  >({});
  const [investigationError, setInvestigationError] = useState<{
    deviceId: string;
    message: string;
  } | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.trafficOpen", String(trafficOpen));
    } catch {
      // Ignore storage errors
    }
  }, [trafficOpen]);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.trafficHeight", String(Math.round(trafficHeight)));
    } catch {
      // Ignore storage errors
    }
  }, [trafficHeight]);

  const handleTrafficSplitterPointerDown = useCallback(
    (e: ReactPointerEvent<HTMLDivElement>) => {
      e.preventDefault();
      const startY = e.clientY;
      const startHeight = trafficHeight;
      setDraggingTrafficSplit(true);
      const prevCursor = document.body.style.cursor;
      const prevSelect = document.body.style.userSelect;
      document.body.style.cursor = "row-resize";
      document.body.style.userSelect = "none";

      const onMove = (moveEvent: PointerEvent) => {
        const delta = startY - moveEvent.clientY;
        const maxH = Math.max(160, Math.floor(window.innerHeight * 0.6));
        const clamped = Math.min(maxH, Math.max(72, startHeight + delta));
        setTrafficHeight(Math.round(clamped));
      };

      const onUp = () => {
        setDraggingTrafficSplit(false);
        document.body.style.cursor = prevCursor;
        document.body.style.userSelect = prevSelect;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onUp);
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    },
    [trafficHeight]
  );

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.trafficWindow", String(trafficWindow));
    } catch {
      // Ignore storage errors
    }
  }, [trafficWindow]);

  const selectedIfaceName = useMemo(
    () => interfaces.find((i) => i.id === selectedIfaceId)?.name ?? null,
    [interfaces, selectedIfaceId]
  );

  useEffect(() => {
    let active = true;
    const ifaceParam = trafficScopeAll || !selectedIfaceName ? "ALL" : selectedIfaceName;

    const poll = async () => {
      try {
        const snap = await getTrafficHistory(ifaceParam, trafficWindow);
        if (active) {
          setTrafficSnapshot(snap);
          setTrafficError(null);
        }
      } catch (err) {
        if (active) {
          setTrafficError(err instanceof Error ? err.message : String(err));
        }
      }
    };

    void poll();
    const id = window.setInterval(() => {
      void poll();
    }, 1000);

    return () => {
      active = false;
      window.clearInterval(id);
    };
  }, [selectedIfaceName, trafficScopeAll, trafficWindow]);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.procTrafficFilter", procTrafficFilter);
    } catch {
      // Ignore storage errors
    }
  }, [procTrafficFilter]);

  const refreshProcessTraffic = useCallback(async () => {
    try {
      const snap = await getProcessTraffic(processWindow, procTrafficFilter);
      setProcessSnapshot(snap);
      setProcessError(null);
    } catch (err) {
      setProcessError(err instanceof Error ? err.message : String(err));
    }
  }, [processWindow, procTrafficFilter]);

  useEffect(() => {
    void refreshProcessTraffic();
    if (activeView !== "processes") {
      return;
    }

    const id = window.setInterval(() => {
      void refreshProcessTraffic();
    }, 1000);

    return () => {
      window.clearInterval(id);
    };
  }, [activeView, refreshProcessTraffic]);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.theme", theme);
    } catch {
      // Ignore storage errors
    }
    if (theme === "bright") {
      document.documentElement.dataset.theme = "bright";
    } else {
      delete document.documentElement.dataset.theme;
    }
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute("content", theme === "bright" ? "#eae4d8" : "#1e1b17");
    }
    void setWindowTheme(theme).catch(() => {
      // Ignore when backend window is unavailable
    });
  }, [theme]);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.railOpen", String(railOpen));
    } catch {
      // Ignore storage errors
    }
  }, [railOpen]);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.lanInspectorWidth", String(Math.round(lanInspectorWidth)));
    } catch {
      // Ignore storage errors
    }
  }, [lanInspectorWidth]);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.wifiScanMode", wifiScanMode);
    } catch {
      // Ignore storage errors
    }
  }, [wifiScanMode]);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.wifiInspectorWidth", String(Math.round(wifiInspectorWidth)));
    } catch {
      // Ignore storage errors
    }
  }, [wifiInspectorWidth]);

  const runWifiScan = useCallback(async (active: boolean, waitMs: number) => {
    if (wifiInFlightRef.current) return;
    wifiInFlightRef.current = true;
    setWifiScanning(true);
    setWifiNextScanAtMs(null);
    const startedAt = Date.now();
    try {
      const rawSnap = await scanWifi(active, waitMs);
      const nowMs = Date.now();
      const cache = wifiSeenCacheRef.current;

      let effectiveSnap: WifiScanSnapshot;
      if (typeof rawSnap.retention_secs === "number") {
        // Authoritative backend retention active: mirror into fallback ref cleanly
        cache.clear();
        for (const net of rawSnap.networks) {
          const ageMs = (net.last_seen_secs_ago ?? 0) * 1000;
          cache.set(net.bssid, { entry: net, lastSeenMs: Math.max(0, nowMs - ageMs) });
        }
        effectiveSnap = rawSnap;
      } else {
        // Fallback retention (>60s) when talking to a pre-update server process
        const retentionMs = 60_000;
        const connectedLower = rawSnap.adapter?.connected_bssid?.toLowerCase() ?? null;
        for (const net of rawSnap.networks) {
          cache.set(net.bssid, {
            entry: { ...net, last_seen_secs_ago: 0 },
            lastSeenMs: nowMs,
          });
        }
        for (const [bssid, cached] of cache.entries()) {
          if (nowMs - cached.lastSeenMs > retentionMs) {
            cache.delete(bssid);
          }
        }
        const mergedNetworks = Array.from(cache.values())
          .map(({ entry, lastSeenMs }) => ({
            ...entry,
            connected: connectedLower !== null ? entry.bssid === connectedLower : entry.connected,
            last_seen_secs_ago: Math.floor((nowMs - lastSeenMs) / 1000),
          }))
          .sort(
            (a, b) =>
              Number(b.connected) - Number(a.connected) ||
              b.rssi_dbm - a.rssi_dbm ||
              a.ssid.toLowerCase().localeCompare(b.ssid.toLowerCase())
          );
        effectiveSnap = {
          ...rawSnap,
          retention_secs: 60,
          networks: mergedNetworks,
          status_note: mergedNetworks.length > 0 ? null : rawSnap.status_note,
        };
      }

      setWifiSnapshot(effectiveSnap);
      setWifiError(null);
      const activeBssids = new Set(effectiveSnap.networks.map((n) => n.bssid));
      setWifiSignalHistory((prev) => {
        const next: Record<string, WifiRssiSample[]> = {};
        for (const [bssid, samples] of Object.entries(prev)) {
          if (activeBssids.has(bssid)) {
            next[bssid] = samples;
          }
        }
        for (const net of effectiveSnap.networks) {
          if ((net.last_seen_secs_ago ?? 0) === 0 || !next[net.bssid]) {
            const existing = next[net.bssid] ?? [];
            const updated = [...existing, { ts_ms: nowMs, rssi_dbm: net.rssi_dbm }];
            next[net.bssid] =
              updated.length > 60 ? updated.slice(updated.length - 60) : updated;
          }
        }
        return next;
      });
      setSelectedWifiBssid((prev) => {
        if (prev && effectiveSnap.networks.some((n) => n.bssid === prev)) return prev;
        return effectiveSnap.networks[0]?.bssid ?? null;
      });
    } catch (err) {
      setWifiError(err instanceof Error ? err.message : String(err));
    } finally {
      const elapsed = Date.now() - startedAt;
      if (elapsed < 220) {
        await new Promise((resolve) => window.setTimeout(resolve, 220 - elapsed));
      }
      wifiInFlightRef.current = false;
      setWifiScanning(false);

      if (wifiPollTimerRef.current !== null) {
        window.clearTimeout(wifiPollTimerRef.current);
        wifiPollTimerRef.current = null;
      }

      const mode = wifiScanModeRef.current;
      if (activeViewRef.current === "wifi" && mode !== "once") {
        const intervalMs = mode === "1s" ? 1000 : mode === "5s" ? 5000 : 10000;
        setWifiNextScanAtMs(Date.now() + intervalMs);
        wifiPollTimerRef.current = window.setTimeout(() => {
          wifiPollTimerRef.current = null;
          void runWifiScan(true, 0);
        }, intervalMs);
      } else {
        setWifiNextScanAtMs(null);
      }
    }
  }, []);

  useEffect(() => {
    if (wifiPollTimerRef.current !== null) {
      window.clearTimeout(wifiPollTimerRef.current);
      wifiPollTimerRef.current = null;
    }

    if (activeView !== "wifi") {
      setWifiNextScanAtMs(null);
      return;
    }

    void runWifiScan(true, wifiSnapshot ? 0 : 900);

    return () => {
      if (wifiPollTimerRef.current !== null) {
        window.clearTimeout(wifiPollTimerRef.current);
        wifiPollTimerRef.current = null;
      }
    };
  }, [activeView, wifiScanMode, runWifiScan]);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.procInspectorWidth", String(Math.round(procInspectorWidth)));
    } catch {
      // Ignore storage errors
    }
  }, [procInspectorWidth]);

  const handleSplitterPointerDown = useCallback(
    (e: ReactPointerEvent<HTMLDivElement>) => {
      e.preventDefault();
      setDraggingSplit(true);
      const prevCursor = document.body.style.cursor;
      const prevSelect = document.body.style.userSelect;
      document.body.style.cursor = "col-resize";
      document.body.style.userSelect = "none";

      const onMove = (moveEvent: PointerEvent) => {
        const container = muxRef.current;
        if (!container) return;
        const rect = container.getBoundingClientRect();
        if (activeView === "processes" || activeView === "wifi") {
          const maxInspector = Math.max(320, rect.width - 360);
          const nextWidth = rect.right - moveEvent.clientX;
          const clamped = Math.min(maxInspector, Math.max(320, nextWidth));
          if (activeView === "wifi") {
            setWifiInspectorWidth(Math.round(clamped));
          } else {
            const rounded = Math.round(clamped);
            setProcInspectorWidth(rounded);
            try {
              localStorage.setItem("homesoc.ui.procInspectorWidth", String(rounded));
              localStorage.setItem("homesoc.ui.procInspectorWidthCustom", "1");
            } catch {
              // Ignore storage errors
            }
          }
          return;
        }
        const railWidth = railOpen ? 196 : 0;
        const maxInspector = Math.max(260, rect.width - railWidth - 320);
        const nextWidth = rect.right - moveEvent.clientX;
        const clamped = Math.min(maxInspector, Math.max(260, nextWidth));
        setLanInspectorWidth(Math.round(clamped));
      };

      const onUp = () => {
        setDraggingSplit(false);
        document.body.style.cursor = prevCursor;
        document.body.style.userSelect = prevSelect;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onUp);
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    },
    [activeView, railOpen]
  );

  const loadInterfaces = useCallback(async () => {
    try {
      const list = await listInterfaces();
      setInterfaces(list);
      const preferred =
        list.find((i) => i.is_default_recommended) ||
        list.find((i) => !i.is_virtual) ||
        list[0];
      if (preferred) {
        setSelectedIfaceId(preferred.id);
        setCidr(preferred.cidr);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const refreshInventoryInfo = useCallback(async () => {
    try {
      const info = await getInventoryInfo();
      setInventoryInfo(info);
    } catch {
      // Ignore if backend is still starting or running an older server build
    }
  }, []);

  const handleLoadSaved = useCallback(
    async (silent = false) => {
      if (!silent) {
        setError(null);
        setNotice(null);
      }
      try {
        const [lastScan, savedInventory] = await Promise.all([
          getLastScan().catch(() => null),
          getSavedInventory().catch(() => [] as StoredDeviceRecord[]),
        ]);
        await refreshInventoryInfo();

        if (lastScan && lastScan.devices.length > 0) {
          for (const d of lastScan.devices) {
            if (!d.custom_category) {
              detectedCategoriesRef.current.set(d.id, d.device_category);
            }
          }
          setScanResult(lastScan);
          setDevices(lastScan.devices);
          setSelectedDeviceId((prev) =>
            prev && lastScan.devices.some((d) => d.id === prev)
              ? prev
              : lastScan.devices[0].id
          );
          if (!silent) {
            setNotice(
              `Loaded ${lastScan.devices.length} device(s) and latest metadata from last local scan.`
            );
          }
        } else if (savedInventory.length > 0) {
          const hydrated = savedInventory.map(deviceFromStoredRecord);
          setDevices(hydrated);
          setSelectedDeviceId((prev) =>
            prev && hydrated.some((d) => d.id === prev) ? prev : hydrated[0].id
          );
          if (!silent) {
            setNotice(
              `Loaded ${hydrated.length} saved device(s) from local inventory.json.`
            );
          }
        } else if (!silent) {
          setNotice("No saved local scan or inventory found yet.");
        }
      } catch (err) {
        if (!silent) {
          setError(err instanceof Error ? err.message : String(err));
        }
      }
    },
    [refreshInventoryInfo]
  );

  useEffect(() => {
    loadInterfaces();
    void handleLoadSaved(true);
    getBaselineInfo()
      .then((info) => setBaselineInfo(info))
      .catch(() => {});
  }, [loadInterfaces, handleLoadSaved]);

  // Auto-hide the scan completion progress bar 25s after the scan finishes
  useEffect(() => {
    if (scanning || !progress) return;
    const timer = window.setTimeout(() => {
      setProgress(null);
    }, 25_000);
    return () => window.clearTimeout(timer);
  }, [scanning, progress]);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;
    subscribeScanProgress((prog) => {
      if (active) setProgress(prog);
    }).then((fn) => {
      if (active) {
        unlisten = fn;
      } else {
        fn();
      }
    });
    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;
    subscribeInvestigationProgress((prog) => {
      if (!active) return;
      setInvestigationProgress(prog);
      const snap = prog.partial;
      if (snap) {
        setInvestigationsByDevice((prev) => ({
          ...prev,
          [prog.device_id]: snap,
        }));
        setDevices((prev) =>
          prev.map((d) =>
            d.id === prog.device_id ? mergeInvestigationIntoDevice(d, snap) : d
          )
        );
      }
    }).then((fn) => {
      if (active) {
        unlisten = fn;
      } else {
        fn();
      }
    });
    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, []);

  const handleSelectIface = (id: string) => {
    setSelectedIfaceId(id);
    const iface = interfaces.find((i) => i.id === id);
    if (iface) {
      setCidr(iface.cidr);
    }
  };

  const handleStartScan = async () => {
    setError(null);
    let profile: ScanProfile;
    try {
      if (profileMode === "quick") {
        profile = { mode: "quick" };
      } else if (profileMode === "standard") {
        profile = { mode: "standard" };
      } else {
        profile = { mode: "custom", ports: parsePortsInput(customPortsText) };
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return;
    }

    const iface = interfaces.find((i) => i.id === selectedIfaceId);
    const request: ScanRequest = {
      cidr: cidr.trim(),
      interface_ip: iface?.ip ?? null,
      gateway_ip: iface?.gateway ?? null,
      local_mac: iface?.mac ?? null,
      profile,
      timeout_ms: 350,
    };

    setScanning(true);
    setProgress({
      stage: "init",
      message: `Starting scan on ${request.cidr}...`,
      percent: 3,
      hosts_found: 0,
      hosts_enriched: 0,
    });

    try {
      const result = await startScan(request);
      for (const d of result.devices) {
        if (!d.custom_category) {
          detectedCategoriesRef.current.set(d.id, d.device_category);
        }
      }
      setScanResult(result);
      setDevices(result.devices);
      if (
        result.devices.length > 0 &&
        (!selectedDeviceId || !result.devices.some((d) => d.id === selectedDeviceId))
      ) {
        setSelectedDeviceId(result.devices[0].id);
      }
      await refreshInventoryInfo();
      getBaselineInfo()
        .then((info) => setBaselineInfo(info))
        .catch(() => {});
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!msg.toLowerCase().includes("cancelled")) {
        setError(msg);
      }
    } finally {
      setScanning(false);
    }
  };

  const handleCancelScan = async () => {
    try {
      await cancelScan();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleUpdateMeta = async (
    deviceId: string,
    trustStatus: TrustStatus,
    customName: string | null,
    customCategory: string | null,
    notes: string | null
  ) => {
    await updateDeviceMeta({
      device_id: deviceId,
      trust_status: trustStatus,
      custom_name: customName,
      custom_category: customCategory,
      notes,
    });

    setDevices((prev) =>
      prev.map((d) => {
        if (d.id !== deviceId) return d;
        const detectedFallback =
          detectedCategoriesRef.current.get(d.id) ??
          (!d.custom_category ? d.device_category : "Unknown");
        if (!d.custom_category) {
          detectedCategoriesRef.current.set(d.id, d.device_category);
        }
        return applyMetaToDevice(
          d,
          trustStatus,
          customName,
          customCategory,
          notes,
          detectedFallback
        );
      })
    );
    await refreshInventoryInfo();
  };

  const handleUpdateCategory = async (
    deviceId: string,
    customCategory: string | null
  ) => {
    const target = devices.find((d) => d.id === deviceId);
    if (!target) return;
    await handleUpdateMeta(
      deviceId,
      target.trust_status,
      target.custom_name ?? null,
      customCategory,
      target.notes ?? null
    );
  };

  const handleStartDeepInvestigation = async (device: DeviceInfo) => {
    if (investigatingDeviceId !== null) return;
    setInvestigatingDeviceId(device.id);
    setInvestigationError(null);
    setInvestigationProgress({
      device_id: device.id,
      stage: "protocol_probes",
      message: `Probing SNMP, WS-Discovery, SMB2, ICMP, PTR & mobile signals on ${device.ip}...`,
      percent: 2,
      ports_scanned: 0,
      total_ports: 65535,
      open_ports_found: 0,
    });

    try {
      const selectedIface = interfaces.find((i) => i.id === selectedIfaceId);
      const result = await startDeepInvestigation({
        device_id: device.id,
        ip: device.ip,
        mac: device.mac,
        vendor: device.vendor,
        hostname: device.hostname,
        display_name: device.display_name,
        os_hint: device.os_hint,
        is_gateway: device.is_gateway,
        is_randomized_mac: device.is_randomized_mac,
        trust_status: device.trust_status,
        upnp: device.upnp,
        netbios: device.netbios,
        mdns_services: device.mdns_services,
        gateway_ip: selectedIface?.gateway ?? null,
      });

      setInvestigationsByDevice((prev) => ({
        ...prev,
        [device.id]: result,
      }));

      setDevices((prev) =>
        prev.map((d) =>
          d.id === device.id ? mergeInvestigationIntoDevice(d, result) : d
        )
      );
    } catch (err) {
      setInvestigationError({
        deviceId: device.id,
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setInvestigatingDeviceId(null);
    }
  };

  const handleCancelDeepInvestigation = async (deviceId: string) => {
    try {
      await cancelDeepInvestigation(deviceId);
    } catch (err) {
      setInvestigationError({
        deviceId,
        message: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const filteredDevices = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = devices.filter((d) => {
      if (filter === "safe" && d.trust_status !== "safe") return false;
      if (filter === "unknown" && d.trust_status !== "unknown") return false;
      if (
        filter === "flagged" &&
        d.trust_status !== "suspicious" &&
        d.trust_status !== "untrusted"
      ) {
        return false;
      }
      if (filter === "ports" && d.open_ports.length === 0) return false;
      if (
        filter === "alerts" &&
        !d.findings.some((f) => f.severity === "high" || f.severity === "warning")
      ) {
        return false;
      }
      if (filter === "mobile" && !isMobileDevice(d)) return false;
      if (filter === "laa" && !isLaaDevice(d)) return false;
      if (filter === "drift" && !hasDeviceDrift(d)) return false;

      if (!q) return true;
      const hay = [
        d.ip,
        d.mac ?? "",
        d.vendor ?? "",
        d.display_name,
        d.device_category,
        d.hostname ?? "",
        d.mdns_hostname ?? "",
        d.netbios?.computer_name ?? "",
        d.upnp?.friendly_name ?? "",
        d.upnp?.manufacturer ?? "",
        d.dhcp?.hostname ?? "",
        d.dhcp?.vendor_class ?? "",
        d.dhcp?.device_guess ?? "",
        d.unicast_mdns?.device_model ?? "",
        d.unicast_mdns?.friendly_name ?? "",
        d.is_randomized_mac ? "laa randomized" : "",
        ...d.open_ports.map((p) => `${p.port} ${p.service} ${p.http_title ?? ""}`),
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });

    const trustRank: Record<TrustStatus, number> = {
      untrusted: 0,
      suspicious: 1,
      unknown: 2,
      safe: 3,
    };

    const dir = sortDir === "asc" ? 1 : -1;
    list.sort((a, b) => {
      if (sortBy === "ports") {
        return (
          (a.open_ports.length - b.open_ports.length) * dir ||
          ipToNum(a.ip) - ipToNum(b.ip)
        );
      }
      if (sortBy === "trust") {
        return (
          (trustRank[a.trust_status] - trustRank[b.trust_status]) * dir ||
          ipToNum(a.ip) - ipToNum(b.ip)
        );
      }
      if (sortBy === "vendor") {
        const av = a.vendor ?? "";
        const bv = b.vendor ?? "";
        if (!av && bv) return 1;
        if (av && !bv) return -1;
        return av.localeCompare(bv) * dir || ipToNum(a.ip) - ipToNum(b.ip);
      }
      return (ipToNum(a.ip) - ipToNum(b.ip)) * dir;
    });
    return list;
  }, [devices, filter, search, sortBy, sortDir]);

  const selectedDevice = useMemo(
    () => devices.find((d) => d.id === selectedDeviceId) ?? null,
    [devices, selectedDeviceId]
  );

  const selfIps = useMemo(() => {
    const set = new Set<string>();
    for (const iface of interfaces) {
      if (iface.ip) set.add(iface.ip.trim().toLowerCase());
    }
    for (const d of devices) {
      if (d.is_local_host && d.ip) set.add(d.ip.trim().toLowerCase());
    }
    return set;
  }, [interfaces, devices]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const isEditing =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target instanceof HTMLSelectElement ||
        Boolean(target?.isContentEditable);

      if (e.key === "Escape") {
        if (showLicenseModal) {
          setShowLicenseModal(false);
        } else if (isEditing && target) {
          target.blur();
        } else if (activeView === "lan" && search) {
          setSearch("");
        }
        return;
      }

      if (isEditing || e.ctrlKey || e.metaKey || e.altKey) return;

      if (e.key.toLowerCase() === "t") {
        e.preventDefault();
        setTrafficOpen((prev) => !prev);
        return;
      }

      if (e.key.toLowerCase() === "p") {
        e.preventDefault();
        setActiveView((prev) => (prev === "processes" ? "lan" : "processes"));
        return;
      }

      if (e.key.toLowerCase() === "w") {
        e.preventDefault();
        setActiveView((prev) => (prev === "wifi" ? "lan" : "wifi"));
        return;
      }

      if (e.key.toLowerCase() === "g") {
        e.preventDefault();
        setActiveView((prev) => (prev === "watchdog" ? "lan" : "watchdog"));
        return;
      }

      if (activeView !== "lan") return;

      if (e.key === "/") {
        e.preventDefault();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
        return;
      }

      if (HOTKEY_FILTERS[e.key]) {
        setFilter(HOTKEY_FILTERS[e.key]);
        return;
      }

      if (e.key.toLowerCase() === "r") {
        e.preventDefault();
        void handleLoadSaved(false);
        return;
      }

      if (e.key.toLowerCase() === "b") {
        e.preventDefault();
        setRailOpen((prev) => !prev);
        return;
      }

      if (
        (e.key === "j" || e.key === "ArrowDown") &&
        filteredDevices.length > 0
      ) {
        e.preventDefault();
        const idx = filteredDevices.findIndex((d) => d.id === selectedDeviceId);
        const nextIdx = idx < 0 ? 0 : Math.min(idx + 1, filteredDevices.length - 1);
        setSelectedDeviceId(filteredDevices[nextIdx].id);
        return;
      }

      if (
        (e.key === "k" || e.key === "ArrowUp") &&
        filteredDevices.length > 0
      ) {
        e.preventDefault();
        const idx = filteredDevices.findIndex((d) => d.id === selectedDeviceId);
        const prevIdx = idx <= 0 ? 0 : idx - 1;
        setSelectedDeviceId(filteredDevices[prevIdx].id);
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [activeView, filteredDevices, selectedDeviceId, search, showLicenseModal, handleLoadSaved]);

  const handleSaveBaseline = async () => {
    setError(null);
    setNotice(null);
    try {
      const targetScan: ScanResult | null =
        scanResult ??
        (devices.length > 0
          ? {
              cidr: cidr || "LAN",
              started_at: new Date().toISOString(),
              finished_at: new Date().toISOString(),
              duration_ms: 0,
              devices,
            }
          : null);
      const res = await saveBaseline(targetScan);
      setBaselineInfo(res.info);
      if (res.scan) {
        setScanResult(res.scan);
        setDevices(res.scan.devices);
      }
      setNotice(
        `Saved LAN baseline (${res.info.device_count} host(s) on ${res.info.cidr}). Future scans will flag any drift against this snapshot.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleClearBaseline = async () => {
    setError(null);
    setNotice(null);
    try {
      await clearBaseline();
      setBaselineInfo(null);
      setNotice("Cleared saved LAN baseline. Future scans will compare against the previous scan.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExportJson = async () => {
    setError(null);
    try {
      const savedInventory = await getSavedInventory();
      const payload: HomeSocExportBundle = {
        app: "HomeSOC",
        schema_version: 1,
        exported_at: new Date().toISOString(),
        cidr: scanResult?.cidr ?? cidr,
        inventory: savedInventory,
        scan_devices: devices,
      };
      const jsonText = JSON.stringify(payload, null, 2);
      const defaultName = `homesoc-backup-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.json`;

      if (getRuntimeMode() === "tauri") {
        const savedPath = await saveJsonFileNative(defaultName, jsonText);
        if (!savedPath) {
          return;
        }
        setNotice(
          `Exported ${savedInventory.length} inventory record(s) and ${devices.length} scanned device(s) to ${savedPath}.`
        );
        return;
      }

      const blob = new Blob([jsonText], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = defaultName;
      a.click();
      URL.revokeObjectURL(url);
      setNotice(
        `Exported ${savedInventory.length} inventory record(s) and ${devices.length} scanned device(s).`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleImportJson = async (file: File) => {
    setError(null);
    setNotice(null);
    try {
      const text = await file.text();
      const parsed: unknown = JSON.parse(text);
      const result = await importInventory(parsed);
      const [savedRecords] = await Promise.all([
        getSavedInventory(),
        refreshInventoryInfo(),
      ]);
      const byId = new Map(savedRecords.map((r) => [r.id.toUpperCase(), r]));

      if (devices.length > 0) {
        setDevices((prev) =>
          prev.map((d) => {
            const rec = byId.get(d.id.toUpperCase());
            if (!rec) return d;
            const fallback = detectedCategoriesRef.current.get(d.id) ?? d.device_category;
            return applyMetaToDevice(
              d,
              rec.trust_status,
              rec.custom_name,
              rec.custom_category ?? null,
              rec.notes,
              fallback
            );
          })
        );
      } else {
        const parsedObj =
          parsed && typeof parsed === "object" && !Array.isArray(parsed)
            ? (parsed as Record<string, unknown>)
            : null;
        const importedScanDevices = Array.isArray(parsedObj?.scan_devices)
          ? (parsedObj.scan_devices as DeviceInfo[])
          : Array.isArray(parsedObj?.devices)
            ? (parsedObj.devices as DeviceInfo[])
            : [];

        if (importedScanDevices.length > 0) {
          const hydrated = importedScanDevices.map((d) => {
            const rec = byId.get(d.id.toUpperCase());
            const base = { ...d, online: false };
            if (!d.custom_category) {
              detectedCategoriesRef.current.set(d.id, d.device_category);
            }
            return rec
              ? applyMetaToDevice(
                  base,
                  rec.trust_status,
                  rec.custom_name,
                  rec.custom_category ?? null,
                  rec.notes,
                  d.device_category
                )
              : base;
          });
          setDevices(hydrated);
          setSelectedDeviceId(hydrated[0].id);
        } else if (savedRecords.length > 0) {
          const hydrated = savedRecords.map(deviceFromStoredRecord);
          setDevices(hydrated);
          setSelectedDeviceId(hydrated[0].id);
        }
      }

      setNotice(
        `Imported ${result.imported_count} device(s) (${result.added_count} new, ${result.updated_count} updated) into local inventory (${result.total_records} total).`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <UrlOpenProvider>
      <div className="app-shell">
      <HeaderBar
        runtimeMode={runtimeMode}
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === "dark" ? "bright" : "dark"))}
        onRateApp={() => {
          void openMicrosoftStoreReview().catch((err) =>
            setError(err instanceof Error ? err.message : String(err))
          );
        }}
        activeView={activeView}
        onSelectView={setActiveView}
        processCount={processSnapshot?.processes.length ?? 0}
        wifiCount={wifiSnapshot?.networks.length ?? 0}
        watchdogAlertSummary={{
          high: watchdogSnapshot?.active_high_count ?? 0,
          warning: watchdogSnapshot?.active_warning_count ?? 0,
          unacked: watchdogSnapshot?.unacked_count ?? 0,
        }}
        devices={devices}
        interfaces={interfaces}
        showVirtual={showVirtual}
        onToggleVirtual={setShowVirtual}
        selectedIfaceId={selectedIfaceId}
        onSelectIface={handleSelectIface}
        cidr={cidr}
        onCidrChange={setCidr}
        profileMode={profileMode}
        onProfileModeChange={setProfileMode}
        customPortsText={customPortsText}
        onCustomPortsChange={setCustomPortsText}
        scanning={scanning}
        progress={progress}
        error={error}
        notice={notice}
        onDismissError={() => setError(null)}
        onDismissNotice={() => setNotice(null)}
        onDismissProgress={() => setProgress(null)}
        onRefreshInterfaces={loadInterfaces}
        onStartScan={handleStartScan}
        onCancelScan={handleCancelScan}
      />

      {activeView === "processes" ? (
        <ProcessTrafficView
          mainRef={muxRef}
          snapshot={processSnapshot}
          error={processError}
          windowSecs={processWindow}
          onWindowChange={setProcessWindow}
          trafficFilter={procTrafficFilter}
          onTrafficFilterChange={setProcTrafficFilter}
          onRefresh={() => void refreshProcessTraffic()}
          devices={devices}
          selfIps={selfIps}
          inspectorWidth={procInspectorWidth}
          draggingSplit={draggingSplit}
          onSplitterPointerDown={handleSplitterPointerDown}
          onResetSplitter={() => {
            setProcInspectorWidth(750);
            try {
              localStorage.removeItem("homesoc.ui.procInspectorWidth");
              localStorage.removeItem("homesoc.ui.procInspectorWidthCustom");
            } catch {
              // Ignore storage errors
            }
          }}
        />
      ) : activeView === "wifi" ? (
        <WifiView
          mainRef={muxRef}
          snapshot={wifiSnapshot}
          error={wifiError}
          scanning={wifiScanning}
          nextScanAtMs={wifiNextScanAtMs}
          scanMode={wifiScanMode}
          onScanModeChange={setWifiScanMode}
          onScanNow={() => {
            if (wifiPollTimerRef.current !== null) {
              window.clearTimeout(wifiPollTimerRef.current);
              wifiPollTimerRef.current = null;
            }
            setWifiNextScanAtMs(null);
            void runWifiScan(true, 1200);
          }}
          selectedBssid={selectedWifiBssid}
          onSelectBssid={setSelectedWifiBssid}
          signalHistory={wifiSignalHistory}
          inspectorWidth={wifiInspectorWidth}
          draggingSplit={draggingSplit}
          onSplitterPointerDown={handleSplitterPointerDown}
          onResetSplitter={() => setWifiInspectorWidth(460)}
        />
      ) : activeView === "watchdog" ? (
        <WatchdogView
          snapshot={watchdogSnapshot}
          devices={devices}
          error={watchdogError}
          refreshing={watchdogRefreshing}
          upnpRefreshing={watchdogUpnpRefreshing}
          verifyingDns={watchdogVerifyingDns}
          probingDhcp={watchdogProbingDhcp}
          onRefresh={(inc) => void handleWatchdogRefresh(inc)}
          onVerifyDns={handleVerifyWatchdogDns}
          onProbeDhcp={handleProbeWatchdogDhcp}
          onDeleteUpnp={handleDeleteUpnpMapping}
          onAckAlert={(id) => void handleAckWatchdogAlert(id)}
          onIgnoreAlert={(id) => void handleIgnoreWatchdogAlert(id)}
          onRemoveIgnore={(fp) => void handleRemoveWatchdogIgnore(fp)}
          onClearAcked={() => void handleClearWatchdogAcked()}
          onToggleToast={(en) => void handleToggleWatchdogToast(en)}
          onSaveBaseline={() => void handleSaveBaseline().then(() => pollWatchdog())}
        />
      ) : (
        <main
          ref={muxRef}
          className={`mux-grid ${railOpen ? "" : "rail-hidden"}`}
          style={{ "--lan-inspector-width": `${lanInspectorWidth}px` } as CSSProperties}
        >
          {railOpen && (
            <TuiRail
              devices={devices}
              filter={filter}
              onFilterChange={setFilter}
              sortBy={sortBy}
              sortDir={sortDir}
              onSortChange={handleSortSelect}
              canExport={devices.length > 0 || (inventoryInfo?.record_count ?? 0) > 0}
              baselineInfo={baselineInfo}
              onSaveBaseline={() => void handleSaveBaseline()}
              onClearBaseline={() => void handleClearBaseline()}
              onLoadSaved={() => void handleLoadSaved(false)}
              onImportJson={(file) => void handleImportJson(file)}
              onExportJson={() => void handleExportJson()}
              onHide={() => setRailOpen(false)}
            />
          )}

          <DeviceTable
            devices={filteredDevices}
            allDevices={devices}
            scanResult={scanResult}
            totalCount={devices.length}
            selectedId={selectedDeviceId}
            onSelect={setSelectedDeviceId}
            search={search}
            onSearchChange={setSearch}
            searchInputRef={searchInputRef}
            onLoadSaved={() => void handleLoadSaved(false)}
            railOpen={railOpen}
            onToggleRail={() => setRailOpen((prev) => !prev)}
            sortBy={sortBy}
            sortDir={sortDir}
            onSortChange={handleSortSelect}
            onUpdateCategory={handleUpdateCategory}
            selfIps={selfIps}
            baselineInfo={baselineInfo}
            onSaveBaseline={() => void handleSaveBaseline()}
            onClearBaseline={() => void handleClearBaseline()}
            watchdogSnapshot={watchdogSnapshot}
            onOpenWatchdog={() => setActiveView("watchdog")}
          />

          <div
            className={`mux-splitter ${draggingSplit ? "dragging" : ""}`}
            role="separator"
            aria-orientation="vertical"
            title="Drag to resize HOST_MATRIX / NODE_INSPECTOR (double-click to reset)"
            onPointerDown={handleSplitterPointerDown}
            onDoubleClick={() => setLanInspectorWidth(380)}
          />

          <DeviceDetailPanel
            device={selectedDevice}
            selfIps={selfIps}
            onUpdateMeta={handleUpdateMeta}
            onUpdateCategory={handleUpdateCategory}
            investigatingDeviceId={investigatingDeviceId}
            investigationProgress={investigationProgress}
            investigationResult={
              selectedDevice ? investigationsByDevice[selectedDevice.id] ?? null : null
            }
            investigationError={
              selectedDevice && investigationError?.deviceId === selectedDevice.id
                ? investigationError.message
                : null
            }
            onStartDeepInvestigation={handleStartDeepInvestigation}
            onCancelDeepInvestigation={handleCancelDeepInvestigation}
          />
        </main>
      )}

      {trafficOpen && (
        <div
          className={`traffic-splitter ${draggingTrafficSplit ? "dragging" : ""}`}
          role="separator"
          aria-orientation="horizontal"
          title="Drag to resize LIVE_TRAFFIC height (double-click to reset)"
          onPointerDown={handleTrafficSplitterPointerDown}
          onDoubleClick={() => setTrafficHeight(112)}
        />
      )}

      <TrafficChart
        snapshot={trafficSnapshot}
        error={trafficError}
        windowSecs={trafficWindow}
        onWindowChange={setTrafficWindow}
        scopeAll={trafficScopeAll}
        onToggleScope={() => setTrafficScopeAll((prev) => !prev)}
        selectedIfaceName={selectedIfaceName}
        open={trafficOpen}
        onToggleOpen={() => setTrafficOpen((prev) => !prev)}
        height={trafficHeight}
      />

      <footer className="tui-status-bar">
        <div className="tui-status-left">
          {inventoryInfo ? (
            <TuiTooltip {...FIELD_EXPLANATIONS.localStorePath} underline>
              <span>
                STORE: {inventoryInfo.path} [{inventoryInfo.record_count} REC]
              </span>
            </TuiTooltip>
          ) : (
            <span>STORE: local inventory initializing...</span>
          )}
          <TuiTooltip {...FIELD_EXPLANATIONS.licenseInfo}>
            <button
              type="button"
              className="status-license-btn"
              onClick={() => setShowLicenseModal(true)}
            >
              [MIT LICENSE]
            </button>
          </TuiTooltip>
        </div>
        <TuiTooltip {...FIELD_EXPLANATIONS.hotkeyLegend}>
          <div className="tui-status-right">
            {activeView === "processes"
              ? "P LAN · W WIFI · G GUARD · J/K NAV · / GREP · 1-5 FILTER · L SCOPE · T TRAFFIC · R REFRESH · ESC CLR"
              : activeView === "wifi"
                ? "W LAN · P PROCS · G GUARD · T TRAFFIC · ONCE / 1s / 5s / 10s POLL · CLICK AP CURVE TO INSPECT"
                : activeView === "watchdog"
                  ? "G LAN · P PROCS · W WIFI · T TRAFFIC · 5s LOCAL · 60s UPnP · CLICK-ONLY DOH VERIFY"
                  : "P PROCS · W WIFI · G GUARD · J/K NAV · / GREP · 1-9 VIEW · B RAIL · T TRAFFIC · R RELOAD · ESC CLR"}
          </div>
        </TuiTooltip>
      </footer>

      {showLicenseModal && (
        <div
          className="license-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="HomeSOC MIT License"
          onClick={() => setShowLicenseModal(false)}
        >
          <div
            className="license-modal-card"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="license-modal-header">
              <span>
                ┌─[LICENSE :: MIT] HomeSOC v{__APP_VERSION__} (build{" "}
                {__BUILD_NUMBER__} · {__BUILD_HASH__})
              </span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowLicenseModal(false)}
              >
                [CLOSE]
              </button>
            </div>
            <pre className="license-modal-body">{`MIT License

Copyright (c) 2026 Guido Oswald

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.`}</pre>
          </div>
        </div>
      )}
      </div>
    </UrlOpenProvider>
  );
}

export default App;
