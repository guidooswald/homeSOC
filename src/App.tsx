import { useCallback, useEffect, useMemo, useState } from "react";
import {
  cancelScan,
  getRuntimeMode,
  listInterfaces,
  startScan,
  subscribeScanProgress,
  updateDeviceMeta,
} from "./api/client";
import {
  DeviceInfo,
  NetworkInterface,
  ScanProfile,
  ScanProgress,
  ScanRequest,
  ScanResult,
  TrustStatus,
} from "./types/network";
import { HeaderBar, ProfileMode } from "./components/HeaderBar";
import { SummaryCards } from "./components/SummaryCards";
import { DeviceTable, FilterKey, SortKey } from "./components/DeviceTable";
import { DeviceDetailPanel } from "./components/DeviceDetailPanel";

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

export function App() {
  const runtimeMode = useMemo(() => getRuntimeMode(), []);
  const [interfaces, setInterfaces] = useState<NetworkInterface[]>([]);
  const [showVirtual, setShowVirtual] = useState(false);
  const [selectedIfaceId, setSelectedIfaceId] = useState("");
  const [cidr, setCidr] = useState("");
  const [profileMode, setProfileMode] = useState<ProfileMode>("quick");
  const [customPortsText, setCustomPortsText] = useState("22,80,443,445,3389,8080");

  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [devices, setDevices] = useState<DeviceInfo[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);

  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<FilterKey>("all");
  const [sortBy, setSortBy] = useState<SortKey>("ip");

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

  useEffect(() => {
    loadInterfaces();
  }, [loadInterfaces]);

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
      setScanResult(result);
      setDevices(result.devices);
      if (
        result.devices.length > 0 &&
        (!selectedDeviceId || !result.devices.some((d) => d.id === selectedDeviceId))
      ) {
        setSelectedDeviceId(result.devices[0].id);
      }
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
    notes: string | null
  ) => {
    await updateDeviceMeta({
      device_id: deviceId,
      trust_status: trustStatus,
      custom_name: customName,
      notes,
    });

    setDevices((prev) =>
      prev.map((d) => {
        if (d.id !== deviceId) return d;
        const nextDisplay = customName || d.upnp?.friendly_name || d.mdns_hostname?.replace(/\.local$/, "") || d.netbios?.computer_name || d.hostname || (d.vendor ? `${d.vendor} (${d.ip})` : d.ip);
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
          notes,
          display_name: nextDisplay,
          findings: filteredFindings,
        };
      })
    );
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

    list.sort((a, b) => {
      if (sortBy === "ports") {
        return b.open_ports.length - a.open_ports.length || ipToNum(a.ip) - ipToNum(b.ip);
      }
      if (sortBy === "trust") {
        return trustRank[a.trust_status] - trustRank[b.trust_status] || ipToNum(a.ip) - ipToNum(b.ip);
      }
      if (sortBy === "vendor") {
        return (a.vendor ?? "zzz").localeCompare(b.vendor ?? "zzz") || ipToNum(a.ip) - ipToNum(b.ip);
      }
      return ipToNum(a.ip) - ipToNum(b.ip);
    });
    return list;
  }, [devices, filter, search, sortBy]);

  const selectedDevice = useMemo(
    () => devices.find((d) => d.id === selectedDeviceId) ?? null,
    [devices, selectedDeviceId]
  );

  const handleExportJson = () => {
    const payload = {
      exported_at: new Date().toISOString(),
      cidr: scanResult?.cidr ?? cidr,
      devices: filteredDevices,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `homesoc-scan-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="app-shell">
      <HeaderBar
        runtimeMode={runtimeMode}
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
        onDismissError={() => setError(null)}
        onRefreshInterfaces={loadInterfaces}
        onStartScan={handleStartScan}
        onCancelScan={handleCancelScan}
      />

      <main className="main-content">
        <SummaryCards devices={devices} scanResult={scanResult} />

        <div className="workspace-split">
          <DeviceTable
            devices={filteredDevices}
            selectedId={selectedDeviceId}
            onSelect={setSelectedDeviceId}
            search={search}
            onSearchChange={setSearch}
            filter={filter}
            onFilterChange={setFilter}
            sortBy={sortBy}
            onSortChange={setSortBy}
            onExportJson={handleExportJson}
          />

          <DeviceDetailPanel
            device={selectedDevice}
            onUpdateMeta={handleUpdateMeta}
          />
        </div>
      </main>
    </div>
  );
}

export default App;
