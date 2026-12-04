import { Radar, RefreshCw, Shield, XCircle } from "lucide-react";
import { RuntimeMode } from "../api/client";
import { NetworkInterface, ScanProgress } from "../types/network";

export type ProfileMode = "quick" | "standard" | "custom";

interface HeaderBarProps {
  runtimeMode: RuntimeMode;
  interfaces: NetworkInterface[];
  showVirtual: boolean;
  onToggleVirtual: (show: boolean) => void;
  selectedIfaceId: string;
  onSelectIface: (id: string) => void;
  cidr: string;
  onCidrChange: (cidr: string) => void;
  profileMode: ProfileMode;
  onProfileModeChange: (mode: ProfileMode) => void;
  customPortsText: string;
  onCustomPortsChange: (text: string) => void;
  scanning: boolean;
  progress: ScanProgress | null;
  error: string | null;
  onDismissError: () => void;
  onRefreshInterfaces: () => void;
  onStartScan: () => void;
  onCancelScan: () => void;
}

export function HeaderBar({
  runtimeMode,
  interfaces,
  showVirtual,
  onToggleVirtual,
  selectedIfaceId,
  onSelectIface,
  cidr,
  onCidrChange,
  profileMode,
  onProfileModeChange,
  customPortsText,
  onCustomPortsChange,
  scanning,
  progress,
  error,
  onDismissError,
  onRefreshInterfaces,
  onStartScan,
  onCancelScan,
}: HeaderBarProps) {
  const visibleInterfaces = showVirtual
    ? interfaces
    : interfaces.filter((i) => !i.is_virtual);

  return (
    <header className="header-bar">
      <div className="header-top">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={19} />
          </div>
          <div>
            <div className="brand-title" style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span>HomeSOC</span>
              <span className="tag tag-accent">
                {runtimeMode === "tauri" ? "Native" : "Web Mode"}
              </span>
            </div>
            <div className="brand-subtitle">
              Windows 11 Local Network Security Operations Center
            </div>
          </div>
        </div>

        <div className="scan-controls">
          <div className="control-group">
            <span className="control-label">Adapter</span>
            <select
              className="select select-iface"
              value={selectedIfaceId}
              onChange={(e) => onSelectIface(e.target.value)}
              disabled={scanning}
            >
              {visibleInterfaces.map((iface) => (
                <option key={iface.id} value={iface.id}>
                  {iface.name} ({iface.ip}/{iface.prefix_len})
                  {iface.gateway ? ` -> GW ${iface.gateway}` : ""}
                  {iface.is_virtual ? " [Virtual]" : ""}
                </option>
              ))}
              {visibleInterfaces.length === 0 && (
                <option value="">No physical IPv4 adapters</option>
              )}
            </select>
            <button
              className="btn"
              onClick={onRefreshInterfaces}
              disabled={scanning}
              title="Refresh network adapters"
              type="button"
            >
              <RefreshCw size={14} />
            </button>
          </div>

          <label className="checkbox-label" title="Include VPN, WSL, Hyper-V, Bluetooth adapters">
            <input
              type="checkbox"
              checked={showVirtual}
              onChange={(e) => onToggleVirtual(e.target.checked)}
              disabled={scanning}
            />
            Virtual
          </label>

          <div className="control-group">
            <span className="control-label">CIDR</span>
            <input
              className="input input-cidr"
              value={cidr}
              onChange={(e) => onCidrChange(e.target.value)}
              placeholder="192.168.1.0/24"
              disabled={scanning}
            />
          </div>

          <div className="control-group">
            <span className="control-label">Ports</span>
            <select
              className="select"
              value={profileMode}
              onChange={(e) => onProfileModeChange(e.target.value as ProfileMode)}
              disabled={scanning}
            >
              <option value="quick">Quick (52 ports)</option>
              <option value="standard">Standard (106 ports)</option>
              <option value="custom">Custom</option>
            </select>
            {profileMode === "custom" && (
              <input
                className="input input-ports"
                value={customPortsText}
                onChange={(e) => onCustomPortsChange(e.target.value)}
                placeholder="22,80,443,8000-8010"
                disabled={scanning}
              />
            )}
          </div>

          {scanning ? (
            <button className="btn btn-danger" onClick={onCancelScan} type="button">
              <XCircle size={15} />
              Cancel Scan
            </button>
          ) : (
            <button
              className="btn btn-primary"
              onClick={onStartScan}
              disabled={!cidr.trim()}
              type="button"
            >
              <Radar size={15} />
              Scan Network
            </button>
          )}
        </div>
      </div>

      {(scanning || progress) && (
        <div className="progress-row">
          <div className="progress-track">
            <div
              className="progress-fill"
              style={{ width: `${progress?.percent ?? 5}%` }}
            />
          </div>
          <div className="progress-text mono">
            {progress
              ? `${progress.percent}% · ${progress.message}`
              : "Initializing scan..."}
          </div>
        </div>
      )}

      {error && (
        <div className="error-banner">
          <span>{error}</span>
          <button className="btn btn-sm" onClick={onDismissError} type="button">
            Dismiss
          </button>
        </div>
      )}
    </header>
  );
}
