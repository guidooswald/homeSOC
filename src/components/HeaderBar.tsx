import { RuntimeMode } from "../api/client";
import { DeviceInfo, NetworkInterface, ScanProgress, ScanResult } from "../types/network";
import { SummaryCards } from "./SummaryCards";

export type ProfileMode = "quick" | "standard" | "custom";

interface HeaderBarProps {
  runtimeMode: RuntimeMode;
  devices: DeviceInfo[];
  scanResult: ScanResult | null;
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
  notice: string | null;
  onDismissError: () => void;
  onDismissNotice: () => void;
  onRefreshInterfaces: () => void;
  onStartScan: () => void;
  onCancelScan: () => void;
}

export function HeaderBar({
  runtimeMode,
  devices,
  scanResult,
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
  notice,
  onDismissError,
  onDismissNotice,
  onRefreshInterfaces,
  onStartScan,
  onCancelScan,
}: HeaderBarProps) {
  const visibleInterfaces = showVirtual
    ? interfaces
    : interfaces.filter((i) => !i.is_virtual);

  return (
    <header className="tui-header">
      <div className="tui-session-bar">
        <div className="tui-brand-group">
          <span className="tui-session-badge">HOMESOC::0.1</span>
          <span className="tui-mode-tag">
            [{runtimeMode === "tauri" ? "NATIVE:WIN11" : "WEB:1420"}]
          </span>
          <span className="tui-session-subtitle">
            LAN RECON &amp; TRUST MULTIPLEXER
          </span>
        </div>

        <SummaryCards devices={devices} scanResult={scanResult} />
      </div>

      <div className="cli-command-bar">
        <span className="cli-prompt-prefix">$ scan</span>

        <div className="cli-flag-group">
          <span className="cli-flag">--iface</span>
          <select
            className="select select-iface"
            value={selectedIfaceId}
            onChange={(e) => onSelectIface(e.target.value)}
            disabled={scanning}
          >
            {visibleInterfaces.map((iface) => (
              <option key={iface.id} value={iface.id}>
                {iface.name} ({iface.ip}/{iface.prefix_len})
                {iface.gateway ? ` gw:${iface.gateway}` : ""}
                {iface.is_virtual ? " [virt]" : ""}
              </option>
            ))}
            {visibleInterfaces.length === 0 && (
              <option value="">no physical ipv4 adapters</option>
            )}
          </select>
          <button
            className="btn"
            onClick={onRefreshInterfaces}
            disabled={scanning}
            title="Refresh network adapters"
            type="button"
          >
            [↻]
          </button>
        </div>

        <label className="checkbox-label" title="Include VPN, WSL, Hyper-V, Bluetooth adapters">
          <input
            type="checkbox"
            checked={showVirtual}
            onChange={(e) => onToggleVirtual(e.target.checked)}
            disabled={scanning}
          />
          --virt
        </label>

        <div className="cli-flag-group">
          <span className="cli-flag">--cidr</span>
          <input
            className="input input-cidr"
            value={cidr}
            onChange={(e) => onCidrChange(e.target.value)}
            placeholder="192.168.1.0/24"
            disabled={scanning}
          />
        </div>

        <div className="cli-flag-group">
          <span className="cli-flag">--ports</span>
          <select
            className="select"
            value={profileMode}
            onChange={(e) => onProfileModeChange(e.target.value as ProfileMode)}
            disabled={scanning}
          >
            <option value="quick">quick(52)</option>
            <option value="standard">std(106)</option>
            <option value="custom">custom</option>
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
            [^C] ABORT_SCAN
          </button>
        ) : (
          <button
            className="btn btn-primary"
            onClick={onStartScan}
            disabled={!cidr.trim()}
            type="button"
          >
            [EXEC_SCAN]
          </button>
        )}
      </div>

      {(scanning || progress) && (
        <div className="progress-row">
          <div className="progress-track">
            <div
              className="progress-fill"
              style={{ width: `${progress?.percent ?? 5}%` }}
            />
          </div>
          <div className="progress-text">
            [{String(progress?.percent ?? 5).padStart(3, " ")}%]{" "}
            {progress ? progress.message : "Initializing probe..."}
          </div>
        </div>
      )}

      {error && (
        <div className="error-banner">
          <span>[ERR] {error}</span>
          <button className="btn btn-sm" onClick={onDismissError} type="button">
            [x]
          </button>
        </div>
      )}

      {notice && (
        <div className="notice-banner">
          <span>[OK] {notice}</span>
          <button className="btn btn-sm" onClick={onDismissNotice} type="button">
            [x]
          </button>
        </div>
      )}
    </header>
  );
}
