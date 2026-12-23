import { AppTheme, RuntimeMode } from "../api/client";
import { DeviceInfo, NetworkInterface, ScanProgress } from "../types/network";
import { FIELD_EXPLANATIONS } from "../utils/explanations";
import { TuiTooltip } from "./TuiTooltip";

export type ProfileMode = "quick" | "standard" | "custom";
export type ActiveView = "lan" | "processes" | "wifi" | "watchdog";

interface WatchdogAlertSummary {
  high: number;
  warning: number;
  unacked: number;
}

interface HeaderBarProps {
  runtimeMode: RuntimeMode;
  theme: AppTheme;
  onToggleTheme: () => void;
  onRateApp: () => void;
  activeView: ActiveView;
  onSelectView: (view: ActiveView) => void;
  processCount: number;
  wifiCount: number;
  watchdogAlertSummary: WatchdogAlertSummary;
  devices: DeviceInfo[];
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
  onDismissProgress: () => void;
  onRefreshInterfaces: () => void;
  onStartScan: () => void;
  onCancelScan: () => void;
}

export function HeaderBar({
  runtimeMode,
  theme,
  onToggleTheme,
  onRateApp,
  activeView,
  onSelectView,
  processCount,
  wifiCount,
  watchdogAlertSummary,
  devices,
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
  onDismissProgress,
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
          <img
            src="/homesoc-icon.svg"
            alt=""
            className="tui-brand-icon"
            width={18}
            height={18}
            aria-hidden="true"
          />
          <TuiTooltip
            title={`HOMESOC v${__APP_VERSION__}`}
            body={`Build ${__BUILD_NUMBER__} (${__BUILD_HASH__})`}
            note={FIELD_EXPLANATIONS.brandBadge.body}
          >
            <span className="tui-session-badge">
              HOMESOC::v{__APP_VERSION__}·b{__BUILD_NUMBER__}
            </span>
          </TuiTooltip>
          <TuiTooltip
            {...(runtimeMode === "tauri"
              ? FIELD_EXPLANATIONS.runtimeNative
              : FIELD_EXPLANATIONS.runtimeWeb)}
          >
            <span className="tui-mode-tag">
              [{runtimeMode === "tauri" ? "NATIVE:WIN11" : "WEB:1420"}]
            </span>
          </TuiTooltip>
          <span className="tui-session-subtitle">
            LAN RECON &amp; TRUST MULTIPLEXER
          </span>

          <div className="view-tabs" role="tablist" aria-label="Workspace View">
            <TuiTooltip {...FIELD_EXPLANATIONS.viewLan}>
              <button
                type="button"
                role="tab"
                aria-selected={activeView === "lan"}
                className={`view-tab-btn ${activeView === "lan" ? "active" : ""}`}
                onClick={() => onSelectView("lan")}
              >
                [01: LAN_HOSTS ({devices.length})]
              </button>
            </TuiTooltip>
            <TuiTooltip {...FIELD_EXPLANATIONS.viewProcesses}>
              <button
                type="button"
                role="tab"
                aria-selected={activeView === "processes"}
                className={`view-tab-btn ${activeView === "processes" ? "active" : ""}`}
                onClick={() => onSelectView("processes")}
              >
                [02: LOCAL_PROCS{processCount > 0 ? ` (${processCount})` : ""}]
              </button>
            </TuiTooltip>
            <TuiTooltip {...FIELD_EXPLANATIONS.viewWifi}>
              <button
                type="button"
                role="tab"
                aria-selected={activeView === "wifi"}
                className={`view-tab-btn ${activeView === "wifi" ? "active" : ""}`}
                onClick={() => onSelectView("wifi")}
              >
                [03: WIFI{wifiCount > 0 ? ` (${wifiCount})` : ""}]
              </button>
            </TuiTooltip>
            <TuiTooltip {...FIELD_EXPLANATIONS.viewWatchdog}>
              <button
                type="button"
                role="tab"
                aria-selected={activeView === "watchdog"}
                className={`view-tab-btn ${activeView === "watchdog" ? "active" : ""}`}
                onClick={() => onSelectView("watchdog")}
              >
                [04: WATCHDOG{" "}
                <span
                  className={`wd-tab-badge ${
                    watchdogAlertSummary.high > 0
                      ? "danger wd-pulse"
                      : watchdogAlertSummary.warning > 0
                        ? "warn"
                        : "ok"
                  }`}
                >
                  {watchdogAlertSummary.high > 0
                    ? `ALERT:${watchdogAlertSummary.high}`
                    : watchdogAlertSummary.warning > 0
                      ? `WARN:${watchdogAlertSummary.warning}`
                      : "OK"}
                </span>
                ]
              </button>
            </TuiTooltip>
          </div>
        </div>

        <div className="tui-session-right">
          <TuiTooltip {...FIELD_EXPLANATIONS.rateStore}>
            <button
              type="button"
              className="theme-toggle-btn rate-store-btn"
              onClick={onRateApp}
              aria-label="Rate HomeSOC in Microsoft Store"
            >
              [★ RATE]
            </button>
          </TuiTooltip>
          <TuiTooltip {...FIELD_EXPLANATIONS.themeToggle}>
            <button
              type="button"
              className="theme-toggle-btn"
              onClick={onToggleTheme}
              aria-label={`Switch to ${theme === "dark" ? "bright" : "dark"} theme`}
            >
              {theme === "dark" ? "[☀ BRIGHT]" : "[☾ DARK]"}
            </button>
          </TuiTooltip>
        </div>
      </div>

      {activeView === "lan" && (
      <div className="cli-command-bar">
        <span className="cli-prompt-prefix">$ scan</span>

        <div className="cli-flag-group cli-flag-group-iface">
          <TuiTooltip {...FIELD_EXPLANATIONS.ifaceFlag} underline>
            <span className="cli-flag">--iface</span>
          </TuiTooltip>
          <select
            className="select select-iface"
            value={selectedIfaceId}
            onChange={(e) => onSelectIface(e.target.value)}
            disabled={scanning}
          >
            {visibleInterfaces.map((iface) => {
              const label = `${iface.name} (${iface.ip}/${iface.prefix_len})${iface.gateway ? ` gw:${iface.gateway}` : ""}${iface.is_virtual ? " [virt]" : ""}`;
              return (
                <option key={iface.id} value={iface.id}>
                  {label}
                </option>
              );
            })}
            {visibleInterfaces.length === 0 && (
              <option value="">no physical ipv4 adapters</option>
            )}
          </select>
          <TuiTooltip {...FIELD_EXPLANATIONS.refreshIfaces}>
            <button
              className="btn"
              onClick={onRefreshInterfaces}
              disabled={scanning}
              type="button"
            >
              [↻]
            </button>
          </TuiTooltip>
        </div>

        <TuiTooltip {...FIELD_EXPLANATIONS.virtFlag}>
          <label className="checkbox-label">
            <input
              type="checkbox"
              checked={showVirtual}
              onChange={(e) => onToggleVirtual(e.target.checked)}
              disabled={scanning}
            />
            --virt
          </label>
        </TuiTooltip>

        <div className="cli-flag-group">
          <TuiTooltip {...FIELD_EXPLANATIONS.cidrFlag} underline>
            <span className="cli-flag">--cidr</span>
          </TuiTooltip>
          <input
            className="input input-cidr"
            value={cidr}
            onChange={(e) => onCidrChange(e.target.value)}
            placeholder="192.168.1.0/24"
            disabled={scanning}
          />
        </div>

        <div className="cli-flag-group">
          <TuiTooltip {...FIELD_EXPLANATIONS.portsFlag} underline>
            <span className="cli-flag">--ports</span>
          </TuiTooltip>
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
          <TuiTooltip {...FIELD_EXPLANATIONS.abortScan}>
            <button className="btn btn-danger" onClick={onCancelScan} type="button">
              [^C] ABORT_SCAN
            </button>
          </TuiTooltip>
        ) : (
          <TuiTooltip {...FIELD_EXPLANATIONS.execScan}>
            <button
              className="btn btn-primary"
              onClick={onStartScan}
              disabled={!cidr.trim()}
              type="button"
            >
              [EXEC_SCAN]
            </button>
          </TuiTooltip>
        )}
      </div>
      )}

      {(scanning || (activeView === "lan" && progress)) && (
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
          {!scanning && progress && (
            <button
              className="btn btn-sm"
              style={{ marginLeft: "auto", flexShrink: 0 }}
              onClick={onDismissProgress}
              type="button"
              title="Close scan result row (auto-hides after 25s)"
            >
              [x]
            </button>
          )}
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
