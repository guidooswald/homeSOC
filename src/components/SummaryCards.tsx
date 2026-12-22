import { BaselineInfo, DeviceInfo, ScanResult, WatchdogSnapshot } from "../types/network";
import { FIELD_EXPLANATIONS } from "../utils/explanations";
import { TuiTooltip } from "./TuiTooltip";

interface SummaryCardsProps {
  devices: DeviceInfo[];
  scanResult: ScanResult | null;
  baselineInfo: BaselineInfo | null;
  driftOpen: boolean;
  onToggleDrift: () => void;
  onSaveBaseline: () => void;
  watchdogSnapshot: WatchdogSnapshot | null;
  onOpenWatchdog: () => void;
}

export function SummaryCards({
  devices,
  scanResult,
  baselineInfo,
  driftOpen,
  onToggleDrift,
  onSaveBaseline,
  watchdogSnapshot,
  onOpenWatchdog,
}: SummaryCardsProps) {
  const totalDevices = devices.length;
  const totalOpenPorts = devices.reduce((sum, d) => sum + d.open_ports.length, 0);
  const hostsWithPorts = devices.filter((d) => d.open_ports.length > 0).length;

  const safeCount = devices.filter((d) => d.trust_status === "safe").length;
  const unknownCount = devices.filter((d) => d.trust_status === "unknown").length;
  const flaggedCount = devices.filter(
    (d) => d.trust_status === "suspicious" || d.trust_status === "untrusted"
  ).length;

  const highFindings = devices.reduce(
    (sum, d) => sum + d.findings.filter((f) => f.severity === "high").length,
    0
  );
  const warnFindings = devices.reduce(
    (sum, d) => sum + d.findings.filter((f) => f.severity === "warning").length,
    0
  );

  const safePct = totalDevices > 0 ? (safeCount / totalDevices) * 100 : 0;
  const unkPct = totalDevices > 0 ? (unknownCount / totalDevices) * 100 : 0;
  const flagPct = totalDevices > 0 ? (flaggedCount / totalDevices) * 100 : 0;

  const drift = scanResult?.drift ?? null;
  const driftChanges = drift?.total_changes ?? 0;
  const driftClass = !drift || drift.source === "none"
    ? ""
    : driftChanges === 0
      ? "telemetry-val-safe"
      : drift.high_count > 0
        ? "telemetry-val-danger"
        : drift.warning_count > 0
          ? "telemetry-val-warn"
          : "telemetry-val-accent";
  const driftLabel = !drift || drift.source === "none"
    ? baselineInfo
      ? "READY"
      : "NO_BASE"
    : driftChanges === 0
      ? "CLEAN"
      : `${driftChanges} CHG`;

  return (
    <div className="telemetry-strip">
      <TuiTooltip {...FIELD_EXPLANATIONS.hostsMetric} underline>
        <div className="telemetry-item">
          <span className="telemetry-key">HOSTS:</span>
          <span className="telemetry-val telemetry-val-accent">{totalDevices}</span>
          {scanResult && (
            <span className="telemetry-sub">
              ({scanResult.cidr} {(scanResult.duration_ms / 1000).toFixed(1)}s)
            </span>
          )}
        </div>
      </TuiTooltip>

      <TuiTooltip {...FIELD_EXPLANATIONS.portsMetric} underline>
        <div className="telemetry-item">
          <span className="telemetry-key">PORTS:</span>
          <span className="telemetry-val">{totalOpenPorts}</span>
          <span className="telemetry-sub">/{hostsWithPorts}h</span>
        </div>
      </TuiTooltip>

      <TuiTooltip {...FIELD_EXPLANATIONS.trustMetric} underline>
        <div className="telemetry-item">
          <span className="telemetry-key">TRUST:</span>
          <span className="telemetry-val telemetry-val-safe">{safeCount}S</span>
          <span className="telemetry-sub">/</span>
          <span className="telemetry-val">{unknownCount}U</span>
          <span className="telemetry-sub">/</span>
          <span
            className={`telemetry-val ${
              flaggedCount > 0 ? "telemetry-val-danger" : ""
            }`}
          >
            {flaggedCount}F
          </span>
        </div>
      </TuiTooltip>

      <TuiTooltip
        title="TRUST PROPORTION BAR"
        body={`Visual ratio across ${totalDevices} host(s): ${safeCount} Safe (sage), ${unknownCount} Unknown (pewter), ${flaggedCount} Flagged (vermilion).`}
      >
        <div className="telemetry-meter">
          <div className="meter-safe" style={{ width: `${safePct}%` }} />
          <div className="meter-unknown" style={{ width: `${unkPct}%` }} />
          <div className="meter-flagged" style={{ width: `${flagPct}%` }} />
        </div>
      </TuiTooltip>

      <TuiTooltip {...FIELD_EXPLANATIONS.alertsMetric} underline>
        <div className="telemetry-item">
          <span className="telemetry-key">ALERTS:</span>
          <span
            className={`telemetry-val ${
              highFindings > 0
                ? "telemetry-val-danger"
                : warnFindings > 0
                  ? "telemetry-val-warn"
                  : ""
            }`}
          >
            {highFindings}H/{warnFindings}W
          </span>
        </div>
      </TuiTooltip>

      <TuiTooltip {...FIELD_EXPLANATIONS.driftMetric} underline>
        <button
          type="button"
          className={`telemetry-drift-btn ${driftOpen ? "active" : ""}`}
          onClick={onToggleDrift}
        >
          <span className="telemetry-key">DRIFT:</span>
          <span className={`telemetry-val ${driftClass}`}>{driftLabel}</span>
          {drift && drift.source !== "none" && (
            <span className="telemetry-sub">
              ({drift.source === "baseline" ? "BASE" : "PREV"})
            </span>
          )}
        </button>
      </TuiTooltip>

      <TuiTooltip {...FIELD_EXPLANATIONS.guardMetric} underline>
        <button
          type="button"
          className="telemetry-drift-btn"
          onClick={onOpenWatchdog}
        >
          <span className="telemetry-key">GUARD:</span>
          <span
            className={`telemetry-val ${
              (watchdogSnapshot?.active_high_count ?? 0) > 0
                ? "telemetry-val-danger"
                : (watchdogSnapshot?.active_warning_count ?? 0) > 0
                  ? "telemetry-val-warn"
                  : "telemetry-val-safe"
            }`}
          >
            {(watchdogSnapshot?.active_high_count ?? 0) > 0
              ? `${watchdogSnapshot!.active_high_count} HIGH`
              : (watchdogSnapshot?.active_warning_count ?? 0) > 0
                ? `${watchdogSnapshot!.active_warning_count} WARN`
                : "OK"}
          </span>
        </button>
      </TuiTooltip>

      {devices.length > 0 && !baselineInfo && (
        <TuiTooltip {...FIELD_EXPLANATIONS.setBaseline}>
          <button
            type="button"
            className="btn btn-sm"
            onClick={onSaveBaseline}
          >
            [SET_BASELINE]
          </button>
        </TuiTooltip>
      )}
    </div>
  );
}
