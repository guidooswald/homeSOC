import { DeviceInfo, ScanResult } from "../types/network";

interface SummaryCardsProps {
  devices: DeviceInfo[];
  scanResult: ScanResult | null;
}

export function SummaryCards({ devices, scanResult }: SummaryCardsProps) {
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

  return (
    <div className="telemetry-strip">
      <div className="telemetry-item">
        <span className="telemetry-key">HOSTS:</span>
        <span className="telemetry-val telemetry-val-accent">{totalDevices}</span>
        {scanResult && (
          <span className="telemetry-sub">
            ({scanResult.cidr} {(scanResult.duration_ms / 1000).toFixed(1)}s)
          </span>
        )}
      </div>

      <div className="telemetry-item">
        <span className="telemetry-key">PORTS:</span>
        <span className="telemetry-val">{totalOpenPorts}</span>
        <span className="telemetry-sub">/{hostsWithPorts}h</span>
      </div>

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

      <div className="telemetry-meter" title="Safe / Unknown / Flagged ratio">
        <div className="meter-safe" style={{ width: `${safePct}%` }} />
        <div className="meter-unknown" style={{ width: `${unkPct}%` }} />
        <div className="meter-flagged" style={{ width: `${flagPct}%` }} />
      </div>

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
    </div>
  );
}
