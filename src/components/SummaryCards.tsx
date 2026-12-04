import { AlertTriangle, Cpu, Network, ShieldCheck } from "lucide-react";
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

  return (
    <section className="summary-grid">
      <div className="summary-card">
        <div>
          <div className="summary-label">Active Devices</div>
          <div className="summary-value">{totalDevices}</div>
          <div className="summary-sub">
            {scanResult
              ? `${scanResult.cidr} in ${(scanResult.duration_ms / 1000).toFixed(1)}s`
              : "Run a scan to discover LAN hosts"}
          </div>
        </div>
        <div className="summary-icon">
          <Network size={18} />
        </div>
      </div>

      <div className="summary-card">
        <div>
          <div className="summary-label">Open Ports</div>
          <div className="summary-value">{totalOpenPorts}</div>
          <div className="summary-sub">
            Across {hostsWithPorts} host{hostsWithPorts === 1 ? "" : "s"}
          </div>
        </div>
        <div className="summary-icon">
          <Cpu size={18} />
        </div>
      </div>

      <div className="summary-card">
        <div>
          <div className="summary-label">Trust Breakdown</div>
          <div className="summary-value" style={{ color: "var(--safe)" }}>
            {safeCount}
            <span className="muted" style={{ fontSize: 13, fontWeight: 500 }}>
              {" "}
              safe
            </span>
          </div>
          <div className="summary-sub">
            {unknownCount} unknown · {flaggedCount} flagged
          </div>
        </div>
        <div className="summary-icon" style={{ color: "var(--safe)" }}>
          <ShieldCheck size={18} />
        </div>
      </div>

      <div className="summary-card">
        <div>
          <div className="summary-label">Security Observations</div>
          <div
            className="summary-value"
            style={{
              color:
                highFindings > 0
                  ? "var(--danger)"
                  : warnFindings > 0
                    ? "var(--warn)"
                    : "var(--text-primary)",
            }}
          >
            {highFindings + warnFindings}
          </div>
          <div className="summary-sub">
            {highFindings} high · {warnFindings} warnings
          </div>
        </div>
        <div
          className="summary-icon"
          style={{
            color: highFindings > 0 ? "var(--danger)" : "var(--warn)",
          }}
        >
          <AlertTriangle size={18} />
        </div>
      </div>
    </section>
  );
}
