import { useRef } from "react";
import { BaselineInfo, DeviceInfo, TrustStatus } from "../types/network";
import { Explanation, FIELD_EXPLANATIONS, TRUST_EXPLANATIONS } from "../utils/explanations";
import {
  FilterKey,
  hasDeviceDrift,
  isLaaDevice,
  isMobileDevice,
  SortDir,
  SortKey,
} from "./DeviceTable";
import { TuiTooltip } from "./TuiTooltip";

interface TuiRailProps {
  devices: DeviceInfo[];
  filter: FilterKey;
  onFilterChange: (filter: FilterKey) => void;
  sortBy: SortKey;
  sortDir: SortDir;
  onSortChange: (sort: SortKey) => void;
  canExport: boolean;
  baselineInfo: BaselineInfo | null;
  onSaveBaseline: () => void;
  onClearBaseline: () => void;
  onLoadSaved: () => void;
  onImportJson: (file: File) => void;
  onExportJson: () => void;
  onHide: () => void;
}

export function TuiRail({
  devices,
  filter,
  onFilterChange,
  sortBy,
  sortDir,
  onSortChange,
  canExport,
  baselineInfo,
  onSaveBaseline,
  onClearBaseline,
  onLoadSaved,
  onImportJson,
  onExportJson,
  onHide,
}: TuiRailProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const total = devices.length;
  const counts: Record<FilterKey, number> = {
    all: total,
    unknown: devices.filter((d) => d.trust_status === "unknown").length,
    safe: devices.filter((d) => d.trust_status === "safe").length,
    flagged: devices.filter(
      (d) => d.trust_status === "suspicious" || d.trust_status === "untrusted"
    ).length,
    ports: devices.filter((d) => d.open_ports.length > 0).length,
    alerts: devices.filter((d) =>
      d.findings.some((f) => f.severity === "high" || f.severity === "warning")
    ).length,
    mobile: devices.filter(isMobileDevice).length,
    laa: devices.filter(isLaaDevice).length,
    drift: devices.filter(hasDeviceDrift).length,
  };

  const viewItems: [FilterKey, string, string, Explanation][] = [
    ["all", "1", "ALL", FIELD_EXPLANATIONS.viewAll],
    ["unknown", "2", "UNKNOWN", FIELD_EXPLANATIONS.viewUnknown],
    ["safe", "3", "SAFE", FIELD_EXPLANATIONS.viewSafe],
    ["flagged", "4", "FLAGGED", FIELD_EXPLANATIONS.viewFlagged],
    ["ports", "5", "PORTS>0", FIELD_EXPLANATIONS.viewPorts],
    ["alerts", "6", "ALERTS", FIELD_EXPLANATIONS.viewAlerts],
    ["mobile", "7", "MOBILE", FIELD_EXPLANATIONS.viewMobile],
    ["laa", "8", "LAA_MAC", FIELD_EXPLANATIONS.viewLaa],
    ["drift", "9", "DRIFT", FIELD_EXPLANATIONS.viewDrift],
  ];

  const sortItems: [SortKey, string, Explanation][] = [
    ["ip", "IP_ADDR", FIELD_EXPLANATIONS.sortIp],
    ["ports", "OPEN_PORTS", FIELD_EXPLANATIONS.sortPorts],
    ["trust", "TRUST_LVL", FIELD_EXPLANATIONS.sortTrust],
    ["vendor", "VENDOR", FIELD_EXPLANATIONS.sortVendor],
  ];

  const trustBars: { label: string; status: TrustStatus; color: string }[] = [
    { label: "SAFE", status: "safe", color: "var(--safe)" },
    { label: "UNKN", status: "unknown", color: "var(--unknown)" },
    { label: "SUSP", status: "suspicious", color: "var(--warn)" },
    { label: "UNTR", status: "untrusted", color: "var(--danger)" },
  ];

  return (
    <aside className="pane rail-pane">
      <div className="pane-header">
        <span>┌─[00: CMD_RAIL]</span>
        <TuiTooltip {...FIELD_EXPLANATIONS.railHide}>
          <button
            type="button"
            className="pane-toggle-btn"
            onClick={onHide}
          >
            [«]
          </button>
        </TuiTooltip>
      </div>

      <div className="rail-scroll">
        <div className="rail-block">
          <div className="rail-heading">[VIEWS]</div>
          {viewItems.map(([key, hotkey, label, tip]) => (
            <TuiTooltip key={key} {...tip} block>
              <button
                type="button"
                className={`rail-item ${filter === key ? "active" : ""}`}
                onClick={() => onFilterChange(key)}
              >
                <span>
                  [{hotkey}] {label}
                </span>
                <span className="rail-count">{counts[key]}</span>
              </button>
            </TuiTooltip>
          ))}
        </div>

        <div className="rail-block">
          <div className="rail-heading">[SORT_BY]</div>
          {sortItems.map(([key, label, tip]) => (
            <TuiTooltip key={key} {...tip} block>
              <button
                type="button"
                className={`rail-item ${sortBy === key ? "active" : ""}`}
                onClick={() => onSortChange(key)}
              >
                <span>
                  {sortBy === key ? ">" : " "} {label}
                </span>
                {sortBy === key && (
                  <span className="rail-count">{sortDir === "asc" ? "▲" : "▼"}</span>
                )}
              </button>
            </TuiTooltip>
          ))}
        </div>

        <div className="rail-block">
          <div className="rail-heading">[STORE_IO]</div>
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            style={{ display: "none" }}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) {
                onImportJson(file);
              }
              e.target.value = "";
            }}
          />
          <TuiTooltip {...FIELD_EXPLANATIONS.loadSaved} block>
            <button type="button" className="rail-item" onClick={onLoadSaved}>
              <span>[R] LOAD_SAVED</span>
            </button>
          </TuiTooltip>
          <TuiTooltip {...FIELD_EXPLANATIONS.importJson} block>
            <button
              type="button"
              className="rail-item"
              onClick={() => fileInputRef.current?.click()}
            >
              <span>[+] IMPORT_JSON</span>
            </button>
          </TuiTooltip>
          <TuiTooltip {...FIELD_EXPLANATIONS.exportJson} block>
            <button
              type="button"
              className="rail-item"
              disabled={!canExport}
              onClick={onExportJson}
            >
              <span>[^] EXPORT_JSON</span>
            </button>
          </TuiTooltip>
          <TuiTooltip {...FIELD_EXPLANATIONS.setBaseline} block>
            <button
              type="button"
              className="rail-item"
              disabled={devices.length === 0}
              onClick={onSaveBaseline}
            >
              <span>[=] SET_BASELINE</span>
              {baselineInfo && (
                <span className="rail-count">{baselineInfo.device_count}</span>
              )}
            </button>
          </TuiTooltip>
          {baselineInfo && (
            <TuiTooltip {...FIELD_EXPLANATIONS.clearBaseline} block>
              <button
                type="button"
                className="rail-item"
                onClick={onClearBaseline}
              >
                <span>[×] CLR_BASELINE</span>
              </button>
            </TuiTooltip>
          )}
        </div>

        <div className="rail-block">
          <div className="rail-heading">[TRUST_DIST]</div>
          {trustBars.map((bar) => {
            const count = devices.filter((d) => d.trust_status === bar.status).length;
            const pct = total > 0 ? Math.round((count / total) * 100) : 0;
            return (
              <TuiTooltip key={bar.status} {...TRUST_EXPLANATIONS[bar.status]} block>
                <div className="rail-dist-row">
                  <div className="rail-dist-label">
                    <span>{bar.label}</span>
                    <span>
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div className="rail-dist-track">
                    <div
                      className="rail-dist-fill"
                      style={{ width: `${pct}%`, background: bar.color }}
                    />
                  </div>
                </div>
              </TuiTooltip>
            );
          })}
        </div>
      </div>
    </aside>
  );
}
