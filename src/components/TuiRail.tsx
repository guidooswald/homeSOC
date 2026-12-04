import { useRef } from "react";
import { DeviceInfo, TrustStatus } from "../types/network";
import { FilterKey, SortKey } from "./DeviceTable";

interface TuiRailProps {
  devices: DeviceInfo[];
  filter: FilterKey;
  onFilterChange: (filter: FilterKey) => void;
  sortBy: SortKey;
  onSortChange: (sort: SortKey) => void;
  canExport: boolean;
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
  onSortChange,
  canExport,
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
  };

  const viewItems: [FilterKey, string, string][] = [
    ["all", "1", "ALL"],
    ["unknown", "2", "UNKNOWN"],
    ["safe", "3", "SAFE"],
    ["flagged", "4", "FLAGGED"],
    ["ports", "5", "PORTS>0"],
    ["alerts", "6", "ALERTS"],
  ];

  const sortItems: [SortKey, string][] = [
    ["ip", "IP_ADDR"],
    ["ports", "OPEN_PORTS"],
    ["trust", "TRUST_LVL"],
    ["vendor", "VENDOR"],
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
        <button
          type="button"
          className="pane-toggle-btn"
          onClick={onHide}
          title="Hide command rail (hotkey: b)"
        >
          [«]
        </button>
      </div>

      <div className="rail-scroll">
        <div className="rail-block">
          <div className="rail-heading">[VIEWS]</div>
          {viewItems.map(([key, hotkey, label]) => (
            <button
              key={key}
              type="button"
              className={`rail-item ${filter === key ? "active" : ""}`}
              onClick={() => onFilterChange(key)}
            >
              <span>
                [{hotkey}] {label}
              </span>
              <span className="rail-count">{counts[key]}</span>
            </button>
          ))}
        </div>

        <div className="rail-block">
          <div className="rail-heading">[SORT_BY]</div>
          {sortItems.map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={`rail-item ${sortBy === key ? "active" : ""}`}
              onClick={() => onSortChange(key)}
            >
              <span>
                {sortBy === key ? ">" : " "} {label}
              </span>
            </button>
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
          <button
            type="button"
            className="rail-item"
            onClick={onLoadSaved}
            title="Reload last scan and saved metadata from local JSON (hotkey: r)"
          >
            <span>[R] LOAD_SAVED</span>
          </button>
          <button
            type="button"
            className="rail-item"
            onClick={() => fileInputRef.current?.click()}
            title="Import trust labels, custom names, notes, and scan JSON"
          >
            <span>[+] IMPORT_JSON</span>
          </button>
          <button
            type="button"
            className="rail-item"
            disabled={!canExport}
            onClick={onExportJson}
            title="Export full inventory and scan data to JSON backup"
          >
            <span>[^] EXPORT_JSON</span>
          </button>
        </div>

        <div className="rail-block">
          <div className="rail-heading">[TRUST_DIST]</div>
          {trustBars.map((bar) => {
            const count = devices.filter((d) => d.trust_status === bar.status).length;
            const pct = total > 0 ? Math.round((count / total) * 100) : 0;
            return (
              <div key={bar.status} className="rail-dist-row">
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
            );
          })}
        </div>
      </div>
    </aside>
  );
}
