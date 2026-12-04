import { useRef } from "react";
import { Download, FolderOpen, Search, Upload } from "lucide-react";
import { DeviceInfo, TrustStatus } from "../types/network";

export type FilterKey =
  | "all"
  | "safe"
  | "unknown"
  | "flagged"
  | "ports"
  | "alerts";

export type SortKey = "ip" | "ports" | "trust" | "vendor";

interface DeviceTableProps {
  devices: DeviceInfo[];
  canExport: boolean;
  selectedId: string | null;
  onSelect: (id: string) => void;
  search: string;
  onSearchChange: (value: string) => void;
  filter: FilterKey;
  onFilterChange: (filter: FilterKey) => void;
  sortBy: SortKey;
  onSortChange: (sort: SortKey) => void;
  onExportJson: () => void;
  onImportJson: (file: File) => void;
  onLoadSaved: () => void;
}

const TRUST_LABEL: Record<TrustStatus, string> = {
  safe: "Safe",
  unknown: "Unknown",
  suspicious: "Suspicious",
  untrusted: "Untrusted",
};

export function DeviceTable({
  devices,
  canExport,
  selectedId,
  onSelect,
  search,
  onSearchChange,
  filter,
  onFilterChange,
  sortBy,
  onSortChange,
  onExportJson,
  onImportJson,
  onLoadSaved,
}: DeviceTableProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  return (
    <div className="panel">
      <div className="panel-toolbar">
        <div className="filter-pills">
          {(
            [
              ["all", "All"],
              ["unknown", "Unknown"],
              ["safe", "Safe"],
              ["flagged", "Flagged"],
              ["ports", "With Ports"],
              ["alerts", "Alerts"],
            ] as [FilterKey, string][]
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={`pill ${filter === key ? "active" : ""}`}
              onClick={() => onFilterChange(key)}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="control-group">
          <div className="search-box">
            <Search size={13} />
            <input
              className="input search-input"
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Filter IP, MAC, vendor, port..."
            />
          </div>

          <select
            className="select"
            value={sortBy}
            onChange={(e) => onSortChange(e.target.value as SortKey)}
            title="Sort devices"
          >
            <option value="ip">Sort: IP</option>
            <option value="ports">Sort: Open Ports</option>
            <option value="trust">Sort: Trust</option>
            <option value="vendor">Sort: Vendor</option>
          </select>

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
            className="btn"
            type="button"
            onClick={onLoadSaved}
            title="Reload last scan and latest saved metadata from local JSON"
          >
            <FolderOpen size={14} />
            Load Saved
          </button>

          <button
            className="btn"
            type="button"
            onClick={() => fileInputRef.current?.click()}
            title="Import previously exported trust status, custom names, notes, and scan data from JSON"
          >
            <Upload size={14} />
            Import
          </button>

          <button
            className="btn"
            type="button"
            onClick={onExportJson}
            disabled={!canExport}
            title="Export full inventory (trust, names, notes) and scan data as JSON"
          >
            <Download size={14} />
            Export
          </button>
        </div>
      </div>

      {devices.length === 0 ? (
        <div className="empty-state">
          <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>
            No devices to display
          </div>
          <div style={{ maxWidth: 360 }}>
            Click <strong>Scan Network</strong> above to discover active IP
            addresses, MAC addresses, OUI vendors, open ports, banners, mDNS,
            UPnP, and NetBIOS details on your LAN, or load previously saved
            local data.
          </div>
          <button
            className="btn btn-primary"
            type="button"
            onClick={onLoadSaved}
          >
            <FolderOpen size={14} />
            Load Saved
          </button>
        </div>
      ) : (
        <div className="table-scroll">
          <table className="device-table">
            <thead>
              <tr>
                <th>Trust</th>
                <th>Device</th>
                <th>IP / Latency</th>
                <th>MAC / Vendor</th>
                <th>Open Ports</th>
                <th>Alerts</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((device) => {
                const highOrWarn = device.findings.filter(
                  (f) => f.severity === "high" || f.severity === "warning"
                ).length;

                return (
                  <tr
                    key={device.id}
                    className={`device-row ${
                      selectedId === device.id ? "selected" : ""
                    }`}
                    onClick={() => onSelect(device.id)}
                  >
                    <td>
                      <span className={`badge badge-${device.trust_status}`}>
                        {TRUST_LABEL[device.trust_status]}
                      </span>
                    </td>

                    <td>
                      <div style={{ fontWeight: 600 }}>{device.display_name}</div>
                      <div
                        style={{
                          display: "flex",
                          flexWrap: "wrap",
                          gap: 4,
                          marginTop: 3,
                        }}
                      >
                        <span className="tag">{device.device_category}</span>
                        {device.is_gateway && (
                          <span className="tag tag-accent">Gateway</span>
                        )}
                        {device.is_local_host && (
                          <span className="tag tag-accent">This PC</span>
                        )}
                        {device.is_randomized_mac && (
                          <span className="tag tag-warn">Random MAC</span>
                        )}
                      </div>
                    </td>

                    <td className="mono">
                      <div>{device.ip}</div>
                      <div className="muted" style={{ fontSize: 11 }}>
                        {device.latency_ms !== null
                          ? `${device.latency_ms} ms`
                          : "ARP/mDNS"}
                        {device.ttl !== null ? ` · TTL ${device.ttl}` : ""}
                      </div>
                    </td>

                    <td>
                      <div className="mono" style={{ fontSize: 12 }}>
                        {device.mac ?? "Unknown MAC"}
                      </div>
                      <div
                        className="muted"
                        style={{ fontSize: 11.5, maxWidth: 210 }}
                      >
                        {device.vendor ??
                          (device.is_randomized_mac
                            ? "Locally Administered (LAA)"
                            : "Unresolved Vendor")}
                      </div>
                    </td>

                    <td>
                      {device.open_ports.length === 0 ? (
                        <span className="muted">—</span>
                      ) : (
                        <div className="port-chips">
                          {device.open_ports.slice(0, 8).map((p) => (
                            <span
                              key={p.port}
                              className={`port-chip ${
                                p.risk_note ? "port-chip-risk" : ""
                              }`}
                              title={
                                p.http_title || p.banner || p.service
                              }
                            >
                              {p.port}/{p.service}
                            </span>
                          ))}
                          {device.open_ports.length > 8 && (
                            <span className="tag">
                              +{device.open_ports.length - 8} more
                            </span>
                          )}
                        </div>
                      )}
                    </td>

                    <td>
                      {highOrWarn > 0 ? (
                        <span
                          className={`badge ${
                            device.findings.some((f) => f.severity === "high")
                              ? "badge-untrusted"
                              : "badge-suspicious"
                          }`}
                        >
                          {highOrWarn}
                        </span>
                      ) : (
                        <span className="muted">0</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
