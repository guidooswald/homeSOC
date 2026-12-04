import { RefObject } from "react";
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
  totalCount: number;
  selectedId: string | null;
  onSelect: (id: string) => void;
  search: string;
  onSearchChange: (value: string) => void;
  searchInputRef: RefObject<HTMLInputElement | null>;
  onLoadSaved: () => void;
  railOpen: boolean;
  onToggleRail: () => void;
}

const TRUST_TOKEN: Record<TrustStatus, string> = {
  safe: "[SAFE]",
  unknown: "[UNKN]",
  suspicious: "[SUSP]",
  untrusted: "[UNTR]",
};

export function DeviceTable({
  devices,
  totalCount,
  selectedId,
  onSelect,
  search,
  onSearchChange,
  searchInputRef,
  onLoadSaved,
  railOpen,
  onToggleRail,
}: DeviceTableProps) {
  return (
    <section className="pane">
      <div className="pane-header">
        <div className="pane-header-left">
          <button
            type="button"
            className="pane-toggle-btn"
            onClick={onToggleRail}
            title={
              railOpen
                ? "Hide left filter/command rail (hotkey: b)"
                : "Show left filter/command rail (hotkey: b)"
            }
          >
            {railOpen ? "[« RAIL]" : "[» RAIL]"}
          </button>
          <span>┌─[01: HOST_MATRIX]</span>
        </div>
        <span className="pane-header-meta">
          MATCH {devices.length}/{totalCount}
        </span>
      </div>

      <div className="matrix-grep-bar">
        <span className="grep-prefix">/</span>
        <input
          ref={searchInputRef}
          className="grep-input"
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder="grep ip, mac, vendor, hostname, port..."
        />
        {search && (
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => onSearchChange("")}
            title="Clear grep filter"
          >
            [CLR]
          </button>
        )}
      </div>

      {devices.length === 0 ? (
        <div className="empty-state">
          <div style={{ fontWeight: 700, color: "var(--accent-bright)" }}>
            -- NO HOSTS MATCHING CURRENT VIEW --
          </div>
          <div style={{ maxWidth: 380 }}>
            Run <span style={{ color: "var(--accent)" }}>[EXEC_SCAN]</span> to
            sweep the subnet via ARP/ICMP/mDNS/SSDP/NetBIOS + TCP ports, or
            reload saved local JSON state.
          </div>
          <button
            className="btn btn-primary"
            type="button"
            onClick={onLoadSaved}
          >
            [R] LOAD_SAVED
          </button>
        </div>
      ) : (
        <div className="table-scroll">
          <table className="device-table">
            <thead>
              <tr>
                <th></th>
                <th>TRUST</th>
                <th>NODE / CLASS</th>
                <th>IP / RTT / TTL</th>
                <th>MAC / OUI_VENDOR</th>
                <th>OPEN_PORTS</th>
                <th>WARN</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((device) => {
                const isSelected = selectedId === device.id;
                const highOrWarn = device.findings.filter(
                  (f) => f.severity === "high" || f.severity === "warning"
                ).length;

                return (
                  <tr
                    key={device.id}
                    className={`device-row ${isSelected ? "selected" : ""}`}
                    onClick={() => onSelect(device.id)}
                  >
                    <td className="cursor-cell">{isSelected ? ">" : ""}</td>

                    <td>
                      <span className={`trust-token token-${device.trust_status}`}>
                        {TRUST_TOKEN[device.trust_status]}
                      </span>
                    </td>

                    <td>
                      <div style={{ fontWeight: 700 }}>{device.display_name}</div>
                      <div
                        style={{
                          display: "flex",
                          flexWrap: "wrap",
                          gap: 3,
                          marginTop: 2,
                        }}
                      >
                        <span className="tag">{device.device_category}</span>
                        {device.is_gateway && (
                          <span className="tag tag-accent">GW</span>
                        )}
                        {device.is_local_host && (
                          <span className="tag tag-accent">LOCAL</span>
                        )}
                        {device.is_randomized_mac && (
                          <span className="tag tag-warn">LAA</span>
                        )}
                      </div>
                    </td>

                    <td>
                      <div>{device.ip}</div>
                      <div className="muted" style={{ fontSize: 11 }}>
                        {device.latency_ms !== null
                          ? `${device.latency_ms}ms`
                          : "L2/mDNS"}
                        {device.ttl !== null ? ` ttl=${device.ttl}` : ""}
                      </div>
                    </td>

                    <td>
                      <div style={{ fontSize: 11.5 }}>
                        {device.mac ?? "--:--:--:--:--:--"}
                      </div>
                      <div
                        className="muted"
                        style={{ fontSize: 11, maxWidth: 210 }}
                      >
                        {device.vendor ??
                          (device.is_randomized_mac
                            ? "LAA (Randomized)"
                            : "Unresolved OUI")}
                      </div>
                    </td>

                    <td>
                      {device.open_ports.length === 0 ? (
                        <span className="muted">--</span>
                      ) : (
                        <div className="port-chips">
                          {device.open_ports.slice(0, 7).map((p) => (
                            <span
                              key={p.port}
                              className={`port-chip ${
                                p.risk_note ? "port-chip-risk" : ""
                              }`}
                              title={p.http_title || p.banner || p.service}
                            >
                              {p.port}:{p.service}
                            </span>
                          ))}
                          {device.open_ports.length > 7 && (
                            <span className="tag">
                              +{device.open_ports.length - 7}
                            </span>
                          )}
                        </div>
                      )}
                    </td>

                    <td>
                      {highOrWarn > 0 ? (
                        <span
                          className={`trust-token ${
                            device.findings.some((f) => f.severity === "high")
                              ? "token-untrusted"
                              : "token-suspicious"
                          }`}
                        >
                          !{highOrWarn}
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
    </section>
  );
}
