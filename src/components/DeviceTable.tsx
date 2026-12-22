import { RefObject, useState } from "react";
import {
  BaselineInfo,
  DeviceInfo,
  ScanResult,
  TrustStatus,
  WatchdogSnapshot,
} from "../types/network";
import {
  explainCategory,
  explainLatency,
  explainMac,
  explainPort,
  explainTtl,
  FIELD_EXPLANATIONS,
  getDetectedHostname,
  TRUST_EXPLANATIONS,
} from "../utils/explanations";
import { CategoryIcon, categoryIconTone, DEVICE_CATEGORIES } from "./CategoryIcon";
import { buildIpWebUrl, buildPortHttpUrl, classifyIpScope, ipScopeClass, ipScopeLabel } from "../utils/ipScope";
import { SummaryCards } from "./SummaryCards";
import { TuiTooltip } from "./TuiTooltip";
import { ExternalIpInfoLink } from "./ExternalIpInfoLink";
import { useUrlOpener } from "../context/UrlOpenContext";

export type FilterKey =
  | "all"
  | "safe"
  | "unknown"
  | "flagged"
  | "ports"
  | "alerts"
  | "mobile"
  | "laa"
  | "drift";

export function hasDeviceDrift(d: DeviceInfo): boolean {
  return d.findings.some((f) => f.title.startsWith("Drift:"));
}

export function isLaaDevice(d: DeviceInfo): boolean {
  return Boolean(d.is_randomized_mac);
}

export function isMobileDevice(d: DeviceInfo): boolean {
  if (d.is_gateway) return false;

  const cat = d.device_category.toLowerCase();
  if (
    cat.includes("mobile") ||
    cat.includes("phone") ||
    cat.includes("android") ||
    cat.includes("iphone") ||
    cat.includes("ipad") ||
    cat.includes("tablet")
  ) {
    return true;
  }

  const os = (d.os_hint ?? "").toLowerCase();
  if (
    os &&
    !os.includes("linux / macos") &&
    (os.includes("ios") ||
      os.includes("ipados") ||
      os.includes("android") ||
      os.includes("iphone") ||
      os.includes("ipad"))
  ) {
    return true;
  }

  const dhcpText = [
    d.dhcp?.os_guess ?? "",
    d.dhcp?.device_guess ?? "",
    d.dhcp?.vendor_class ?? "",
    d.dhcp?.hostname ?? "",
  ]
    .join(" ")
    .toLowerCase();
  if (
    dhcpText &&
    [
      "android",
      "ios",
      "ipados",
      "iphone",
      "ipad",
      "galaxy",
      "pixel",
      "oneplus",
      "redmi",
      "xiaomi",
      "mobile",
    ].some((k) => dhcpText.includes(k))
  ) {
    return true;
  }

  const umdnsText = [
    d.unicast_mdns?.device_model ?? "",
    d.unicast_mdns?.os_guess ?? "",
    d.unicast_mdns?.friendly_name ?? "",
    d.unicast_mdns?.hostname ?? "",
  ]
    .join(" ")
    .toLowerCase();
  if (
    umdnsText &&
    ["iphone", "ipad", "ios", "ipados", "android"].some((k) =>
      umdnsText.includes(k)
    )
  ) {
    return true;
  }

  if (d.open_ports.some((p) => p.port === 62078 || p.port === 5555)) {
    return true;
  }

  const nameText = [
    d.display_name,
    d.hostname ?? "",
    d.mdns_hostname ?? "",
  ]
    .join(" ")
    .toLowerCase();
  return [
    "iphone",
    "ipad",
    "galaxy",
    "pixel",
    "oneplus",
    "redmi",
    "xiaomi",
  ].some((k) => nameText.includes(k));
}

export type SortKey = "ip" | "ports" | "trust" | "vendor";
export type SortDir = "asc" | "desc";

interface DeviceTableProps {
  devices: DeviceInfo[];
  allDevices: DeviceInfo[];
  scanResult: ScanResult | null;
  totalCount: number;
  selectedId: string | null;
  onSelect: (id: string) => void;
  search: string;
  onSearchChange: (value: string) => void;
  searchInputRef: RefObject<HTMLInputElement | null>;
  onLoadSaved: () => void;
  railOpen: boolean;
  onToggleRail: () => void;
  sortBy: SortKey;
  sortDir: SortDir;
  onSortChange: (sort: SortKey) => void;
  onUpdateCategory: (
    deviceId: string,
    customCategory: string | null
  ) => Promise<void>;
  selfIps: ReadonlySet<string>;
  baselineInfo: BaselineInfo | null;
  onSaveBaseline: () => void;
  onClearBaseline: () => void;
  watchdogSnapshot: WatchdogSnapshot | null;
  onOpenWatchdog: () => void;
}

const TRUST_TOKEN: Record<TrustStatus, string> = {
  safe: "[SAFE]",
  unknown: "[UNKN]",
  suspicious: "[SUSP]",
  untrusted: "[UNTR]",
};

export function DeviceTable({
  devices,
  allDevices,
  scanResult,
  totalCount,
  selectedId,
  onSelect,
  search,
  onSearchChange,
  searchInputRef,
  onLoadSaved,
  railOpen,
  onToggleRail,
  sortBy,
  sortDir,
  onSortChange,
  onUpdateCategory,
  selfIps,
  baselineInfo,
  onSaveBaseline,
  onClearBaseline,
  watchdogSnapshot,
  onOpenWatchdog,
}: DeviceTableProps) {
  const { openUrlPrompt } = useUrlOpener();
  const [editingCatId, setEditingCatId] = useState<string | null>(null);
  const [driftOpen, setDriftOpen] = useState(false);
  const drift = scanResult?.drift ?? null;
  const sortArrow = (key: SortKey) =>
    sortBy === key ? (sortDir === "asc" ? " ▲" : " ▼") : "";
  return (
    <section className="pane">
      <div className="pane-header">
        <div className="pane-header-left">
          <TuiTooltip {...FIELD_EXPLANATIONS.railHide}>
            <button
              type="button"
              className="pane-toggle-btn"
              onClick={onToggleRail}
            >
              {railOpen ? "[« RAIL]" : "[» RAIL]"}
            </button>
          </TuiTooltip>
          <span>┌─[01: HOST_MATRIX]</span>
        </div>
        <span className="pane-header-meta">
          MATCH {devices.length}/{totalCount}
        </span>
      </div>

      <div className="lan-telemetry-bar">
        <SummaryCards
          devices={allDevices}
          scanResult={scanResult}
          baselineInfo={baselineInfo}
          driftOpen={driftOpen}
          onToggleDrift={() => setDriftOpen((prev) => !prev)}
          onSaveBaseline={onSaveBaseline}
          watchdogSnapshot={watchdogSnapshot}
          onOpenWatchdog={onOpenWatchdog}
        />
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

      {driftOpen && (
        <div className="drift-drawer">
          <div className="drift-drawer-head">
            <div className="drift-drawer-title">
              <span className="mono-strong">BASELINE DRIFT CHECK</span>
              {baselineInfo ? (
                <span className="muted">
                  SAVED BASELINE: {baselineInfo.cidr} · {baselineInfo.device_count} hosts ·{" "}
                  {new Date(baselineInfo.saved_at).toLocaleString()}
                </span>
              ) : drift?.source === "previous_scan" ? (
                <span className="muted">
                  AUTO-COMPARED VS PREVIOUS SCAN ({drift.baseline_cidr})
                </span>
              ) : (
                <span className="muted">
                  NO BASELINE SAVED YET — click [SET BASELINE] to lock in your clean LAN state.
                </span>
              )}
            </div>
            <div className="drift-drawer-actions">
              <button
                type="button"
                className="btn btn-sm btn-accent"
                disabled={allDevices.length === 0}
                onClick={onSaveBaseline}
              >
                [SET BASELINE]
              </button>
              {baselineInfo && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={onClearBaseline}
                >
                  [CLEAR]
                </button>
              )}
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setDriftOpen(false)}
              >
                [x]
              </button>
            </div>
          </div>

          {drift && drift.source !== "none" && (
            <>
              <div className="drift-summary-row">
                <span className="tag">TOTAL: {drift.total_changes}</span>
                <span className={`tag ${drift.new_devices > 0 ? "tag-warn" : ""}`}>
                  NEW: {drift.new_devices}
                </span>
                <span className={`tag ${drift.missing_devices > 0 ? "tag-warn" : ""}`}>
                  MISSING: {drift.missing_devices}
                </span>
                <span className={`tag ${drift.changed_devices > 0 ? "tag-accent" : ""}`}>
                  CHANGED: {drift.changed_devices}
                </span>
                <span className="tag">HIGH: {drift.high_count}</span>
                <span className="tag">WARN: {drift.warning_count}</span>
              </div>

              {drift.changes.length === 0 ? (
                <div className="drift-clean-msg">
                  [OK] No baseline drift detected — all discovered hosts, MACs, ports, TLS certs, and identities match the reference state.
                </div>
              ) : (
                <div className="drift-change-list">
                  {drift.changes.map((ch, idx) => {
                    const selectable = allDevices.some((d) => d.id === ch.device_id);
                    return (
                      <div
                        key={`${ch.device_id}-${ch.kind}-${idx}`}
                        className={`drift-change-row ${selectable ? "drift-clickable" : ""}`}
                        onClick={() => {
                          if (selectable) onSelect(ch.device_id);
                        }}
                      >
                        <span className={`proc-sec-sev proc-sec-sev-${ch.severity}`}>
                          [{ch.severity.toUpperCase()}]
                        </span>
                        <span className="mono-strong">{ch.device_name}</span>
                        <span className="muted">({ch.ip})</span>
                        <span>
                          <strong>{ch.title}:</strong> {ch.detail}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </>
          )}
        </div>
      )}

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
                <th>
                  <TuiTooltip {...FIELD_EXPLANATIONS.colTrust} underline>
                    <button
                      type="button"
                      className={`th-sort-btn ${sortBy === "trust" ? "active" : ""}`}
                      onClick={() => onSortChange("trust")}
                    >
                      TRUST{sortArrow("trust")}
                    </button>
                  </TuiTooltip>
                </th>
                <th>
                  <TuiTooltip {...FIELD_EXPLANATIONS.colNode} underline>
                    <span>NODE / CLASS</span>
                  </TuiTooltip>
                </th>
                <th>
                  <TuiTooltip {...FIELD_EXPLANATIONS.colIp} underline>
                    <button
                      type="button"
                      className={`th-sort-btn ${sortBy === "ip" ? "active" : ""}`}
                      onClick={() => onSortChange("ip")}
                    >
                      IP / RTT / TTL{sortArrow("ip")}
                    </button>
                  </TuiTooltip>
                </th>
                <th>
                  <TuiTooltip {...FIELD_EXPLANATIONS.colMac} underline>
                    <button
                      type="button"
                      className={`th-sort-btn ${sortBy === "vendor" ? "active" : ""}`}
                      onClick={() => onSortChange("vendor")}
                    >
                      MAC / OUI_VENDOR{sortArrow("vendor")}
                    </button>
                  </TuiTooltip>
                </th>
                <th>
                  <TuiTooltip {...FIELD_EXPLANATIONS.colPorts} underline>
                    <button
                      type="button"
                      className={`th-sort-btn ${sortBy === "ports" ? "active" : ""}`}
                      onClick={() => onSortChange("ports")}
                    >
                      OPEN_PORTS{sortArrow("ports")}
                    </button>
                  </TuiTooltip>
                </th>
                <th>
                  <TuiTooltip {...FIELD_EXPLANATIONS.colWarn} underline>
                    <span>WARN</span>
                  </TuiTooltip>
                </th>
              </tr>
            </thead>
            <tbody>
              {devices.map((device) => {
                const isSelected = selectedId === device.id;
                const detectedHost = getDetectedHostname(device);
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
                      <TuiTooltip {...TRUST_EXPLANATIONS[device.trust_status]}>
                        <span className={`trust-token token-${device.trust_status}`}>
                          {TRUST_TOKEN[device.trust_status]}
                        </span>
                      </TuiTooltip>
                    </td>

                    <td>
                      <div className="host-node-cell">
                        <TuiTooltip {...explainCategory(device.device_category)}>
                          <span
                            className={`host-cat-badge ${categoryIconTone(device.device_category)}`}
                          >
                            <CategoryIcon category={device.device_category} size={15} />
                          </span>
                        </TuiTooltip>

                        <div className="host-node-meta">
                          <div style={{ fontWeight: 700 }}>
                            {device.display_name}
                            {detectedHost && (
                              <span className="muted" style={{ fontWeight: 400 }}>
                                {" "}
                                ({detectedHost})
                              </span>
                            )}
                          </div>
                          <div className="host-node-tags">
                            {editingCatId === device.id ? (
                              <select
                                className="select cat-inline-select"
                                autoFocus
                                value={device.custom_category ?? "__auto__"}
                                onClick={(e) => e.stopPropagation()}
                                onBlur={() => setEditingCatId(null)}
                                onKeyDown={(e) => {
                                  if (e.key === "Escape") {
                                    e.stopPropagation();
                                    setEditingCatId(null);
                                  }
                                }}
                                onChange={(e) => {
                                  const val = e.target.value;
                                  setEditingCatId(null);
                                  void onUpdateCategory(
                                    device.id,
                                    val === "__auto__" ? null : val
                                  );
                                }}
                              >
                                <option value="__auto__">Auto-detected</option>
                                {device.custom_category &&
                                  !DEVICE_CATEGORIES.includes(device.custom_category) && (
                                    <option value={device.custom_category}>
                                      {device.custom_category}
                                    </option>
                                  )}
                                {DEVICE_CATEGORIES.map((cat) => (
                                  <option key={cat} value={cat}>
                                    {cat}
                                  </option>
                                ))}
                              </select>
                            ) : (
                              <TuiTooltip
                                title={explainCategory(device.device_category).title}
                                body={explainCategory(device.device_category).body}
                                note="Click to change or override this device category."
                              >
                                <button
                                  type="button"
                                  className={`tag cat-edit-pill ${device.custom_category ? "cat-custom-pill" : ""}`}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onSelect(device.id);
                                    setEditingCatId(device.id);
                                  }}
                                >
                                  {device.device_category} ✎
                                </button>
                              </TuiTooltip>
                            )}
                            {device.is_gateway && (
                              <TuiTooltip {...FIELD_EXPLANATIONS.gwTag}>
                                <span className="tag tag-accent">GW</span>
                              </TuiTooltip>
                            )}
                            {device.is_local_host && (
                              <TuiTooltip {...FIELD_EXPLANATIONS.localTag}>
                                <span className="tag tag-accent">LOCAL</span>
                              </TuiTooltip>
                            )}
                            {device.is_randomized_mac && (
                              <TuiTooltip {...FIELD_EXPLANATIONS.laaTag}>
                                <span className="tag tag-warn">LAA</span>
                              </TuiTooltip>
                            )}
                            {hasDeviceDrift(device) && (
                              <TuiTooltip {...FIELD_EXPLANATIONS.driftMetric}>
                                <span className="tag tag-warn">DRIFT</span>
                              </TuiTooltip>
                            )}
                          </div>
                        </div>
                      </div>
                    </td>

                    <td>
                      {(() => {
                        const scope = device.is_local_host
                          ? "self"
                          : classifyIpScope(device.ip, selfIps);
                        const extHref = scope === "external" ? buildIpWebUrl(device.ip) : null;
                        return (
                          <div className="ip-endpoint-wrap">
                            {extHref ? (
                              <span
                                className={`ip-addr ip-addr-clickable ${ipScopeClass(scope)}`}
                                role="button"
                                tabIndex={0}
                                title={`${ipScopeLabel(scope)} · Click to open ${extHref}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  openUrlPrompt(extHref, `EXTERNAL IP · ${device.ip}`);
                                }}
                                onKeyDown={(e) => {
                                  if (e.key === "Enter" || e.key === " ") {
                                    e.preventDefault();
                                    e.stopPropagation();
                                    openUrlPrompt(extHref, `EXTERNAL IP · ${device.ip}`);
                                  }
                                }}
                              >
                                {device.ip}
                              </span>
                            ) : (
                              <span
                                className={`ip-addr ${ipScopeClass(scope)}`}
                                title={ipScopeLabel(scope) || undefined}
                              >
                                {device.ip}
                              </span>
                            )}
                            {scope === "external" && (
                              <ExternalIpInfoLink addr={device.ip} />
                            )}
                          </div>
                        );
                      })()}
                      <div className="muted" style={{ fontSize: 11 }}>
                        {device.latency_ms !== null ? (
                          <TuiTooltip {...explainLatency(device.latency_ms)} underline>
                            <span>{device.latency_ms}ms</span>
                          </TuiTooltip>
                        ) : (
                          <span>L2/mDNS</span>
                        )}
                        {device.ttl !== null && (
                          <>
                            {" "}
                            <TuiTooltip {...explainTtl(device.ttl)} underline>
                              <span>ttl={device.ttl}</span>
                            </TuiTooltip>
                          </>
                        )}
                      </div>
                    </td>

                    <td>
                      <TuiTooltip
                        {...explainMac(
                          device.mac,
                          device.vendor,
                          device.is_randomized_mac
                        )}
                        block
                      >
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
                      </TuiTooltip>
                    </td>

                    <td>
                      {device.open_ports.length === 0 ? (
                        <span className="muted">--</span>
                      ) : (
                        <div className="port-chips">
                          {device.open_ports.slice(0, 7).map((p) => {
                            const httpUrl = buildPortHttpUrl(device.ip, p);
                            return (
                              <TuiTooltip key={p.port} {...explainPort(p)}>
                                <span
                                  className={`port-chip ${
                                    p.risk_note ? "port-chip-risk" : ""
                                  } ${httpUrl ? "port-chip-link" : ""}`}
                                  role={httpUrl ? "button" : undefined}
                                  tabIndex={httpUrl ? 0 : undefined}
                                  title={httpUrl ? `Open ${httpUrl}` : undefined}
                                  onClick={
                                    httpUrl
                                      ? (e) => {
                                          e.stopPropagation();
                                          openUrlPrompt(
                                            httpUrl,
                                            `${device.ip}:${p.port} (${p.service})`
                                          );
                                        }
                                      : undefined
                                  }
                                  onKeyDown={
                                    httpUrl
                                      ? (e) => {
                                          if (e.key === "Enter" || e.key === " ") {
                                            e.preventDefault();
                                            e.stopPropagation();
                                            openUrlPrompt(
                                              httpUrl,
                                              `${device.ip}:${p.port} (${p.service})`
                                            );
                                          }
                                        }
                                      : undefined
                                  }
                                >
                                  {p.port}:{p.service}
                                </span>
                              </TuiTooltip>
                            );
                          })}
                          {device.open_ports.length > 7 && (
                            <TuiTooltip
                              title={`+${device.open_ports.length - 7} MORE PORTS`}
                              body={device.open_ports
                                .slice(7)
                                .map((p) => `${p.port}/${p.service}`)
                                .join(", ")}
                            >
                              <span className="tag">
                                +{device.open_ports.length - 7}
                              </span>
                            </TuiTooltip>
                          )}
                        </div>
                      )}
                    </td>

                    <td>
                      {highOrWarn > 0 ? (
                        <TuiTooltip
                          title={`SECURITY OBSERVATIONS (${highOrWarn})`}
                          body={device.findings
                            .filter(
                              (f) => f.severity === "high" || f.severity === "warning"
                            )
                            .map((f) => `[${f.severity.toUpperCase()}] ${f.title}`)
                            .join(" · ")}
                        >
                          <span
                            className={`trust-token ${
                              device.findings.some((f) => f.severity === "high")
                                ? "token-untrusted"
                                : "token-suspicious"
                            }`}
                          >
                            !{highOrWarn}
                          </span>
                        </TuiTooltip>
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
