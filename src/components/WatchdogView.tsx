import { useState } from "react";
import {
  DeleteUpnpMappingRequest,
  DeviceInfo,
  DhcpProbeResult,
  DnsVerifyResult,
  WatchdogHostContext,
  WatchdogSnapshot,
} from "../types/network";
import { FIELD_EXPLANATIONS } from "../utils/explanations";
import { TuiTooltip } from "./TuiTooltip";

type AlertTab = "active" | "all" | "ignored";

interface WatchdogViewProps {
  snapshot: WatchdogSnapshot | null;
  devices: DeviceInfo[];
  error: string | null;
  refreshing: boolean;
  upnpRefreshing: boolean;
  verifyingDns: boolean;
  probingDhcp: boolean;
  onRefresh: (includeUpnp?: boolean) => void;
  onVerifyDns: () => Promise<DnsVerifyResult | null>;
  onProbeDhcp: () => Promise<DhcpProbeResult | null>;
  onDeleteUpnp: (req: DeleteUpnpMappingRequest) => Promise<void>;
  onAckAlert: (id: string) => void;
  onIgnoreAlert: (id: string) => void;
  onRemoveIgnore: (fingerprint: string) => void;
  onClearAcked: () => void;
  onToggleToast: (enabled: boolean) => void;
  onSaveBaseline: () => void;
}

function fmtTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

function statusPillClass(status: string): string {
  if (status === "alert" || status === "rogue_detected") return "wd-status-alert";
  if (status === "warning") return "wd-status-warn";
  if (status === "unavailable" || status === "error") return "wd-status-muted";
  return "wd-status-ok";
}

function statusPillLabel(status: string): string {
  if (status === "alert") return "ALERT";
  if (status === "rogue_detected") return "ROGUE";
  if (status === "warning") return "WARN";
  if (status === "unavailable") return "UNAVAIL";
  if (status === "error") return "ERR";
  return "OK";
}

function normMac(mac: string | null | undefined): string {
  return (mac ?? "").trim().replace(/-/g, ":").toUpperCase();
}

function mergeHostWithDevices(
  ctx: WatchdogHostContext,
  devicesByMac: Map<string, DeviceInfo>,
  devicesByIp: Map<string, DeviceInfo>
): WatchdogHostContext {
  const macKey = normMac(ctx.mac);
  const live =
    (macKey ? devicesByMac.get(macKey) : undefined) ??
    (ctx.ip ? devicesByIp.get(ctx.ip) : undefined);
  if (!live) return ctx;
  return {
    ip: ctx.ip ?? live.ip,
    mac: ctx.mac ?? live.mac,
    custom_name: live.custom_name ?? ctx.custom_name,
    display_name: live.custom_name ?? live.display_name ?? ctx.display_name,
    dhcp_host: live.dhcp?.hostname ?? ctx.dhcp_host,
    hostname: live.hostname ?? live.mdns_hostname ?? ctx.hostname,
    vendor: live.vendor ?? ctx.vendor,
    category: live.device_category ?? ctx.category,
    trust_status: live.trust_status ?? ctx.trust_status,
    is_randomized_mac: live.is_randomized_mac || ctx.is_randomized_mac,
  };
}

export function WatchdogView({
  snapshot,
  devices,
  error,
  refreshing,
  upnpRefreshing,
  verifyingDns,
  probingDhcp,
  onRefresh,
  onVerifyDns,
  onProbeDhcp,
  onDeleteUpnp,
  onAckAlert,
  onIgnoreAlert,
  onRemoveIgnore,
  onClearAcked,
  onToggleToast,
  onSaveBaseline,
}: WatchdogViewProps) {
  const [alertTab, setAlertTab] = useState<AlertTab>("active");
  const [showArpTable, setShowArpTable] = useState(false);
  const [showHostsTable, setShowHostsTable] = useState(false);
  const [showIgnoreRules, setShowIgnoreRules] = useState(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const devicesByMac = new Map<string, DeviceInfo>();
  const devicesByIp = new Map<string, DeviceInfo>();
  for (const d of devices) {
    const m = normMac(d.mac);
    if (m) devicesByMac.set(m, d);
    if (d.ip) devicesByIp.set(d.ip, d);
  }

  const alerts = snapshot?.alerts ?? [];
  const visibleAlerts = alerts.filter((a) => {
    if (alertTab === "active") return a.active && !a.ignored;
    if (alertTab === "ignored") return a.ignored;
    return true;
  });

  const activeHigh = snapshot?.active_high_count ?? 0;
  const activeWarn = snapshot?.active_warning_count ?? 0;
  const toastEnabled = snapshot?.settings.toast_enabled ?? true;
  const baseSource =
    snapshot?.baseline_source === "baseline"
      ? "BASE"
      : snapshot?.baseline_source === "auto_learned"
        ? "AUTO_LEARN"
        : "UNSET";

  return (
    <main className="watchdog-view">
      {/* Top Toolbar */}
      <div className="pane watchdog-toolbar-pane">
        <div className="watchdog-toolbar">
          <div className="watchdog-toolbar-left">
            <span className="pane-title">┌─[04: WATCHDOG]</span>
            <span
              className={`wd-status-pill ${
                activeHigh > 0
                  ? "wd-status-alert wd-pulse"
                  : activeWarn > 0
                    ? "wd-status-warn"
                    : "wd-status-ok"
              }`}
            >
              {activeHigh > 0
                ? `${activeHigh} HIGH`
                : activeWarn > 0
                  ? `${activeWarn} WARN`
                  : "ALL CLEAR"}
            </span>
            <span className="wd-meta">
              REF: <strong>{baseSource}</strong>
              {snapshot?.baseline_saved_at
                ? ` (${fmtTime(snapshot.baseline_saved_at)})`
                : ""}
            </span>
            <span className="wd-meta">
              FAST: {fmtTime(snapshot?.last_fast_tick)} (5s) · UPNP:{" "}
              {fmtTime(snapshot?.last_upnp_tick)} (60s)
            </span>
          </div>

          <div className="watchdog-toolbar-right">
            <TuiTooltip {...FIELD_EXPLANATIONS.setBaseline}>
              <button type="button" className="btn btn-sm" onClick={onSaveBaseline}>
                [=] SET_BASELINE
              </button>
            </TuiTooltip>
            <button
              type="button"
              className="btn btn-sm"
              disabled={refreshing}
              onClick={() => onRefresh(false)}
            >
              {refreshing ? "[CHECKING…]" : "[↻ CHECK NOW]"}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={upnpRefreshing}
              onClick={() => onRefresh(true)}
            >
              {upnpRefreshing ? "[AUDITING…]" : "[↻ UPNP]"}
            </button>
            <TuiTooltip {...FIELD_EXPLANATIONS.watchdogToast}>
              <button
                type="button"
                className={`btn btn-sm ${toastEnabled ? "btn-active-sage" : ""}`}
                onClick={() => onToggleToast(!toastEnabled)}
              >
                [TOAST: {toastEnabled ? "ON" : "OFF"}]
              </button>
            </TuiTooltip>
          </div>
        </div>
        {error && <div className="watchdog-error-banner">ERROR: {error}</div>}
      </div>

      {/* Live Alert Feed */}
      <section className="pane watchdog-alerts-pane">
        <div className="pane-header">
          <div className="watchdog-alert-tabs">
            <span>┌─[ALERT_FEED]</span>
            <button
              type="button"
              className={`wd-tab-btn ${alertTab === "active" ? "active" : ""}`}
              onClick={() => setAlertTab("active")}
            >
              ACTIVE ({alerts.filter((a) => a.active && !a.ignored).length})
            </button>
            <button
              type="button"
              className={`wd-tab-btn ${alertTab === "all" ? "active" : ""}`}
              onClick={() => setAlertTab("all")}
            >
              ALL ({alerts.length})
            </button>
            <button
              type="button"
              className={`wd-tab-btn ${alertTab === "ignored" ? "active" : ""}`}
              onClick={() => setAlertTab("ignored")}
            >
              IGNORED ({alerts.filter((a) => a.ignored).length})
            </button>
          </div>
          <div className="watchdog-alert-actions">
            {(snapshot?.ignore_rules.length ?? 0) > 0 && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowIgnoreRules((v) => !v)}
              >
                {showIgnoreRules
                  ? "[-] HIDE RULES"
                  : `[+] IGNORE RULES (${snapshot?.ignore_rules.length ?? 0})`}
              </button>
            )}
            <button type="button" className="btn btn-sm" onClick={onClearAcked}>
              [CLEAR ACK]
            </button>
          </div>
        </div>

        {showIgnoreRules && snapshot && snapshot.ignore_rules.length > 0 && (
          <div className="wd-ignore-bar">
            {snapshot.ignore_rules.map((rule) => (
              <span key={rule.fingerprint} className="wd-ignore-chip">
                <span>
                  [{rule.category.toUpperCase()}] {rule.label}
                </span>
                <button
                  type="button"
                  className="wd-chip-restore"
                  onClick={() => onRemoveIgnore(rule.fingerprint)}
                >
                  [RESTORE]
                </button>
              </span>
            ))}
          </div>
        )}

        <div className="watchdog-alerts-list">
          {visibleAlerts.length === 0 ? (
            <div className="wd-empty">
              {alertTab === "active"
                ? "No active watchdog alerts — gateway, DNS, hosts, DHCP, and UPnP checks are clean."
                : "No alerts recorded in this view."}
            </div>
          ) : (
            visibleAlerts.map((alert) => (
              <div
                key={alert.id}
                className={`watchdog-alert-row sev-${alert.severity} ${
                  alert.active ? "" : "inactive"
                } ${alert.acknowledged ? "acked" : ""}`}
              >
                <div className="wd-alert-main">
                  <div className="wd-alert-top">
                    <span className={`wd-sev-tag sev-${alert.severity}`}>
                      {alert.severity.toUpperCase()}
                    </span>
                    <span className="wd-cat-tag">
                      [{alert.category.toUpperCase()}]
                    </span>
                    {!alert.active && <span className="wd-resolved-tag">RESOLVED</span>}
                    {alert.acknowledged && <span className="wd-acked-tag">ACK</span>}
                    <strong className="wd-alert-title">{alert.title}</strong>
                  </div>
                  <div className="wd-alert-detail">{alert.detail}</div>
                  {(() => {
                    const mergedHosts = (alert.hosts ?? []).map((h) =>
                      mergeHostWithDevices(h, devicesByMac, devicesByIp)
                    );
                    if (mergedHosts.length === 0) return null;
                    return (
                      <div className="wd-host-chips">
                        {mergedHosts.map((h, idx) => {
                          const label = h.custom_name || h.display_name;
                          return (
                            <span key={`${h.mac ?? h.ip ?? idx}`} className="wd-host-chip-group">
                              {label && (
                                <span className="wd-host-chip">
                                  HOST: <strong>{label}</strong>
                                </span>
                              )}
                              {h.dhcp_host && (
                                <span className="wd-host-chip mono">
                                  DHCP_HOST: <strong>{h.dhcp_host}</strong>
                                </span>
                              )}
                              {!h.dhcp_host && h.hostname && h.hostname !== label && (
                                <span className="wd-host-chip mono">
                                  HOSTNAME: <strong>{h.hostname}</strong>
                                </span>
                              )}
                              {h.category && (
                                <span className="wd-host-chip">
                                  CAT: {h.category}
                                </span>
                              )}
                              {h.trust_status && (
                                <span className={`wd-host-chip trust-${h.trust_status}`}>
                                  TRUST: {h.trust_status.toUpperCase()}
                                </span>
                              )}
                              {h.is_randomized_mac && (
                                <span className="wd-host-chip laa">
                                  LAA / RANDOMIZED
                                </span>
                              )}
                            </span>
                          );
                        })}
                      </div>
                    );
                  })()}
                  {(alert.likely_causes?.length ?? 0) > 0 && (
                    <div className="wd-causes-box">
                      <div className="wd-causes-title">POSSIBLE EXPLANATIONS:</div>
                      <ul className="wd-causes-list">
                        {alert.likely_causes!.map((cause, idx) => (
                          <li key={idx}>{cause}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  <div className="wd-alert-meta">
                    FIRST: {fmtTime(alert.first_seen)} · LAST:{" "}
                    {fmtTime(alert.last_seen)} · ×{alert.occurrences}
                  </div>
                </div>
                <div className="wd-alert-btns">
                  {!alert.acknowledged && !alert.ignored && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onAckAlert(alert.id)}
                    >
                      [ACK]
                    </button>
                  )}
                  {!alert.ignored && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onIgnoreAlert(alert.id)}
                    >
                      [IGNORE]
                    </button>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      </section>

      {/* 2x2 Guard Grid */}
      <div className="watchdog-grid">
        {/* 1. ARP / Gateway Spoof Guard */}
        <section className="pane wd-card">
          <div className="pane-header">
            <TuiTooltip {...FIELD_EXPLANATIONS.watchdogArp} underline>
              <span>┌─[ARP / GATEWAY GUARD]</span>
            </TuiTooltip>
            <span className={`wd-status-pill ${statusPillClass(snapshot?.arp.status ?? "ok")}`}>
              {statusPillLabel(snapshot?.arp.status ?? "ok")}
            </span>
          </div>
          <div className="wd-card-body">
            <div className="wd-kv-grid">
              <span className="wd-k">IFACE:</span>
              <span className="wd-v">{snapshot?.arp.interface_name ?? "—"}</span>
              <span className="wd-k">GATEWAY IP:</span>
              <span className="wd-v mono">{snapshot?.arp.gateway_ip ?? "—"}</span>
              <span className="wd-k">CURRENT MAC:</span>
              <span className="wd-v mono">{snapshot?.arp.gateway_mac ?? "—"}</span>
              <span className="wd-k">EXPECTED MAC:</span>
              <span className="wd-v mono">
                {snapshot?.arp.expected_gateway_mac ?? "—"}
              </span>
              <span className="wd-k">ARP ENTRIES:</span>
              <span className="wd-v">{snapshot?.arp.neighbor_count ?? 0}</span>
              <span className="wd-k">DUP MACS:</span>
              <span
                className={`wd-v ${
                  (snapshot?.arp.duplicate_macs.length ?? 0) > 0
                    ? "telemetry-val-danger"
                    : ""
                }`}
              >
                {snapshot?.arp.duplicate_macs.length ?? 0}
              </span>
            </div>

            {(snapshot?.arp.duplicate_macs.length ?? 0) > 0 && (
              <div className="wd-inline-warn">
                {snapshot?.arp.duplicate_macs.map((d) => (
                  <div key={d.mac} className="mono">
                    {d.mac} ({d.vendor ?? "Unknown"}) → {d.ips.join(", ")}
                  </div>
                ))}
              </div>
            )}

            <button
              type="button"
              className="btn btn-sm wd-expand-btn"
              onClick={() => setShowArpTable((v) => !v)}
            >
              {showArpTable
                ? `[-] HIDE ARP CACHE (${snapshot?.arp.neighbor_count ?? 0})`
                : `[+] SHOW ARP CACHE (${snapshot?.arp.neighbor_count ?? 0})`}
            </button>

            {showArpTable && (
              <div className="wd-table-wrap">
                <table className="wd-table">
                  <thead>
                    <tr>
                      <th>IP</th>
                      <th>MAC</th>
                      <th>HOST / DHCP_HOST</th>
                      <th>VENDOR</th>
                      <th>STATE</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(snapshot?.arp.neighbors ?? []).map((n) => {
                      const live =
                        devicesByMac.get(normMac(n.mac)) ?? devicesByIp.get(n.ip);
                      const hostName =
                        live?.custom_name || live?.display_name || n.display_name || null;
                      const dhcpHost = live?.dhcp?.hostname || n.dhcp_host || null;
                      const isLaa = live?.is_randomized_mac || n.is_randomized_mac || false;
                      return (
                        <tr key={`${n.ip}-${n.mac}`}>
                          <td className="mono">
                            {n.ip} {n.is_gateway ? <span className="wd-mini-tag">GW</span> : null}
                          </td>
                          <td className="mono">
                            {n.mac} {isLaa ? <span className="wd-mini-tag accent">LAA</span> : null}
                          </td>
                          <td>
                            {hostName ? <strong>{hostName}</strong> : "—"}
                            {dhcpHost && dhcpHost !== hostName ? (
                              <span className="wd-meta mono"> ({dhcpHost})</span>
                            ) : null}
                          </td>
                          <td>{live?.vendor ?? n.vendor ?? "—"}</td>
                          <td>{n.state.toUpperCase()}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>

        {/* 2. Router UPnP IGD Port Forwards */}
        <section className="pane wd-card">
          <div className="pane-header">
            <TuiTooltip {...FIELD_EXPLANATIONS.watchdogUpnp} underline>
              <span>┌─[UPnP IGD PORT FORWARDS]</span>
            </TuiTooltip>
            <span
              className={`wd-status-pill ${
                (snapshot?.upnp.mappings.some((m) => m.is_new_vs_baseline || m.is_risky_port))
                  ? "wd-status-warn"
                  : snapshot?.upnp.available
                    ? "wd-status-ok"
                    : "wd-status-muted"
              }`}
            >
              {snapshot?.upnp.available
                ? `${snapshot.upnp.mappings.length} FWD`
                : "OFF"}
            </span>
          </div>
          <div className="wd-card-body">
            <div className="wd-kv-grid">
              <span className="wd-k">ROUTER:</span>
              <span className="wd-v">
                {snapshot?.upnp.gateway_name ?? snapshot?.upnp.gateway_ip ?? "—"}
              </span>
              <span className="wd-k">WAN EXT IP:</span>
              <span className="wd-v mono">{snapshot?.upnp.external_ip ?? "—"}</span>
            </div>
            <div className="wd-status-note">{snapshot?.upnp.status_message}</div>

            {(snapshot?.upnp.mappings.length ?? 0) > 0 && (
              <div className="wd-table-wrap">
                <table className="wd-table">
                  <thead>
                    <tr>
                      <th>PROTO</th>
                      <th>EXT</th>
                      <th>LAN TARGET</th>
                      <th>DESC</th>
                      <th>FLAGS</th>
                      <th>ACTION</th>
                    </tr>
                  </thead>
                  <tbody>
                    {snapshot?.upnp.mappings.map((m) => (
                      <tr key={m.id}>
                        <td className="mono">{m.protocol}</td>
                        <td className="mono">{m.external_port}</td>
                        <td className="mono">
                          {m.internal_client}:{m.internal_port}
                          {(() => {
                            const target = devicesByIp.get(m.internal_client);
                            const name = target?.custom_name || target?.display_name || target?.dhcp?.hostname;
                            return name ? <span className="wd-meta"> ({name})</span> : null;
                          })()}
                        </td>
                        <td title={m.description || "unnamed"}>
                          {m.description || "—"}
                        </td>
                        <td>
                          {m.is_new_vs_baseline && (
                            <span className="wd-mini-tag warn">NEW</span>
                          )}
                          {m.is_risky_port && (
                            <span
                              className="wd-mini-tag danger"
                              title={m.risk_reason ?? "Risky port"}
                            >
                              RISK
                            </span>
                          )}
                          {!m.is_new_vs_baseline && !m.is_risky_port && (
                            <span className="wd-mini-tag">BASE</span>
                          )}
                        </td>
                        <td>
                          {confirmDeleteId === m.id ? (
                            <span className="wd-confirm-inline">
                              <button
                                type="button"
                                className="btn btn-sm btn-danger"
                                disabled={deletingId === m.id}
                                onClick={async () => {
                                  setDeletingId(m.id);
                                  try {
                                    await onDeleteUpnp({
                                      control_url: m.control_url,
                                      service_type: m.service_type,
                                      remote_host: m.remote_host,
                                      external_port: m.external_port,
                                      protocol: m.protocol,
                                    });
                                  } finally {
                                    setDeletingId(null);
                                    setConfirmDeleteId(null);
                                  }
                                }}
                              >
                                {deletingId === m.id ? "…" : "CONFIRM"}
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => setConfirmDeleteId(null)}
                              >
                                CANCEL
                              </button>
                            </span>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => setConfirmDeleteId(m.id)}
                            >
                              [DELETE]
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>

        {/* 3. DNS & Hosts File Guard */}
        <section className="pane wd-card">
          <div className="pane-header">
            <TuiTooltip {...FIELD_EXPLANATIONS.watchdogDns} underline>
              <span>┌─[DNS &amp; HOSTS GUARD]</span>
            </TuiTooltip>
            <div className="wd-header-right">
              {snapshot?.dns.vpn_active && (
                <span className="wd-mini-tag accent" title={snapshot.dns.vpn_interfaces.join(", ")}>
                  VPN ACTIVE
                </span>
              )}
              <span className={`wd-status-pill ${statusPillClass(snapshot?.dns.status ?? "ok")}`}>
                {statusPillLabel(snapshot?.dns.status ?? "ok")}
              </span>
            </div>
          </div>
          <div className="wd-card-body">
            <div className="wd-kv-grid">
              <span className="wd-k">ACTIVE DNS:</span>
              <span className="wd-v mono">
                {snapshot?.dns.dns_servers.length
                  ? snapshot.dns.dns_servers.join(", ")
                  : "—"}
              </span>
              <span className="wd-k">EXPECTED DNS:</span>
              <span className="wd-v mono">
                {snapshot?.dns.expected_dns_servers.length
                  ? snapshot.dns.expected_dns_servers.join(", ")
                  : "—"}
              </span>
              <span className="wd-k">HOSTS SHA-256:</span>
              <span className="wd-v mono">
                {snapshot?.dns.hosts_sha256
                  ? `${snapshot.dns.hosts_sha256.slice(0, 16)}…`
                  : "—"}
                {snapshot?.dns.expected_hosts_sha256 &&
                snapshot.dns.hosts_sha256 !== snapshot.dns.expected_hosts_sha256 ? (
                  <span className="wd-mini-tag warn">MODIFIED</span>
                ) : null}
              </span>
              <span className="wd-k">HOSTS ENTRIES:</span>
              <span className="wd-v">{snapshot?.dns.hosts_entry_count ?? 0}</span>
            </div>

            <div className="wd-action-row">
              <TuiTooltip {...FIELD_EXPLANATIONS.watchdogVerifyDns}>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={verifyingDns}
                  onClick={() => void onVerifyDns()}
                >
                  {verifyingDns ? "[VERIFYING DOH…]" : "[VERIFY DNS]"}
                </button>
              </TuiTooltip>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowHostsTable((v) => !v)}
              >
                {showHostsTable
                  ? "[-] HIDE HOSTS"
                  : `[+] SHOW HOSTS (${snapshot?.dns.hosts_entry_count ?? 0})`}
              </button>
            </div>

            {snapshot?.dns.last_verify && (
              <div
                className={`wd-verify-box ${
                  snapshot.dns.last_verify.status === "alert"
                    ? "alert"
                    : snapshot.dns.last_verify.status === "error"
                      ? "muted"
                      : "ok"
                }`}
              >
                <div className="wd-verify-summary">
                  <strong>{snapshot.dns.last_verify.summary}</strong>
                  <span className="wd-meta">
                    {fmtTime(snapshot.dns.last_verify.checked_at)}
                  </span>
                </div>
                <div className="wd-verify-items">
                  {snapshot.dns.last_verify.checks.map((c) => (
                    <div key={c.domain} className="wd-verify-item mono">
                      <span className={c.matched ? "wd-ok-text" : "wd-alert-text"}>
                        {c.matched ? "✓" : "✗"} {c.domain}
                      </span>
                      <span>
                        local=[{c.local_ips.join(",") || "∅"}] vs doh=[
                        {c.doh_ips.join(",") || "∅"}]
                      </span>
                    </div>
                  ))}
                  {snapshot.dns.last_verify.nxdomain_hijacked && (
                    <div className="wd-alert-text mono">
                      ✗ NXDOMAIN redirected to{" "}
                      {snapshot.dns.last_verify.nxdomain_ips.join(", ")}
                    </div>
                  )}
                </div>
              </div>
            )}

            {showHostsTable && (
              <div className="wd-table-wrap">
                <table className="wd-table">
                  <thead>
                    <tr>
                      <th>IP</th>
                      <th>HOSTNAMES</th>
                      <th>CHECK</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(snapshot?.dns.hosts_entries ?? []).map((h, idx) => (
                      <tr key={`${h.ip}-${idx}`} className={h.suspicious ? "wd-row-danger" : ""}>
                        <td className="mono">{h.ip}</td>
                        <td className="mono">{h.hostnames.join(", ")}</td>
                        <td title={h.reason ?? "OK"}>
                          {h.suspicious ? (
                            <span className="wd-mini-tag danger">SUSPICIOUS</span>
                          ) : (
                            "OK"
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>

        {/* 4. Rogue DHCP Server Guard */}
        <section className="pane wd-card">
          <div className="pane-header">
            <TuiTooltip {...FIELD_EXPLANATIONS.watchdogDhcp} underline>
              <span>┌─[ROGUE DHCP GUARD]</span>
            </TuiTooltip>
            <span className={`wd-status-pill ${statusPillClass(snapshot?.dhcp.status ?? "ok")}`}>
              {statusPillLabel(snapshot?.dhcp.status ?? "ok")}
            </span>
          </div>
          <div className="wd-card-body">
            <div className="wd-kv-grid">
              <span className="wd-k">ADAPTER DHCP:</span>
              <span className="wd-v mono">
                {snapshot?.dhcp.adapter_dhcp_server ?? "—"}
              </span>
              <span className="wd-k">EXPECTED DHCP:</span>
              <span className="wd-v mono">
                {snapshot?.dhcp.expected_dhcp_server ?? "—"}
              </span>
              <span className="wd-k">UDP/67 LISTENER:</span>
              <span className="wd-v">
                {snapshot?.dhcp.passive_listener_active ? "ACTIVE" : "INACTIVE"}
              </span>
            </div>
            {snapshot?.dhcp.passive_listener_status && (
              <div className="wd-status-note">
                {snapshot.dhcp.passive_listener_status}
              </div>
            )}

            <div className="wd-action-row">
              <TuiTooltip {...FIELD_EXPLANATIONS.watchdogProbeDhcp}>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={probingDhcp}
                  onClick={() => void onProbeDhcp()}
                >
                  {probingDhcp ? "[PROBING…]" : "[PROBE DHCP]"}
                </button>
              </TuiTooltip>
            </div>

            {snapshot?.dhcp.last_probe && (
              <div
                className={`wd-verify-box ${
                  snapshot.dhcp.last_probe.status === "rogue_detected"
                    ? "alert"
                    : snapshot.dhcp.last_probe.status === "unavailable"
                      ? "muted"
                      : "ok"
                }`}
              >
                <div className="wd-verify-summary">
                  <span>{snapshot.dhcp.last_probe.message}</span>
                  <span className="wd-meta">
                    {fmtTime(snapshot.dhcp.last_probe.probed_at)}
                  </span>
                </div>
              </div>
            )}

            {(snapshot?.dhcp.observed_servers.length ?? 0) > 0 && (
              <div className="wd-table-wrap">
                <table className="wd-table">
                  <thead>
                    <tr>
                      <th>SERVER IP</th>
                      <th>SOURCE</th>
                      <th>LEASES</th>
                      <th>STATUS</th>
                    </tr>
                  </thead>
                  <tbody>
                    {snapshot?.dhcp.observed_servers.map((srv) => (
                      <tr key={`${srv.server_ip}-${srv.source}`} className={!srv.expected ? "wd-row-danger" : ""}>
                        <td className="mono">{srv.server_ip}</td>
                        <td>{srv.source}</td>
                        <td className="mono">{srv.lease_count}</td>
                        <td>
                          <span className={`wd-mini-tag ${srv.expected ? "" : "danger"}`}>
                            {srv.expected ? "EXPECTED" : "ROGUE"}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      </div>
    </main>
  );
}
