import { useEffect, useState } from "react";
import {
  DeepInvestigationProgress,
  DeepInvestigationResult,
  DeviceInfo,
  MdnsService,
  TrustStatus,
} from "../types/network";
import {
  explainCategory,
  explainHttpStatus,
  explainLatency,
  explainMac,
  explainMdnsService,
  explainNetbiosEntry,
  explainPort,
  explainTtl,
  FIELD_EXPLANATIONS,
  getDetectedHostname,
  TRUST_EXPLANATIONS,
} from "../utils/explanations";
import { CategoryIcon, categoryIconTone, DEVICE_CATEGORIES } from "./CategoryIcon";
import {
  buildIpWebUrl,
  buildPortHttpUrl,
  classifyIpScope,
  ipScopeClass,
  ipScopeLabel,
  sanitizeHttpUrl,
} from "../utils/ipScope";
import { TuiTooltip } from "./TuiTooltip";
import { ExternalIpInfoLink } from "./ExternalIpInfoLink";
import { useUrlOpener } from "../context/UrlOpenContext";

interface DeviceDetailPanelProps {
  device: DeviceInfo | null;
  selfIps: ReadonlySet<string>;
  onUpdateMeta: (
    deviceId: string,
    trustStatus: TrustStatus,
    customName: string | null,
    customCategory: string | null,
    notes: string | null
  ) => Promise<void>;
  onUpdateCategory: (deviceId: string, customCategory: string | null) => Promise<void>;
  investigatingDeviceId: string | null;
  investigationProgress: DeepInvestigationProgress | null;
  investigationResult: DeepInvestigationResult | null;
  investigationError: string | null;
  onStartDeepInvestigation: (device: DeviceInfo) => Promise<void>;
  onCancelDeepInvestigation: (deviceId: string) => Promise<void>;
}

const TRUST_BTNS: { status: TrustStatus; label: string }[] = [
  { status: "safe", label: "[SAFE]" },
  { status: "unknown", label: "[UNKN]" },
  { status: "suspicious", label: "[SUSP]" },
  { status: "untrusted", label: "[UNTR]" },
];

function buildMdnsHttpUrl(ip: string, svc: MdnsService): string | null {
  const host = ip.trim();
  if (!host || host === "—" || svc.port <= 0) return null;
  const st = svc.service_type.toLowerCase();
  if (!st.startsWith("_http.") && !st.startsWith("_https.")) {
    return null;
  }
  const isHttps = st.startsWith("_https.");
  const scheme = isHttps ? "https" : "http";
  const defaultPort = isHttps ? 443 : 80;
  const portSuffix = svc.port === defaultPort ? "" : `:${svc.port}`;
  return sanitizeHttpUrl(`${scheme}://${host}${portSuffix}/`);
}

export function DeviceDetailPanel({
  device,
  selfIps,
  onUpdateMeta,
  onUpdateCategory,
  investigatingDeviceId,
  investigationProgress,
  investigationResult,
  investigationError,
  onStartDeepInvestigation,
  onCancelDeepInvestigation,
}: DeviceDetailPanelProps) {
  const { openUrlPrompt } = useUrlOpener();
  const [customName, setCustomName] = useState("");
  const [categoryChoice, setCategoryChoice] = useState<string>("__auto__");
  const [customCategoryText, setCustomCategoryText] = useState("");
  const [notes, setNotes] = useState("");
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    setCustomName(device?.custom_name ?? "");
    const existingCat = device?.custom_category ?? null;
    if (!existingCat) {
      setCategoryChoice("__auto__");
      setCustomCategoryText("");
    } else if (DEVICE_CATEGORIES.includes(existingCat)) {
      setCategoryChoice(existingCat);
      setCustomCategoryText("");
    } else {
      setCategoryChoice("__custom__");
      setCustomCategoryText(existingCat);
    }
    setNotes(device?.notes ?? "");
    setSavedNotice(false);
  }, [device?.id, device?.custom_name, device?.custom_category, device?.notes]);

  if (!device) {
    return (
      <aside className="pane">
        <div className="pane-header">
          <span>┌─[02: NODE_INSPECTOR]</span>
          <span className="pane-header-meta">IDLE</span>
        </div>
        <div className="empty-state">
          <div style={{ fontWeight: 700, color: "var(--accent-bright)" }}>
            -- SELECT NODE FROM HOST_MATRIX --
          </div>
          <div style={{ maxWidth: 320 }}>
            Inspect MAC OUI vendor, open TCP ports, HTTP banners/titles, TLS
            certificates, mDNS/Bonjour services, UPnP XML descriptors, NetBIOS
            tables, and set operator trust classification.
          </div>
        </div>
      </aside>
    );
  }

  const flashSaved = () => {
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 1800);
  };

  const resolvedCategoryValue = (): string | null => {
    if (categoryChoice === "__auto__") return null;
    if (categoryChoice === "__custom__") return customCategoryText.trim() || null;
    return categoryChoice;
  };

  const handleTrustClick = async (status: TrustStatus) => {
    setSaving(true);
    try {
      await onUpdateMeta(
        device.id,
        status,
        customName.trim() || null,
        resolvedCategoryValue(),
        notes.trim() || null
      );
      flashSaved();
    } finally {
      setSaving(false);
    }
  };

  const handleCategorySelectChange = async (val: string) => {
    setCategoryChoice(val);
    if (val === "__custom__") {
      return;
    }
    const nextCat = val === "__auto__" ? null : val;
    setSaving(true);
    try {
      await onUpdateMeta(
        device.id,
        device.trust_status,
        customName.trim() || null,
        nextCat,
        notes.trim() || null
      );
      flashSaved();
    } finally {
      setSaving(false);
    }
  };

  const handleSaveText = async (onlyIfChanged = false) => {
    const nextName = customName.trim() || null;
    const nextCat = resolvedCategoryValue();
    const nextNotes = notes.trim() || null;
    if (
      onlyIfChanged &&
      nextName === (device.custom_name ?? null) &&
      nextCat === (device.custom_category ?? null) &&
      nextNotes === (device.notes ?? null)
    ) {
      return;
    }
    setSaving(true);
    try {
      await onUpdateMeta(device.id, device.trust_status, nextName, nextCat, nextNotes);
      flashSaved();
    } finally {
      setSaving(false);
    }
  };

  const detectedHost = getDetectedHostname(device);
  const ipScope = device.is_local_host
    ? "self"
    : classifyIpScope(device.ip, selfIps);
  const ipClass = `ip-addr ${ipScopeClass(ipScope)}`;
  const ipTitle = ipScopeLabel(ipScope) || undefined;
  const has80 = device.open_ports.some((p) => p.port === 80);
  const has443 = device.open_ports.some((p) => p.port === 443);
  const ipHref = buildIpWebUrl(device.ip, has443 && !has80 ? 443 : null);

  return (
    <aside className="pane">
      <div className="pane-header">
        <span>┌─[02: NODE_INSPECTOR]</span>
        <span className="pane-header-meta">NODE // {device.ip}</span>
      </div>

      <div className="detail-scroll">
        <div className="detail-header">
          <div>
            <div className="detail-title-row">
              <span className={`host-cat-badge ${categoryIconTone(device.device_category)}`}>
                <CategoryIcon category={device.device_category} size={15} />
              </span>
              <div className="detail-title">
                {device.display_name}
                {detectedHost && (
                  <span className="muted" style={{ fontWeight: 400 }}>
                    {" "}
                    ({detectedHost})
                  </span>
                )}
              </div>
            </div>
            <div className="detail-subtitle">
              <span className="ip-endpoint-wrap">
                {ipHref ? (
                  <a
                    className="ip-link"
                    href={ipHref}
                    onClick={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      openUrlPrompt(ipHref, `HOST IP · ${device.ip}`);
                    }}
                    title={
                      ipTitle
                        ? `${ipTitle} · Open ${ipHref}`
                        : `Open ${ipHref}`
                    }
                  >
                    <span className={ipClass}>{device.ip}</span>
                  </a>
                ) : (
                  <span className={ipClass} title={ipTitle}>
                    {device.ip}
                  </span>
                )}
                {ipScope === "external" && (
                  <ExternalIpInfoLink
                    addr={device.ip}
                    port={has443 && !has80 ? 443 : null}
                  />
                )}
              </span>{" "}
              · {device.mac ?? "NO_MAC"} ·{" "}
              <TuiTooltip {...explainCategory(device.device_category)} underline>
                <span>{device.device_category}</span>
              </TuiTooltip>
            </div>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", justifyContent: "flex-end" }}>
            {investigatingDeviceId === device.id ? (
              <button
                type="button"
                className="btn btn-sm btn-danger"
                onClick={() => void onCancelDeepInvestigation(device.id)}
                title="Cancel active 65,535-port deep investigation"
              >
                [■ ABORT_INVESTIGATE]
              </button>
            ) : (
              <TuiTooltip {...FIELD_EXPLANATIONS.deepInvestigate}>
                <button
                  type="button"
                  className="btn btn-sm btn-investigate"
                  disabled={investigatingDeviceId !== null}
                  onClick={() => void onStartDeepInvestigation(device)}
                >
                  [⚡ DEEP_INVESTIGATE]
                </button>
              </TuiTooltip>
            )}
            <TuiTooltip {...TRUST_EXPLANATIONS[device.trust_status]}>
              <span className={`trust-token token-${device.trust_status}`}>
                [{device.trust_status.toUpperCase()}]
              </span>
            </TuiTooltip>
          </div>
        </div>

        {/* Live Deep Investigation Progress / Error */}
        {investigatingDeviceId === device.id && investigationProgress && (
          <div className="investigation-progress-box">
            <div className="investigation-progress-top">
              <span className="investigation-stage-tag">
                {investigationProgress.stage.toUpperCase()}
              </span>
              <span>
                {investigationProgress.ports_scanned.toLocaleString()} /{" "}
                {investigationProgress.total_ports.toLocaleString()} PORTS ·{" "}
                {investigationProgress.open_ports_found} OPEN ·{" "}
                {investigationProgress.percent}%
              </span>
            </div>
            <div className="investigation-bar-track">
              <div
                className="investigation-bar-fill"
                style={{ width: `${Math.min(100, investigationProgress.percent)}%` }}
              />
            </div>
            <div className="muted" style={{ fontSize: 11 }}>
              {investigationProgress.message}
            </div>
          </div>
        )}

        {investigationError && (
          <div className="banner-error" style={{ fontSize: 11.5 }}>
            DEEP_INVESTIGATE ERROR: {investigationError}
          </div>
        )}

        {/* Deep Investigation Dossier */}
        {investigationResult && (
          <div className="section-card dossier-card">
            <div className="section-title">
              <span>
                -- DEEP_INVESTIGATION_DOSSIER
                {investigatingDeviceId === device.id ? (
                  <span style={{ color: "var(--accent-bright)", marginLeft: 8 }}>
                    [STREAMING_LIVE]
                  </span>
                ) : null}
              </span>
              <span className="muted" style={{ fontWeight: 400 }}>
                {investigationResult.ports_scanned.toLocaleString()} PORTS ·{" "}
                {investigationResult.open_ports.length} OPEN ·{" "}
                {(investigationResult.duration_ms / 1000).toFixed(1)}s
                {investigationResult.cancelled ? " · ABORTED" : ""}
              </span>
            </div>

            {investigatingDeviceId === device.id &&
              investigationResult.open_ports.length > 0 &&
              (investigationResult.port_insights?.length ?? 0) === 0 && (
                <div style={{ marginBottom: 10 }}>
                  <div className="dossier-subhead">
                    LIVE_DISCOVERED_PORTS ({investigationResult.open_ports.length})
                  </div>
                  <div className="hypothesis-evidence">
                    {investigationResult.open_ports.map((p) => (
                      <span key={p.port} className="tag">
                        {p.port}/{p.service}
                      </span>
                    ))}
                  </div>
                </div>
              )}

            {investigationResult.hypotheses.length > 0 && (
              <div style={{ marginBottom: 10 }}>
                <div className="dossier-subhead">DEVICE_TYPE_HYPOTHESES</div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {investigationResult.hypotheses.map((hyp, idx) => {
                    const isCurrentCategory = device.device_category === hyp.category;
                    return (
                      <div key={idx} className="hypothesis-row">
                        <div className="hypothesis-head">
                          <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                            <span className="hypothesis-conf">{hyp.confidence}%</span>
                            <span style={{ fontWeight: 700, color: "var(--text-primary)" }}>
                              {hyp.label}
                            </span>
                            <span className="tag">{hyp.category}</span>
                          </div>
                          {!isCurrentCategory && (
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => void onUpdateCategory(device.id, hyp.category)}
                              title={`Set device category to ${hyp.category}`}
                            >
                              [APPLY_CAT]
                            </button>
                          )}
                        </div>
                        {hyp.evidence.length > 0 && (
                          <div className="hypothesis-evidence">
                            {hyp.evidence.map((ev, eidx) => (
                              <span key={eidx} className="tag">
                                {ev}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {(investigationResult.port_insights?.length ?? 0) > 0 && (
              <div style={{ marginBottom: 10 }}>
                <div className="dossier-subhead">
                  OPEN_PORT_ANALYSIS ({investigationResult.port_insights?.length ?? 0})
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {(investigationResult.port_insights ?? []).map((pi) => {
                    const confClass =
                      pi.confidence >= 80
                        ? "conf-high"
                        : pi.confidence >= 55
                        ? "conf-med"
                        : "conf-low";
                    const sourceLabel = pi.source.toUpperCase();
                    return (
                      <div key={pi.port} className="port-insight-card">
                        <div className="port-insight-head">
                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              flexWrap: "wrap",
                              gap: 6,
                              minWidth: 0,
                            }}
                          >
                            <span style={{ fontWeight: 700, color: "var(--accent-bright)" }}>
                              {pi.protocol.toUpperCase()} :{pi.port}
                            </span>
                            <span style={{ fontWeight: 700, color: "var(--text-primary)" }}>
                              {pi.best_guess}
                            </span>
                          </div>
                          <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                            <span className="port-source-tag">{sourceLabel}</span>
                            <span className={`hypothesis-conf ${confClass}`}>
                              {pi.confidence}%
                            </span>
                          </div>
                        </div>

                        <div className="port-insight-usage">{pi.likely_usage}</div>

                        {(pi.iana_service || pi.nmap_service) && (
                          <div className="muted" style={{ fontSize: 10.5, marginTop: 4 }}>
                            {pi.iana_service
                              ? `IANA: ${pi.iana_service}${
                                  pi.iana_description ? ` — ${pi.iana_description}` : ""
                                }`
                              : ""}
                            {pi.iana_service && pi.nmap_service ? " · " : ""}
                            {pi.nmap_service ? `Nmap: ${pi.nmap_service}` : ""}
                          </div>
                        )}

                        {(pi.evidence.length > 0 || pi.web_sources.length > 0) && (
                          <div className="hypothesis-evidence">
                            {pi.evidence.map((ev, eidx) => (
                              <span key={`ev-${eidx}`} className="tag">
                                {ev}
                              </span>
                            ))}
                            {pi.web_sources.map((ws, widx) => {
                              const safeUrl = sanitizeHttpUrl(ws.url);
                              if (!safeUrl) return null;
                              return (
                                <a
                                  key={`ws-${widx}`}
                                  href={safeUrl}
                                  onClick={(e) => {
                                    e.preventDefault();
                                    e.stopPropagation();
                                    openUrlPrompt(safeUrl, `${ws.source} · ${ws.title}`);
                                  }}
                                  className="btn btn-sm btn-link"
                                  title={`${ws.source}: ${ws.title}`}
                                >
                                  [WEB: {ws.source} ↗]
                                </a>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {(investigationResult.gateway_ptr ||
              investigationResult.unicast_mdns ||
              investigationResult.dhcp) && (
              <div style={{ marginBottom: 10 }}>
                <div className="dossier-subhead">MOBILE_AND_DHCP_IDENTITY</div>
                <div className="proto-kv-grid">
                  {investigationResult.gateway_ptr && (
                    <>
                      <span className="proto-k">GATEWAY_PTR</span>
                      <span className="proto-v">{investigationResult.gateway_ptr}</span>
                    </>
                  )}
                  {investigationResult.unicast_mdns?.hostname && (
                    <>
                      <span className="proto-k">UNICAST_MDNS</span>
                      <span className="proto-v">{investigationResult.unicast_mdns.hostname}</span>
                    </>
                  )}
                  {investigationResult.unicast_mdns?.friendly_name && (
                    <>
                      <span className="proto-k">DEVICE_NAME</span>
                      <span className="proto-v">
                        {investigationResult.unicast_mdns.friendly_name}
                      </span>
                    </>
                  )}
                  {investigationResult.unicast_mdns?.device_model && (
                    <>
                      <span className="proto-k">MODEL_ID</span>
                      <span className="proto-v">{investigationResult.unicast_mdns.device_model}</span>
                    </>
                  )}
                  {investigationResult.unicast_mdns?.os_guess && (
                    <>
                      <span className="proto-k">MDNS_OS</span>
                      <span className="proto-v">{investigationResult.unicast_mdns.os_guess}</span>
                    </>
                  )}
                  {investigationResult.dhcp?.hostname && (
                    <>
                      <span className="proto-k">DHCP_OPT12</span>
                      <span className="proto-v">{investigationResult.dhcp.hostname}</span>
                    </>
                  )}
                  {investigationResult.dhcp?.vendor_class && (
                    <>
                      <span className="proto-k">DHCP_OPT60</span>
                      <span className="proto-v">{investigationResult.dhcp.vendor_class}</span>
                    </>
                  )}
                  {investigationResult.dhcp?.device_guess && (
                    <>
                      <span className="proto-k">DHCP_GUESS</span>
                      <span className="proto-v">
                        {investigationResult.dhcp.device_guess}
                        {investigationResult.dhcp.param_req_list.length > 0
                          ? ` (PRL: ${investigationResult.dhcp.param_req_list.join(",")})`
                          : ""}
                      </span>
                    </>
                  )}
                </div>
              </div>
            )}

            {investigationResult.mac_lookup && (
              <div style={{ marginBottom: 10 }}>
                <div className="dossier-subhead">ONLINE_MAC_REGISTRY</div>
                <div className="proto-kv-grid">
                  {investigationResult.mac_lookup.company && (
                    <>
                      <span className="proto-k">COMPANY</span>
                      <span className="proto-v">{investigationResult.mac_lookup.company}</span>
                    </>
                  )}
                  {investigationResult.mac_lookup.mac_prefix && (
                    <>
                      <span className="proto-k">OUI_BLOCK</span>
                      <span className="proto-v">
                        {investigationResult.mac_lookup.mac_prefix} (
                        {investigationResult.mac_lookup.block_type ?? "IEEE"}
                        {investigationResult.mac_lookup.is_rand ? ", RANDOMIZED" : ""}
                        {investigationResult.mac_lookup.is_private ? ", PRIVATE" : ""})
                      </span>
                    </>
                  )}
                  {investigationResult.mac_lookup.country && (
                    <>
                      <span className="proto-k">COUNTRY</span>
                      <span className="proto-v">{investigationResult.mac_lookup.country}</span>
                    </>
                  )}
                  {investigationResult.mac_lookup.address && (
                    <>
                      <span className="proto-k">ADDRESS</span>
                      <span className="proto-v">{investigationResult.mac_lookup.address}</span>
                    </>
                  )}
                </div>
              </div>
            )}

            {(investigationResult.snmp ||
              investigationResult.ws_discovery ||
              investigationResult.smb) && (
              <div style={{ marginBottom: 10 }}>
                <div className="dossier-subhead">LAN_PROTOCOL_FINGERPRINTS</div>
                <div className="proto-kv-grid">
                  {investigationResult.snmp?.sys_descr && (
                    <>
                      <span className="proto-k">SNMP_DESCR</span>
                      <span className="proto-v">{investigationResult.snmp.sys_descr}</span>
                    </>
                  )}
                  {investigationResult.snmp?.sys_name && (
                    <>
                      <span className="proto-k">SNMP_NAME</span>
                      <span className="proto-v">
                        {investigationResult.snmp.sys_name}
                        {investigationResult.snmp.sys_object_id
                          ? ` (${investigationResult.snmp.sys_object_id})`
                          : ""}
                      </span>
                    </>
                  )}
                  {investigationResult.snmp?.sys_location && (
                    <>
                      <span className="proto-k">SNMP_LOC</span>
                      <span className="proto-v">{investigationResult.snmp.sys_location}</span>
                    </>
                  )}
                  {investigationResult.ws_discovery && (
                    <>
                      <span className="proto-k">WS_DISCOVERY</span>
                      <span className="proto-v">
                        {investigationResult.ws_discovery.types.join(", ") || "Responded"}
                        {investigationResult.ws_discovery.xaddrs.length > 0
                          ? ` · ${investigationResult.ws_discovery.xaddrs.join(", ")}`
                          : ""}
                      </span>
                    </>
                  )}
                  {investigationResult.ws_discovery &&
                    investigationResult.ws_discovery.scopes.length > 0 && (
                      <>
                        <span className="proto-k">WSD_SCOPES</span>
                        <span className="proto-v">
                          {investigationResult.ws_discovery.scopes.join(" · ")}
                        </span>
                      </>
                    )}
                  {investigationResult.smb && (
                    <>
                      <span className="proto-k">SMB2_NEG</span>
                      <span className="proto-v">
                        {investigationResult.smb.dialect} · signing{" "}
                        {investigationResult.smb.signing_required
                          ? "REQUIRED"
                          : investigationResult.smb.signing_enabled
                          ? "enabled"
                          : "disabled"}
                        {investigationResult.smb.os_guess
                          ? ` · ${investigationResult.smb.os_guess}`
                          : ""}
                      </span>
                    </>
                  )}
                </div>
              </div>
            )}

            {investigationResult.http_fingerprints.length > 0 && (
              <div style={{ marginBottom: 10 }}>
                <div className="dossier-subhead">HTTP_DEEP_FINGERPRINTS</div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {investigationResult.http_fingerprints.map((fp) => (
                    <div key={fp.port} className="port-item">
                      <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                        <span style={{ fontWeight: 700, color: "var(--accent-bright)" }}>
                          {fp.scheme.toUpperCase()} :{fp.port}
                          {fp.status ? ` [${fp.status}]` : ""}
                        </span>
                        {fp.favicon_mmh3 !== null && (
                          <span className="tag" title={fp.favicon_sha256 ?? undefined}>
                            FAVICON MMH3: {fp.favicon_mmh3}
                          </span>
                        )}
                      </div>
                      <div className="proto-kv-grid" style={{ marginTop: 4 }}>
                        {fp.server && (
                          <>
                            <span className="proto-k">SERVER</span>
                            <span className="proto-v">{fp.server}</span>
                          </>
                        )}
                        {fp.powered_by && (
                          <>
                            <span className="proto-k">POWERED_BY</span>
                            <span className="proto-v">{fp.powered_by}</span>
                          </>
                        )}
                        {fp.www_authenticate && (
                          <>
                            <span className="proto-k">AUTH</span>
                            <span className="proto-v">{fp.www_authenticate}</span>
                          </>
                        )}
                        {fp.generator && (
                          <>
                            <span className="proto-k">GENERATOR</span>
                            <span className="proto-v">{fp.generator}</span>
                          </>
                        )}
                        {fp.cookie_names.length > 0 && (
                          <>
                            <span className="proto-k">COOKIES</span>
                            <span className="proto-v">{fp.cookie_names.join(", ")}</span>
                          </>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {investigationResult.web_intel.length > 0 && (
              <div style={{ marginBottom: 8 }}>
                <div className="dossier-subhead">INTERNET_INTELLIGENCE</div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {investigationResult.web_intel.map((item, idx) => {
                    const safeUrl = sanitizeHttpUrl(item.url);
                    return (
                      <div key={idx} className="intel-item">
                        <div className="intel-head">
                          <span className="tag">{item.source}</span>
                          <span style={{ fontWeight: 700, color: "var(--text-primary)" }}>
                            {item.title}
                          </span>
                          {safeUrl && (
                            <a
                              href={safeUrl}
                              onClick={(e) => {
                                e.preventDefault();
                                e.stopPropagation();
                                openUrlPrompt(safeUrl, `${item.source} · ${item.title}`);
                              }}
                              className="btn btn-sm btn-link"
                            >
                              [SOURCE ↗]
                            </a>
                          )}
                        </div>
                        {item.snippet && (
                          <div className="muted" style={{ fontSize: 11, marginTop: 3 }}>
                            {item.snippet}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {investigationResult.probe_notes.length > 0 && (
              <div className="muted" style={{ fontSize: 10.5, marginTop: 4 }}>
                {investigationResult.probe_notes.map((n, idx) => (
                  <div key={idx}>// {n}</div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Trust & Operator Metadata */}
        <div className="section-card">
          <div className="section-title">
            <span>-- TRUST_AND_OPERATOR_META</span>
            {savedNotice && (
              <span style={{ color: "var(--safe)" }}>[SAVED_LOCAL]</span>
            )}
          </div>

          <div className="trust-bar" style={{ marginBottom: 8 }}>
            {TRUST_BTNS.map(({ status, label }) => (
              <TuiTooltip key={status} {...TRUST_EXPLANATIONS[status]} block>
                <button
                  type="button"
                  disabled={saving}
                  style={{ width: "100%" }}
                  className={`trust-btn ${
                    device.trust_status === status ? `active-${status}` : ""
                  }`}
                  onClick={() => void handleTrustClick(status)}
                >
                  {label}
                </button>
              </TuiTooltip>
            ))}
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <div className="tui-field-row">
              <TuiTooltip {...FIELD_EXPLANATIONS.aliasField} underline>
                <span className="tui-field-label">ALIAS&gt;</span>
              </TuiTooltip>
              <input
                className="input"
                placeholder="Custom device name (e.g. Living Room Apple TV)"
                value={customName}
                onChange={(e) => setCustomName(e.target.value)}
                onBlur={() => void handleSaveText(true)}
              />
            </div>

            <div className="tui-field-row">
              <TuiTooltip {...FIELD_EXPLANATIONS.categoryField} underline>
                <span className="tui-field-label">CLASS&gt;</span>
              </TuiTooltip>
              <div className="cat-detail-stack">
                <select
                  className="select cat-detail-select"
                  value={categoryChoice}
                  disabled={saving}
                  onChange={(e) => void handleCategorySelectChange(e.target.value)}
                >
                  <option value="__auto__">
                    Auto-detected ({device.custom_category ? "reset" : device.device_category})
                  </option>
                  {DEVICE_CATEGORIES.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                  <option value="__custom__">Custom...</option>
                </select>
                {categoryChoice === "__custom__" && (
                  <input
                    className="input"
                    placeholder="Custom category (e.g. Solar Inverter)"
                    value={customCategoryText}
                    onChange={(e) => setCustomCategoryText(e.target.value)}
                    onBlur={() => void handleSaveText(true)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        void handleSaveText(false);
                      }
                    }}
                  />
                )}
              </div>
            </div>

            <div className="tui-field-row">
              <TuiTooltip {...FIELD_EXPLANATIONS.notesField} underline>
                <span className="tui-field-label">NOTES&gt;</span>
              </TuiTooltip>
              <textarea
                className="textarea"
                placeholder="Security notes, physical location, owner..."
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                onBlur={() => void handleSaveText(true)}
              />
            </div>

            <div style={{ display: "flex", justifyContent: "flex-end" }}>
              <TuiTooltip {...FIELD_EXPLANATIONS.commitMeta}>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => void handleSaveText(false)}
                  disabled={saving}
                >
                  [COMMIT_META]
                </button>
              </TuiTooltip>
            </div>
          </div>
        </div>

        {/* Security Observations */}
        {device.findings.length > 0 && (
          <div className="section-card">
            <div className="section-title">
              -- SECURITY_AUDIT ({device.findings.length})
            </div>
            {device.findings.map((f, idx) => (
              <TuiTooltip
                key={idx}
                title={`FINDING :: ${f.severity.toUpperCase()}`}
                body={f.detail}
                note="Derived from open port risk rules, TLS validity, MAC LAA check, and trust status."
                block
              >
                <div className={`finding-item finding-${f.severity}`}>
                  <div style={{ fontWeight: 700 }}>
                    [{f.severity.toUpperCase()}] {f.title}
                  </div>
                  <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                    {f.detail}
                  </div>
                </div>
              </TuiTooltip>
            ))}
          </div>
        )}

        {/* Network & Hardware */}
        <div className="section-card">
          <div className="section-title">-- NETWORK_LAYER</div>
          <div className="kv-grid">
            <TuiTooltip
              title="IPV4 ADDRESS"
              body="Local subnet IPv4 address assigned via DHCP or static lease."
              underline
            >
              <span className="kv-key">IPv4</span>
            </TuiTooltip>
            <span className={`kv-val ${ipClass}`} title={ipTitle}>
              {device.ip}
            </span>

            <TuiTooltip
              {...explainMac(
                device.mac,
                device.vendor,
                device.is_randomized_mac
              )}
              underline
            >
              <span className="kv-key">MAC_ADDR</span>
            </TuiTooltip>
            <span className="kv-val">
              {device.mac ?? "Unknown"}
              {device.is_randomized_mac ? " (LAA / Randomized)" : ""}
            </span>

            <TuiTooltip
              {...explainMac(
                device.mac,
                device.vendor,
                device.is_randomized_mac
              )}
              underline
            >
              <span className="kv-key">OUI_VENDOR</span>
            </TuiTooltip>
            <span className="kv-val">{device.vendor ?? "Unresolved"}</span>

            <TuiTooltip {...FIELD_EXPLANATIONS.osHint} underline>
              <span className="kv-key">OS_HINT</span>
            </TuiTooltip>
            <span className="kv-val">{device.os_hint ?? "Unknown"}</span>

            <TuiTooltip
              title="ICMP ECHO / TTL"
              body="Round-trip ping time and remaining IP Time-To-Live from Windows IcmpSendEcho."
              underline
            >
              <span className="kv-key">ICMP_ECHO</span>
            </TuiTooltip>
            <span className="kv-val">
              {device.latency_ms !== null ? (
                <TuiTooltip {...explainLatency(device.latency_ms)} underline>
                  <span>{device.latency_ms} ms</span>
                </TuiTooltip>
              ) : (
                <span>No reply</span>
              )}
              {device.ttl !== null && (
                <>
                  {" "}
                  ·{" "}
                  <TuiTooltip {...explainTtl(device.ttl)} underline>
                    <span>TTL={device.ttl}</span>
                  </TuiTooltip>
                </>
              )}
            </span>

            <TuiTooltip {...FIELD_EXPLANATIONS.firstSeen} underline>
              <span className="kv-key">FIRST_SEEN</span>
            </TuiTooltip>
            <span className="kv-val" style={{ fontSize: 11 }}>
              {new Date(device.first_seen).toLocaleString()}
            </span>

            <TuiTooltip {...FIELD_EXPLANATIONS.lastSeen} underline>
              <span className="kv-key">LAST_SEEN</span>
            </TuiTooltip>
            <span className="kv-val" style={{ fontSize: 11 }}>
              {new Date(device.last_seen).toLocaleString()}
            </span>
          </div>
        </div>

        {/* Identity Protocols */}
        <div className="section-card">
          <div className="section-title">-- IDENTITY_PROTOCOLS</div>
          <div className="kv-grid">
            <TuiTooltip {...FIELD_EXPLANATIONS.ptrDns} underline>
              <span className="kv-key">PTR_DNS</span>
            </TuiTooltip>
            <span className="kv-val">{device.hostname ?? "--"}</span>

            <TuiTooltip {...FIELD_EXPLANATIONS.mdnsHost} underline>
              <span className="kv-key">MDNS_HOST</span>
            </TuiTooltip>
            <span className="kv-val">{device.mdns_hostname ?? "--"}</span>

            <TuiTooltip {...FIELD_EXPLANATIONS.netbiosName} underline>
              <span className="kv-key">NETBIOS</span>
            </TuiTooltip>
            <span className="kv-val">
              {device.netbios?.computer_name ?? "--"}
              {device.netbios?.workgroup ? ` (${device.netbios.workgroup})` : ""}
            </span>

            {device.upnp?.friendly_name && (
              <>
                <TuiTooltip {...FIELD_EXPLANATIONS.upnpName} underline>
                  <span className="kv-key">UPNP_NAME</span>
                </TuiTooltip>
                <span className="kv-val">{device.upnp.friendly_name}</span>
              </>
            )}
            {device.upnp?.manufacturer && (
              <>
                <TuiTooltip {...FIELD_EXPLANATIONS.upnpMfg} underline>
                  <span className="kv-key">UPNP_MFG</span>
                </TuiTooltip>
                <span className="kv-val">{device.upnp.manufacturer}</span>
              </>
            )}
            {device.upnp?.model_name && (
              <>
                <TuiTooltip {...FIELD_EXPLANATIONS.upnpModel} underline>
                  <span className="kv-key">UPNP_MODEL</span>
                </TuiTooltip>
                <span className="kv-val">
                  {device.upnp.model_name}
                  {device.upnp.model_number ? ` (${device.upnp.model_number})` : ""}
                </span>
              </>
            )}
            {device.upnp?.serial_number && (
              <>
                <TuiTooltip {...FIELD_EXPLANATIONS.upnpSerial} underline>
                  <span className="kv-key">SERIAL_NO</span>
                </TuiTooltip>
                <span className="kv-val">{device.upnp.serial_number}</span>
              </>
            )}
            {device.unicast_mdns?.friendly_name && (
              <>
                <span className="kv-key">MDNS_NAME</span>
                <span className="kv-val">{device.unicast_mdns.friendly_name}</span>
              </>
            )}
            {device.unicast_mdns?.device_model && (
              <>
                <span className="kv-key">MDNS_MODEL</span>
                <span className="kv-val">{device.unicast_mdns.device_model}</span>
              </>
            )}
            {device.dhcp?.hostname && (
              <>
                <span className="kv-key">DHCP_HOST</span>
                <span className="kv-val">{device.dhcp.hostname}</span>
              </>
            )}
            {device.dhcp?.vendor_class && (
              <>
                <span className="kv-key">DHCP_VENDOR</span>
                <span className="kv-val">{device.dhcp.vendor_class}</span>
              </>
            )}
            {device.dhcp?.device_guess && (
              <>
                <span className="kv-key">DHCP_FINGERPRINT</span>
                <span className="kv-val">{device.dhcp.device_guess}</span>
              </>
            )}
            {device.upnp?.server && (
              <>
                <TuiTooltip {...FIELD_EXPLANATIONS.ssdpServer} underline>
                  <span className="kv-key">SSDP_SRV</span>
                </TuiTooltip>
                <span className="kv-val" style={{ fontSize: 11 }}>
                  {device.upnp.server}
                </span>
              </>
            )}
            {(() => {
              const presUrl = sanitizeHttpUrl(device.upnp?.presentation_url);
              const locUrl = sanitizeHttpUrl(device.upnp?.location);
              return (
                <>
                  {presUrl && (
                    <>
                      <TuiTooltip
                        title="UPNP PRESENTATION URL"
                        body="Web admin/status page advertised by the device in its UPnP XML descriptor."
                        underline
                      >
                        <span className="kv-key">UPNP_WEB</span>
                      </TuiTooltip>
                      <span className="kv-val upnp-link-row">
                        <span style={{ fontSize: 11 }}>{presUrl}</span>
                        <TuiTooltip
                          title="LAUNCH WEB INTERFACE"
                          body={`Open ${presUrl} in a new browser tab.`}
                        >
                          <a
                            href={presUrl}
                            onClick={(e) => {
                              e.preventDefault();
                              e.stopPropagation();
                              openUrlPrompt(presUrl, `UPNP WEB · ${device.ip}`);
                            }}
                            className="btn btn-sm btn-link"
                          >
                            [OPEN ↗]
                          </a>
                        </TuiTooltip>
                      </span>
                    </>
                  )}
                  {locUrl && locUrl !== presUrl && (
                    <>
                      <TuiTooltip
                        title="UPNP XML DESCRIPTOR"
                        body="Raw UPnP device descriptor XML endpoint advertised via SSDP LOCATION header."
                        underline
                      >
                        <span className="kv-key">UPNP_XML</span>
                      </TuiTooltip>
                      <span className="kv-val upnp-link-row">
                        <span style={{ fontSize: 11 }}>{locUrl}</span>
                        <TuiTooltip
                          title="OPEN UPNP XML"
                          body={`Open ${locUrl} in a new browser tab.`}
                        >
                          <a
                            href={locUrl}
                            onClick={(e) => {
                              e.preventDefault();
                              e.stopPropagation();
                              openUrlPrompt(locUrl, `UPNP XML · ${device.ip}`);
                            }}
                            className="btn btn-sm btn-link"
                          >
                            [OPEN ↗]
                          </a>
                        </TuiTooltip>
                      </span>
                    </>
                  )}
                </>
              );
            })()}
          </div>
        </div>

        {/* Open TCP Ports */}
        <div className="section-card">
          <div className="section-title">
            -- OPEN_TCP_PORTS ({device.open_ports.length})
          </div>
          {device.open_ports.length === 0 ? (
            <div className="muted">No open ports detected in selected profile.</div>
          ) : (
            device.open_ports.map((p) => {
              const httpUrl = buildPortHttpUrl(device.ip, p);
              return (
                <div key={p.port} className="port-detail-item">
                  <div className="port-detail-head">
                    <TuiTooltip {...explainPort(p)}>
                      <div
                        className={httpUrl ? "port-chip-link" : undefined}
                        role={httpUrl ? "button" : undefined}
                        tabIndex={httpUrl ? 0 : undefined}
                        onClick={
                          httpUrl
                            ? (e) => {
                                e.stopPropagation();
                                openUrlPrompt(
                                  httpUrl,
                                  `PORT ${p.port}/${p.protocol} (${p.service})`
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
                                    `PORT ${p.port}/${p.protocol} (${p.service})`
                                  );
                                }
                              }
                            : undefined
                        }
                      >
                        <span className="port-id">
                          {p.port}/{p.protocol}
                        </span>{" "}
                        <span style={{ fontWeight: 700 }}>{p.service}</span>
                      </div>
                    </TuiTooltip>
                    <div className="port-head-actions">
                      {p.http_status && (
                        <TuiTooltip {...explainHttpStatus(p.http_status)}>
                          <span className="tag">HTTP {p.http_status}</span>
                        </TuiTooltip>
                      )}
                      {httpUrl && (
                        <TuiTooltip
                          title="LAUNCH WEB INTERFACE"
                          body={`Choose browser or copy ${httpUrl}.`}
                        >
                          <a
                            href={httpUrl}
                            onClick={(e) => {
                              e.preventDefault();
                              e.stopPropagation();
                              openUrlPrompt(
                                httpUrl,
                                `PORT ${p.port}/${p.protocol} (${p.service})`
                              );
                            }}
                            className="btn btn-sm btn-link"
                          >
                            [OPEN ↗]
                          </a>
                        </TuiTooltip>
                      )}
                    </div>
                  </div>

                {p.http_title && (
                  <div style={{ marginTop: 4, fontSize: 11.5 }}>
                    <span className="muted">TITLE:</span> {p.http_title}
                  </div>
                )}
                {p.http_server && (
                  <div style={{ marginTop: 2, fontSize: 11 }}>
                    <span className="muted">SERVER:</span> {p.http_server}
                  </div>
                )}
                {p.banner && (
                  <TuiTooltip
                    title="RAW SERVICE BANNER"
                    body="Initial greeting bytes sent by the service right after TCP connect (e.g. SSH version, FTP prompt, RTSP)."
                    block
                  >
                    <div className="port-banner-box">{p.banner}</div>
                  </TuiTooltip>
                )}
                {p.tls && (
                  <div className="tls-box">
                    <div className="tls-title">
                      <TuiTooltip {...FIELD_EXPLANATIONS.tlsCert} underline>
                        <span>[TLS_CERT]</span>
                      </TuiTooltip>
                      {p.tls.is_self_signed && (
                        <TuiTooltip {...FIELD_EXPLANATIONS.tlsSelfSigned}>
                          <span className="tag">SELF-SIGNED</span>
                        </TuiTooltip>
                      )}
                      {p.tls.is_expired && (
                        <TuiTooltip {...FIELD_EXPLANATIONS.tlsExpired}>
                          <span className="tag tag-warn">EXPIRED</span>
                        </TuiTooltip>
                      )}
                    </div>
                    <div style={{ marginTop: 2 }}>
                      <TuiTooltip
                        title="CERTIFICATE SUBJECT & ISSUER"
                        body="CN (Common Name) identifies who the cert was issued for; ISSUER identifies the Certificate Authority (or the device itself if self-signed)."
                        underline
                      >
                        <span>
                          CN: {p.tls.subject_cn ?? "--"} · ISSUER:{" "}
                          {p.tls.issuer_cn ?? "--"}
                        </span>
                      </TuiTooltip>
                    </div>
                    {p.tls.sans.length > 0 && (
                      <TuiTooltip
                        title="SUBJECT ALTERNATIVE NAMES (SAN)"
                        body="Additional DNS hostnames and IP addresses listed as valid identities on this TLS certificate."
                        underline
                      >
                        <div className="muted">
                          SAN: {p.tls.sans.slice(0, 6).join(", ")}
                        </div>
                      </TuiTooltip>
                    )}
                  </div>
                )}
                {p.risk_note && (
                  <div className="port-risk-line">! {p.risk_note}</div>
                )}
              </div>
              );
            })
          )}
        </div>

        {/* mDNS Services */}
        {device.mdns_services.length > 0 && (
          <div className="section-card">
            <div className="section-title">
              -- MDNS_SERVICES ({device.mdns_services.length})
            </div>
            {device.mdns_services.map((svc, idx) => {
              const mdnsUrl = buildMdnsHttpUrl(device.ip, svc);
              return (
                <TuiTooltip
                  key={idx}
                  {...explainMdnsService(svc.service_type)}
                  block
                >
                  <div className="port-detail-item">
                    <div className="port-detail-head">
                      <div style={{ fontWeight: 700 }}>
                        {svc.instance_name || svc.service_type}
                      </div>
                      {mdnsUrl && (
                        <TuiTooltip
                          title="LAUNCH MDNS WEB SERVICE"
                          body={`Open ${mdnsUrl} in a new browser tab.`}
                        >
                          <a
                            href={mdnsUrl}
                            onClick={(e) => {
                              e.preventDefault();
                              e.stopPropagation();
                              openUrlPrompt(
                                mdnsUrl,
                                `MDNS SERVICE · ${svc.instance_name || svc.service_type}`
                              );
                            }}
                            className="btn btn-sm btn-link"
                          >
                            [OPEN ↗]
                          </a>
                        </TuiTooltip>
                      )}
                    </div>
                    <div className="muted" style={{ fontSize: 11 }}>
                      {svc.service_type} :{svc.port}
                    </div>
                    {svc.txt.length > 0 && (
                      <div
                        style={{
                          marginTop: 4,
                          display: "flex",
                          flexWrap: "wrap",
                          gap: 4,
                        }}
                      >
                        {svc.txt.map(([k, v], tidx) => (
                          <span key={tidx} className="tag">
                            {k}={v}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </TuiTooltip>
              );
            })}
          </div>
        )}

        {/* NetBIOS Table */}
        {device.netbios && device.netbios.names.length > 0 && (
          <div className="section-card">
            <div className="section-title">-- NETBIOS_TABLE</div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
              {device.netbios.names.map((n, idx) => (
                <TuiTooltip key={idx} {...explainNetbiosEntry(n)}>
                  <span className="tag">{n}</span>
                </TuiTooltip>
              ))}
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
