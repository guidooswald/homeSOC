import { useEffect, useState } from "react";
import { DeviceInfo, MdnsService, PortInfo, TrustStatus } from "../types/network";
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
import { classifyIpScope, ipScopeClass, ipScopeLabel } from "../utils/ipScope";
import { TuiTooltip } from "./TuiTooltip";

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
}

const TRUST_BTNS: { status: TrustStatus; label: string }[] = [
  { status: "safe", label: "[SAFE]" },
  { status: "unknown", label: "[UNKN]" },
  { status: "suspicious", label: "[SUSP]" },
  { status: "untrusted", label: "[UNTR]" },
];

const HTTP_PORT_SET = new Set([
  80, 81, 443, 631, 3000, 4000, 4443, 5000, 5001, 5601, 5800, 7443, 8000, 8001,
  8008, 8080, 8081, 8088, 8096, 8123, 8200, 8443, 8880, 8888, 9000, 9090, 9443,
  10000, 32400,
]);

const HTTPS_PORT_SET = new Set([443, 4443, 5001, 5986, 6443, 7443, 8443, 9443]);

function sanitizeHttpUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function buildPortHttpUrl(ip: string, p: PortInfo): string | null {
  const host = ip.trim();
  if (!host || host === "—") return null;

  const svcLower = p.service.toLowerCase();
  const looksWeb =
    p.http_status !== null ||
    p.tls !== null ||
    HTTP_PORT_SET.has(p.port) ||
    svcLower.includes("http") ||
    svcLower.includes("web") ||
    svcLower.includes("admin") ||
    svcLower.includes("plex") ||
    svcLower.includes("jellyfin") ||
    svcLower.includes("home assistant") ||
    svcLower.includes("synology") ||
    svcLower.includes("ipp");

  if (!looksWeb) return null;

  const isHttps =
    p.tls !== null ||
    svcLower.includes("https") ||
    HTTPS_PORT_SET.has(p.port);
  const scheme = isHttps ? "https" : "http";
  const defaultPort = isHttps ? 443 : 80;
  const portSuffix = p.port === defaultPort ? "" : `:${p.port}`;

  return sanitizeHttpUrl(`${scheme}://${host}${portSuffix}/`);
}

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
}: DeviceDetailPanelProps) {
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
              <span className={ipClass} title={ipTitle}>
                {device.ip}
              </span>{" "}
              · {device.mac ?? "NO_MAC"} ·{" "}
              <TuiTooltip {...explainCategory(device.device_category)} underline>
                <span>{device.device_category}</span>
              </TuiTooltip>
            </div>
          </div>
          <TuiTooltip {...TRUST_EXPLANATIONS[device.trust_status]}>
            <span className={`trust-token token-${device.trust_status}`}>
              [{device.trust_status.toUpperCase()}]
            </span>
          </TuiTooltip>
        </div>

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
                            target="_blank"
                            rel="noopener noreferrer"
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
                            target="_blank"
                            rel="noopener noreferrer"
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
                      <div>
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
                          body={`Open ${httpUrl} in a new browser tab.`}
                        >
                          <a
                            href={httpUrl}
                            target="_blank"
                            rel="noopener noreferrer"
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
                            target="_blank"
                            rel="noopener noreferrer"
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
