import { useEffect, useState } from "react";
import { DeviceInfo, TrustStatus } from "../types/network";

interface DeviceDetailPanelProps {
  device: DeviceInfo | null;
  onUpdateMeta: (
    deviceId: string,
    trustStatus: TrustStatus,
    customName: string | null,
    notes: string | null
  ) => Promise<void>;
}

const TRUST_BTNS: { status: TrustStatus; label: string }[] = [
  { status: "safe", label: "[SAFE]" },
  { status: "unknown", label: "[UNKN]" },
  { status: "suspicious", label: "[SUSP]" },
  { status: "untrusted", label: "[UNTR]" },
];

export function DeviceDetailPanel({
  device,
  onUpdateMeta,
}: DeviceDetailPanelProps) {
  const [customName, setCustomName] = useState("");
  const [notes, setNotes] = useState("");
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    setCustomName(device?.custom_name ?? "");
    setNotes(device?.notes ?? "");
    setSavedNotice(false);
  }, [device?.id, device?.custom_name, device?.notes]);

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

  const handleTrustClick = async (status: TrustStatus) => {
    setSaving(true);
    try {
      await onUpdateMeta(
        device.id,
        status,
        customName.trim() || null,
        notes.trim() || null
      );
      flashSaved();
    } finally {
      setSaving(false);
    }
  };

  const handleSaveText = async (onlyIfChanged = false) => {
    const nextName = customName.trim() || null;
    const nextNotes = notes.trim() || null;
    if (
      onlyIfChanged &&
      nextName === (device.custom_name ?? null) &&
      nextNotes === (device.notes ?? null)
    ) {
      return;
    }
    setSaving(true);
    try {
      await onUpdateMeta(device.id, device.trust_status, nextName, nextNotes);
      flashSaved();
    } finally {
      setSaving(false);
    }
  };

  return (
    <aside className="pane">
      <div className="pane-header">
        <span>┌─[02: NODE_INSPECTOR]</span>
        <span className="pane-header-meta">NODE // {device.ip}</span>
      </div>

      <div className="detail-scroll">
        <div className="detail-header">
          <div>
            <div className="detail-title">{device.display_name}</div>
            <div className="detail-subtitle">
              {device.ip} · {device.mac ?? "NO_MAC"} · {device.device_category}
            </div>
          </div>
          <span className={`trust-token token-${device.trust_status}`}>
            [{device.trust_status.toUpperCase()}]
          </span>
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
              <button
                key={status}
                type="button"
                disabled={saving}
                className={`trust-btn ${
                  device.trust_status === status ? `active-${status}` : ""
                }`}
                onClick={() => void handleTrustClick(status)}
              >
                {label}
              </button>
            ))}
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <div className="tui-field-row">
              <span className="tui-field-label">ALIAS&gt;</span>
              <input
                className="input"
                placeholder="Custom device name (e.g. Living Room Apple TV)"
                value={customName}
                onChange={(e) => setCustomName(e.target.value)}
                onBlur={() => void handleSaveText(true)}
              />
            </div>

            <div className="tui-field-row">
              <span className="tui-field-label">NOTES&gt;</span>
              <textarea
                className="textarea"
                placeholder="Security notes, physical location, owner..."
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                onBlur={() => void handleSaveText(true)}
              />
            </div>

            <div style={{ display: "flex", justifyContent: "flex-end" }}>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => void handleSaveText(false)}
                disabled={saving}
              >
                [COMMIT_META]
              </button>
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
              <div key={idx} className={`finding-item finding-${f.severity}`}>
                <div style={{ fontWeight: 700 }}>
                  [{f.severity.toUpperCase()}] {f.title}
                </div>
                <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                  {f.detail}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Network & Hardware */}
        <div className="section-card">
          <div className="section-title">-- NETWORK_LAYER</div>
          <div className="kv-grid">
            <span className="kv-key">IPv4</span>
            <span className="kv-val">{device.ip}</span>

            <span className="kv-key">MAC_ADDR</span>
            <span className="kv-val">
              {device.mac ?? "Unknown"}
              {device.is_randomized_mac ? " (LAA / Randomized)" : ""}
            </span>

            <span className="kv-key">OUI_VENDOR</span>
            <span className="kv-val">{device.vendor ?? "Unresolved"}</span>

            <span className="kv-key">OS_HINT</span>
            <span className="kv-val">{device.os_hint ?? "Unknown"}</span>

            <span className="kv-key">ICMP_ECHO</span>
            <span className="kv-val">
              {device.latency_ms !== null ? `${device.latency_ms} ms` : "No reply"}
              {device.ttl !== null ? ` · TTL=${device.ttl}` : ""}
            </span>

            <span className="kv-key">FIRST_SEEN</span>
            <span className="kv-val" style={{ fontSize: 11 }}>
              {new Date(device.first_seen).toLocaleString()}
            </span>

            <span className="kv-key">LAST_SEEN</span>
            <span className="kv-val" style={{ fontSize: 11 }}>
              {new Date(device.last_seen).toLocaleString()}
            </span>
          </div>
        </div>

        {/* Identity Protocols */}
        <div className="section-card">
          <div className="section-title">-- IDENTITY_PROTOCOLS</div>
          <div className="kv-grid">
            <span className="kv-key">PTR_DNS</span>
            <span className="kv-val">{device.hostname ?? "--"}</span>

            <span className="kv-key">MDNS_HOST</span>
            <span className="kv-val">{device.mdns_hostname ?? "--"}</span>

            <span className="kv-key">NETBIOS</span>
            <span className="kv-val">
              {device.netbios?.computer_name ?? "--"}
              {device.netbios?.workgroup ? ` (${device.netbios.workgroup})` : ""}
            </span>

            {device.upnp?.friendly_name && (
              <>
                <span className="kv-key">UPNP_NAME</span>
                <span className="kv-val">{device.upnp.friendly_name}</span>
              </>
            )}
            {device.upnp?.manufacturer && (
              <>
                <span className="kv-key">UPNP_MFG</span>
                <span className="kv-val">{device.upnp.manufacturer}</span>
              </>
            )}
            {device.upnp?.model_name && (
              <>
                <span className="kv-key">UPNP_MODEL</span>
                <span className="kv-val">
                  {device.upnp.model_name}
                  {device.upnp.model_number ? ` (${device.upnp.model_number})` : ""}
                </span>
              </>
            )}
            {device.upnp?.serial_number && (
              <>
                <span className="kv-key">SERIAL_NO</span>
                <span className="kv-val">{device.upnp.serial_number}</span>
              </>
            )}
            {device.upnp?.server && (
              <>
                <span className="kv-key">SSDP_SRV</span>
                <span className="kv-val" style={{ fontSize: 11 }}>
                  {device.upnp.server}
                </span>
              </>
            )}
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
            device.open_ports.map((p) => (
              <div key={p.port} className="port-detail-item">
                <div className="port-detail-head">
                  <div>
                    <span className="port-id">
                      {p.port}/{p.protocol}
                    </span>{" "}
                    <span style={{ fontWeight: 700 }}>{p.service}</span>
                  </div>
                  {p.http_status && (
                    <span className="tag">HTTP {p.http_status}</span>
                  )}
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
                {p.banner && <div className="port-banner-box">{p.banner}</div>}
                {p.tls && (
                  <div className="tls-box">
                    <div className="tls-title">
                      <span>[TLS_CERT]</span>
                      {p.tls.is_self_signed && <span className="tag">SELF-SIGNED</span>}
                      {p.tls.is_expired && (
                        <span className="tag tag-warn">EXPIRED</span>
                      )}
                    </div>
                    <div style={{ marginTop: 2 }}>
                      CN: {p.tls.subject_cn ?? "--"} · ISSUER:{" "}
                      {p.tls.issuer_cn ?? "--"}
                    </div>
                    {p.tls.sans.length > 0 && (
                      <div className="muted">
                        SAN: {p.tls.sans.slice(0, 6).join(", ")}
                      </div>
                    )}
                  </div>
                )}
                {p.risk_note && (
                  <div className="port-risk-line">! {p.risk_note}</div>
                )}
              </div>
            ))
          )}
        </div>

        {/* mDNS Services */}
        {device.mdns_services.length > 0 && (
          <div className="section-card">
            <div className="section-title">
              -- MDNS_SERVICES ({device.mdns_services.length})
            </div>
            {device.mdns_services.map((svc, idx) => (
              <div key={idx} className="port-detail-item">
                <div style={{ fontWeight: 700 }}>
                  {svc.instance_name || svc.service_type}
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
            ))}
          </div>
        )}

        {/* NetBIOS Table */}
        {device.netbios && device.netbios.names.length > 0 && (
          <div className="section-card">
            <div className="section-title">-- NETBIOS_TABLE</div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
              {device.netbios.names.map((n, idx) => (
                <span key={idx} className="tag">
                  {n}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
