import { useEffect, useState } from "react";
import { Check, Lock, Save, Server } from "lucide-react";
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
      <div className="panel">
        <div className="empty-state">
          <Server size={28} className="muted" />
          <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>
            Select a device to inspect
          </div>
          <div style={{ maxWidth: 300 }}>
            View MAC OUI vendor details, open ports, HTTP titles, TLS
            certificates, mDNS/Bonjour services, UPnP XML metadata, NetBIOS
            names, and trust classification.
          </div>
        </div>
      </div>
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
    <div className="panel">
      <div className="detail-scroll">
        <div className="detail-header">
          <div>
            <div className="detail-title">{device.display_name}</div>
            <div className="detail-subtitle mono">
              {device.ip} · {device.mac ?? "No MAC"} · {device.device_category}
            </div>
          </div>
          <span className={`badge badge-${device.trust_status}`}>
            {device.trust_status}
          </span>
        </div>

        {/* Trust Classification */}
        <div className="section-card">
          <div className="section-title">
            <span>Trust Classification &amp; Operator Label</span>
            {savedNotice && (
              <span style={{ color: "var(--safe)", display: "inline-flex", alignItems: "center", gap: 4 }}>
                <Check size={12} /> Saved locally
              </span>
            )}
          </div>

          <div className="trust-bar" style={{ marginBottom: 10 }}>
            {(["safe", "unknown", "suspicious", "untrusted"] as TrustStatus[]).map(
              (status) => (
                <button
                  key={status}
                  type="button"
                  disabled={saving}
                  className={`trust-btn ${
                    device.trust_status === status ? `active-${status}` : ""
                  }`}
                  onClick={() => handleTrustClick(status)}
                >
                  {status.charAt(0).toUpperCase() + status.slice(1)}
                </button>
              )
            )}
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
            <input
              className="input"
              placeholder="Custom device name (e.g. Living Room Apple TV)"
              value={customName}
              onChange={(e) => setCustomName(e.target.value)}
              onBlur={() => void handleSaveText(true)}
            />
            <textarea
              className="textarea"
              placeholder="Security notes, physical location, owner..."
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              onBlur={() => void handleSaveText(true)}
            />
            <div style={{ display: "flex", justifyContent: "flex-end" }}>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => void handleSaveText(false)}
                disabled={saving}
              >
                <Save size={13} />
                Save Label &amp; Notes
              </button>
            </div>
          </div>
        </div>

        {/* Security Observations */}
        {device.findings.length > 0 && (
          <div className="section-card">
            <div className="section-title">
              Security Observations ({device.findings.length})
            </div>
            {device.findings.map((f, idx) => (
              <div key={idx} className={`finding-item finding-${f.severity}`}>
                <div style={{ fontWeight: 600 }}>{f.title}</div>
                <div style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                  {f.detail}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Network & Hardware */}
        <div className="section-card">
          <div className="section-title">Network &amp; Hardware</div>
          <div className="kv-grid">
            <span className="kv-key">IPv4 Address</span>
            <span className="kv-val mono">{device.ip}</span>

            <span className="kv-key">MAC Address</span>
            <span className="kv-val mono">
              {device.mac ?? "Unknown"}
              {device.is_randomized_mac ? " (LAA / Randomized)" : ""}
            </span>

            <span className="kv-key">OUI Vendor</span>
            <span className="kv-val">{device.vendor ?? "Unresolved"}</span>

            <span className="kv-key">OS Fingerprint</span>
            <span className="kv-val">{device.os_hint ?? "Unknown"}</span>

            <span className="kv-key">ICMP Ping / TTL</span>
            <span className="kv-val mono">
              {device.latency_ms !== null ? `${device.latency_ms} ms` : "No reply"}
              {device.ttl !== null ? ` · TTL ${device.ttl}` : ""}
            </span>

            <span className="kv-key">First Seen</span>
            <span className="kv-val mono" style={{ fontSize: 11 }}>
              {new Date(device.first_seen).toLocaleString()}
            </span>

            <span className="kv-key">Last Seen</span>
            <span className="kv-val mono" style={{ fontSize: 11 }}>
              {new Date(device.last_seen).toLocaleString()}
            </span>
          </div>
        </div>

        {/* Discovered Names */}
        <div className="section-card">
          <div className="section-title">Discovered Names &amp; Identity</div>
          <div className="kv-grid">
            <span className="kv-key">Reverse DNS (PTR)</span>
            <span className="kv-val mono">{device.hostname ?? "—"}</span>

            <span className="kv-key">mDNS Hostname</span>
            <span className="kv-val mono">{device.mdns_hostname ?? "—"}</span>

            <span className="kv-key">NetBIOS Name</span>
            <span className="kv-val mono">
              {device.netbios?.computer_name ?? "—"}
              {device.netbios?.workgroup ? ` (${device.netbios.workgroup})` : ""}
            </span>

            {device.upnp?.friendly_name && (
              <>
                <span className="kv-key">UPnP Friendly</span>
                <span className="kv-val">{device.upnp.friendly_name}</span>
              </>
            )}
            {device.upnp?.manufacturer && (
              <>
                <span className="kv-key">Manufacturer</span>
                <span className="kv-val">{device.upnp.manufacturer}</span>
              </>
            )}
            {device.upnp?.model_name && (
              <>
                <span className="kv-key">Model</span>
                <span className="kv-val">
                  {device.upnp.model_name}
                  {device.upnp.model_number ? ` (${device.upnp.model_number})` : ""}
                </span>
              </>
            )}
            {device.upnp?.serial_number && (
              <>
                <span className="kv-key">Serial Number</span>
                <span className="kv-val mono">{device.upnp.serial_number}</span>
              </>
            )}
            {device.upnp?.server && (
              <>
                <span className="kv-key">SSDP Server</span>
                <span className="kv-val mono" style={{ fontSize: 11 }}>
                  {device.upnp.server}
                </span>
              </>
            )}
          </div>
        </div>

        {/* Open Ports & Banners */}
        <div className="section-card">
          <div className="section-title">
            Open TCP Ports ({device.open_ports.length})
          </div>
          {device.open_ports.length === 0 ? (
            <div className="muted">No open ports detected in the selected scan profile.</div>
          ) : (
            device.open_ports.map((p) => (
              <div key={p.port} className="port-detail-item">
                <div className="port-detail-head">
                  <div>
                    <span className="mono" style={{ fontWeight: 700, color: "#7dd3fc" }}>
                      {p.port}/{p.protocol}
                    </span>{" "}
                    <span style={{ fontWeight: 600 }}>{p.service}</span>
                  </div>
                  {p.http_status && (
                    <span className="tag mono">HTTP {p.http_status}</span>
                  )}
                </div>

                {p.http_title && (
                  <div style={{ marginTop: 4, fontSize: 12 }}>
                    <span className="muted">Title:</span> {p.http_title}
                  </div>
                )}
                {p.http_server && (
                  <div style={{ marginTop: 2, fontSize: 11.5 }} className="mono">
                    <span className="muted">Server:</span> {p.http_server}
                  </div>
                )}
                {p.banner && (
                  <div
                    style={{
                      marginTop: 4,
                      padding: "4px 6px",
                      borderRadius: 4,
                      background: "var(--bg-root)",
                      fontSize: 11,
                    }}
                    className="mono"
                  >
                    {p.banner}
                  </div>
                )}
                {p.tls && (
                  <div
                    style={{
                      marginTop: 5,
                      paddingTop: 5,
                      borderTop: "1px solid var(--border-subtle)",
                      fontSize: 11.5,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 5, color: "#93c5fd" }}>
                      <Lock size={11} />
                      TLS Certificate
                      {p.tls.is_self_signed && <span className="tag">Self-signed</span>}
                      {p.tls.is_expired && <span className="tag tag-warn">Expired</span>}
                    </div>
                    <div className="mono" style={{ fontSize: 11, marginTop: 3 }}>
                      CN: {p.tls.subject_cn ?? "—"} · Issuer: {p.tls.issuer_cn ?? "—"}
                    </div>
                    {p.tls.sans.length > 0 && (
                      <div className="muted mono" style={{ fontSize: 11 }}>
                        SANs: {p.tls.sans.slice(0, 6).join(", ")}
                      </div>
                    )}
                  </div>
                )}
                {p.risk_note && (
                  <div style={{ marginTop: 4, fontSize: 11.5, color: "#fcd34d" }}>
                    ⚠ {p.risk_note}
                  </div>
                )}
              </div>
            ))
          )}
        </div>

        {/* mDNS Services */}
        {device.mdns_services.length > 0 && (
          <div className="section-card">
            <div className="section-title">
              mDNS / Bonjour Services ({device.mdns_services.length})
            </div>
            {device.mdns_services.map((svc, idx) => (
              <div key={idx} className="port-detail-item">
                <div style={{ fontWeight: 600 }}>{svc.instance_name || svc.service_type}</div>
                <div className="mono muted" style={{ fontSize: 11 }}>
                  {svc.service_type} · port {svc.port}
                </div>
                {svc.txt.length > 0 && (
                  <div style={{ marginTop: 4, display: "flex", flexWrap: "wrap", gap: 4 }}>
                    {svc.txt.map(([k, v], tidx) => (
                      <span key={tidx} className="tag mono">
                        {k}={v}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {/* NetBIOS Raw Names */}
        {device.netbios && device.netbios.names.length > 0 && (
          <div className="section-card">
            <div className="section-title">NetBIOS Name Table</div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 5 }}>
              {device.netbios.names.map((n, idx) => (
                <span key={idx} className="tag mono">
                  {n}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
