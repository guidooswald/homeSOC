import {
  type CSSProperties,
  type PointerEvent as ReactPointerEvent,
  type RefObject,
  Fragment,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";
import {
  WifiBandRecommendation,
  WifiChannelScore,
  WifiNetworkEntry,
  WifiOverlapPair,
  WifiScanMode,
  WifiScanSnapshot,
} from "../types/network";
import { FIELD_EXPLANATIONS } from "../utils/explanations";
import { TuiTooltip } from "./TuiTooltip";

export interface WifiRssiSample {
  ts_ms: number;
  rssi_dbm: number;
}

type WifiFilterKey = "all" | "overlap" | "connected" | "insecure";
type WifiSortKey = "signal" | "ssid" | "channel" | "band" | "security";
type SortDir = "asc" | "desc";
type BandScope = "all" | "2.4ghz" | "5ghz" | "6ghz";
type WifiColKey = "ssid" | "channel" | "signal" | "phy" | "security" | "load";

const DEFAULT_WIFI_COL_WIDTHS: Record<WifiColKey, number> = {
  ssid: 240,
  channel: 150,
  signal: 116,
  phy: 126,
  security: 146,
  load: 78,
};

const MIN_WIFI_COL_WIDTHS: Record<WifiColKey, number> = {
  ssid: 120,
  channel: 105,
  signal: 84,
  phy: 84,
  security: 92,
  load: 56,
};

const DEFAULT_BAND_WEIGHTS: Record<string, number> = {
  "2.4ghz": 1,
  "5ghz": 1,
  "6ghz": 1,
};

interface WifiViewProps {
  mainRef: RefObject<HTMLElement | null>;
  snapshot: WifiScanSnapshot | null;
  error: string | null;
  scanning: boolean;
  nextScanAtMs: number | null;
  scanMode: WifiScanMode;
  onScanModeChange: (mode: WifiScanMode) => void;
  onScanNow: () => void;
  selectedBssid: string | null;
  onSelectBssid: (bssid: string | null) => void;
  signalHistory: Record<string, WifiRssiSample[]>;
  inspectorWidth: number;
  draggingSplit: boolean;
  onSplitterPointerDown: (e: ReactPointerEvent<HTMLDivElement>) => void;
  onResetSplitter: () => void;
}

const AP_PALETTE = [
  "var(--wifi-c0)",
  "var(--wifi-c1)",
  "var(--wifi-c2)",
  "var(--wifi-c3)",
  "var(--wifi-c4)",
  "var(--wifi-c5)",
  "var(--wifi-c6)",
  "var(--wifi-c7)",
];

function bandLabel(band: string): string {
  if (band === "2.4ghz") return "2.4 GHz";
  if (band === "5ghz") return "5 GHz";
  if (band === "6ghz") return "6 GHz";
  return band.toUpperCase();
}

function bandShortLabel(band: string): string {
  if (band === "2.4ghz") return "2.4G";
  if (band === "5ghz") return "5G";
  if (band === "6ghz") return "6G";
  return band.toUpperCase();
}

function compactSecurityLabel(sec: string): string {
  return sec
    .replace("WPA2/WPA3-Personal", "WPA2/3-PSK")
    .replace("WPA3-Personal", "WPA3-SAE")
    .replace("WPA2-Personal", "WPA2-PSK")
    .replace("WPA3-Enterprise", "WPA3-ENT")
    .replace("WPA2-Enterprise", "WPA2-ENT")
    .replace("WPA-Personal", "WPA-PSK")
    .replace("WPA-Enterprise", "WPA-ENT");
}

function bandExplanation(band: string) {
  if (band === "2.4ghz") return FIELD_EXPLANATIONS.wifiBand24;
  if (band === "5ghz") return FIELD_EXPLANATIONS.wifiBand5;
  return FIELD_EXPLANATIONS.wifiBand6;
}

function formatWifiNetworkTooltip(
  net: WifiNetworkEntry,
  allOverlaps: WifiOverlapPair[]
): { title: string; body: string; note: string } {
  const statusLine = net.connected
    ? "CONNECTED (active association)"
    : (net.last_seen_secs_ago ?? 0) > 0
      ? `IN RANGE (cached · seen ${net.last_seen_secs_ago}s ago)`
      : "IN RANGE (live in latest scan)";

  const peers = allOverlaps
    .filter((o) => o.bssid_a === net.bssid || o.bssid_b === net.bssid)
    .map((o) => {
      const peerSsid = o.bssid_a === net.bssid ? o.ssid_b : o.ssid_a;
      const peerCh = o.bssid_a === net.bssid ? o.channel_b : o.channel_a;
      return `${o.overlap_type.toUpperCase()} vs ${peerSsid} (CH ${peerCh}, ${o.overlap_mhz} MHz)`;
    });

  const body = [
    `STATUS: ${statusLine}`,
    `BSSID / VENDOR: ${net.bssid} · ${net.vendor ?? "Unknown vendor"}${net.is_randomized_mac ? " [LAA/RAND]" : ""}`,
    `RF SPECTRUM: ${bandLabel(net.band)} · CH ${net.channel} (Center CH ${net.center_channel}) · ${net.channel_width_mhz} MHz (${net.freq_start_mhz.toFixed(1)}–${net.freq_end_mhz.toFixed(1)} MHz)`,
    `SIGNAL: ${net.rssi_dbm} dBm (${net.signal_pct}%) · PHY: ${net.wifi_generation} (${net.phy_type}) · Max ${Math.round(net.max_rate_mbps)} Mbps`,
    `SECURITY: ${net.security} · AKM ${net.auth_suite ?? "—"} / ${net.cipher_suite ?? "—"} · PMF ${net.pmf_status ?? "None"}${net.wps_enabled ? " · WPS ENABLED" : ""}`,
    `BEACON / LOAD: ${net.beacon_interval_ms} ms · Uptime ${formatApUptime(net.ap_uptime_secs)}${net.country_code ? ` · Reg ${net.country_code}` : ""}${net.channel_utilization_pct !== null || net.bss_load_stations !== null ? ` · QBSS ${net.channel_utilization_pct ?? 0}% air (${net.bss_load_stations ?? 0} sta)` : ""}`,
    `ROAMING: ${net.roaming_standards.length > 0 ? net.roaming_standards.join(", ") : "None advertised"}`,
  ].join("\n");

  const note =
    peers.length > 0
      ? `Overlaps (${peers.length}): ${peers.slice(0, 3).join("; ")}${peers.length > 3 ? ` (+${peers.length - 3} more)` : ""}`
      : "No spectral overlap on this band · Click row to pin in AP Inspector";

  return {
    title: `${net.ssid} (${bandLabel(net.band)} · CH ${net.channel})`,
    body,
    note,
  };
}

function bandTitleDetail(band: string): string {
  if (band === "2.4ghz") return "2.4 GHz ISM (2400–2484 MHz · 20/40 MHz)";
  if (band === "5ghz") return "5 GHz UNII-1..3 (5170–5835 MHz · 20–160 MHz)";
  if (band === "6ghz") return "6 GHz UNII-5..8 (5945–7125 MHz · Wi-Fi 6E/7)";
  return band;
}

function colorForBssid(bssid: string): string {
  let hash = 0;
  for (let i = 0; i < bssid.length; i++) {
    hash = (hash * 31 + bssid.charCodeAt(i)) | 0;
  }
  return AP_PALETTE[Math.abs(hash) % AP_PALETTE.length];
}

function formatApUptime(secs: number): string {
  if (!secs) return "—";
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${secs % 60}s`;
}

function formatScanTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function isSecurityWeak(net: WifiNetworkEntry): boolean {
  const s = net.security.toLowerCase();
  return s === "open" || s.includes("wep") || net.wps_enabled;
}

function securityToneClass(net: WifiNetworkEntry): string {
  const s = net.security.toLowerCase();
  if (s === "open" || s.includes("wep")) return "wifi-sec-danger";
  if (s.includes("wpa3")) return "wifi-sec-safe";
  if (s.includes("wpa/") || net.wps_enabled) return "wifi-sec-warn";
  return "wifi-sec-normal";
}

function buildChannelEnvelopePath(
  xStart: number,
  xEnd: number,
  yPeak: number,
  yBase: number
): string {
  const width = Math.max(8, xEnd - xStart);
  const shoulder = Math.min(width * 0.24, 22);
  const xL1 = xStart + shoulder * 0.45;
  const xL2 = xStart + shoulder;
  const xR1 = xEnd - shoulder;
  const xR2 = xEnd - shoulder * 0.45;

  return [
    `M ${xStart.toFixed(1)},${yBase.toFixed(1)}`,
    `C ${xL1.toFixed(1)},${yBase.toFixed(1)} ${xL1.toFixed(1)},${yPeak.toFixed(1)} ${xL2.toFixed(1)},${yPeak.toFixed(1)}`,
    `L ${xR1.toFixed(1)},${yPeak.toFixed(1)}`,
    `C ${xR2.toFixed(1)},${yPeak.toFixed(1)} ${xR2.toFixed(1)},${yBase.toFixed(1)} ${xEnd.toFixed(1)},${yBase.toFixed(1)}`,
  ].join(" ");
}

function RssiSparkline({
  samples,
  color,
  height,
}: {
  samples: WifiRssiSample[];
  color: string;
  height: number;
}) {
  const vbW = 460;
  const vbH = 74;
  const padL = 34;
  const padR = 8;
  const padT = 8;
  const padB = 16;
  const plotW = vbW - padL - padR;
  const plotH = vbH - padT - padB;

  const yForRssi = (rssi: number) => {
    const clamped = Math.max(-100, Math.min(-25, rssi));
    const ratio = (clamped - -100) / (-25 - -100);
    return padT + plotH - ratio * plotH;
  };

  const pts = useMemo(() => {
    if (samples.length === 0) return [];
    const span = Math.max(1, samples.length - 1);
    return samples.map((s, idx) => ({
      x: padL + (samples.length === 1 ? plotW : (idx / span) * plotW),
      y: yForRssi(s.rssi_dbm),
      rssi: s.rssi_dbm,
      ts_ms: s.ts_ms,
    }));
  }, [samples, plotW]);

  const path = pts
    .map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`)
    .join(" ");
  const area =
    pts.length >= 2
      ? `${path} L${pts[pts.length - 1].x.toFixed(1)},${(padT + plotH).toFixed(1)} L${pts[0].x.toFixed(1)},${(padT + plotH).toFixed(1)} Z`
      : "";

  return (
    <div className="wifi-rssi-spark-wrap">
      <svg
        className="wifi-rssi-spark-svg"
        viewBox={`0 0 ${vbW} ${vbH}`}
        style={{ height: `${height}px` }}
      >
        {[-30, -50, -70, -90].map((dbm) => {
          const y = yForRssi(dbm);
          return (
            <g key={dbm}>
              <line
                x1={padL}
                y1={y}
                x2={vbW - padR}
                y2={y}
                stroke="var(--chart-grid)"
                strokeWidth="1"
                strokeDasharray={dbm === -70 ? "3 3" : undefined}
              />
              <text
                x={padL - 4}
                y={y + 3}
                textAnchor="end"
                fill="var(--chart-label)"
                fontSize="9"
                fontFamily="var(--mono)"
              >
                {dbm}
              </text>
            </g>
          );
        })}
        {area && <path d={area} fill={color} fillOpacity="0.16" />}
        {path && (
          <path
            d={path}
            fill="none"
            stroke={color}
            strokeWidth="1.8"
            vectorEffect="non-scaling-stroke"
          />
        )}
        {pts.length > 0 && (
          <circle
            cx={pts[pts.length - 1].x}
            cy={pts[pts.length - 1].y}
            r="3"
            fill={color}
          />
        )}
        <text
          x={padL}
          y={vbH - 3}
          fill="var(--chart-label)"
          fontSize="9"
          fontFamily="var(--mono)"
        >
          {samples.length} sample{samples.length === 1 ? "" : "s"}
        </text>
        <text
          x={vbW - padR}
          y={vbH - 3}
          textAnchor="end"
          fill={color}
          fontSize="9"
          fontFamily="var(--mono)"
        >
          {pts.length > 0 ? `${pts[pts.length - 1].rssi} dBm live` : "—"}
        </text>
      </svg>
    </div>
  );
}

interface BandSpectrumChartProps {
  band: string;
  networks: WifiNetworkEntry[];
  overlaps: WifiOverlapPair[];
  recommendation: WifiBandRecommendation | undefined;
  selectedBssid: string | null;
  onSelectBssid: (bssid: string) => void;
  expanded: boolean;
}

function WifiBandSpectrumChart({
  band,
  networks,
  overlaps,
  recommendation,
  selectedBssid,
  onSelectBssid,
  expanded,
}: BandSpectrumChartProps) {
  const [hoverBssid, setHoverBssid] = useState<string | null>(null);
  const [hoverChannel, setHoverChannel] = useState<WifiChannelScore | null>(null);
  const svgHostRef = useRef<HTMLDivElement | null>(null);
  const [stageSize, setStageSize] = useState<{ w: number; h: number }>({
    w: expanded ? 920 : 480,
    h: expanded ? 210 : 165,
  });

  useEffect(() => {
    const el = svgHostRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const update = (w: number, h: number) => {
      if (w > 40 && h > 40) {
        const nextW = Math.round(w);
        const nextH = Math.round(h);
        setStageSize((prev) =>
          Math.abs(prev.w - nextW) <= 1 && Math.abs(prev.h - nextH) <= 1
            ? prev
            : { w: nextW, h: nextH }
        );
      }
    };
    const rect = el.getBoundingClientRect();
    update(rect.width, rect.height);
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        update(entry.contentRect.width, entry.contentRect.height);
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [expanded]);

  const vbW = Math.max(260, stageSize.w);
  const vbH = Math.max(115, stageSize.h);
  const padL = 38;
  const padR = 14;
  const padT = 20;
  const padB = 30;
  const plotW = vbW - padL - padR;
  const plotH = vbH - padT - padB;
  const yBase = padT + plotH;

  const minDbm = -100;
  const maxDbm = -25;

  const domain = useMemo(() => {
    if (band === "2.4ghz") {
      const has14 = networks.some((n) => n.channel === 14 || n.freq_end_mhz > 2486);
      return { minMhz: 2396, maxMhz: has14 ? 2500 : 2486 };
    }
    if (band === "5ghz") {
      return { minMhz: 5160, maxMhz: 5845 };
    }
    // 6 GHz: adapt window cleanly to observed channels if confined, otherwise show full UNII-5..8
    let maxSeen = 6425;
    for (const n of networks) {
      if (n.freq_end_mhz + 20 > maxSeen) maxSeen = n.freq_end_mhz + 20;
    }
    return { minMhz: 5935, maxMhz: maxSeen > 6500 ? 7125 : 6445 };
  }, [band, networks]);

  const xForMhz = (mhz: number) => {
    const ratio = (mhz - domain.minMhz) / Math.max(1, domain.maxMhz - domain.minMhz);
    return padL + ratio * plotW;
  };

  const yForDbm = (dbm: number) => {
    const clamped = Math.max(minDbm, Math.min(maxDbm, dbm));
    const ratio = (clamped - minDbm) / (maxDbm - minDbm);
    return padT + plotH - ratio * plotH;
  };

  const axisTicks = useMemo(() => {
    if (band === "2.4ghz") {
      const ticks: { ch: number; mhz: number; accent: boolean }[] = [];
      for (let ch = 1; ch <= 13; ch++) {
        ticks.push({ ch, mhz: 2407 + ch * 5, accent: ch === 1 || ch === 6 || ch === 11 });
      }
      if (domain.maxMhz > 2490) ticks.push({ ch: 14, mhz: 2484, accent: false });
      return ticks;
    }
    if (band === "5ghz") {
      return [36, 40, 44, 48, 52, 56, 60, 64, 100, 108, 116, 124, 132, 140, 149, 157, 165].map(
        (ch) => ({
          ch,
          mhz: 5000 + ch * 5,
          accent: !(ch >= 52 && ch <= 144),
        })
      );
    }
    const psc = [5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213];
    return psc
      .map((ch) => ({ ch, mhz: 5950 + ch * 5, accent: true }))
      .filter((t) => t.mhz <= domain.maxMhz - 10);
  }, [band, domain.maxMhz]);

  // Compute recommended channel band highlight coordinates
  const recSpan = useMemo(() => {
    if (!recommendation) return null;
    const w = recommendation.recommended_width_mhz || 20;
    let centerMhz: number;
    if (band === "2.4ghz") {
      centerMhz = recommendation.recommended_channel === 14
        ? 2484
        : 2407 + recommendation.recommended_channel * 5;
    } else if (band === "5ghz") {
      const ch = recommendation.recommended_channel;
      if (w === 80) {
        if (ch <= 48) centerMhz = 5210;
        else if (ch <= 64) centerMhz = 5290;
        else if (ch <= 112) centerMhz = 5530;
        else if (ch <= 128) centerMhz = 5610;
        else if (ch <= 140) centerMhz = 5690;
        else centerMhz = 5775;
      } else if (w === 40) {
        if (ch === 36 || ch === 40) centerMhz = 5190;
        else if (ch === 44 || ch === 48) centerMhz = 5230;
        else if (ch === 52 || ch === 56) centerMhz = 5270;
        else if (ch === 60 || ch === 64) centerMhz = 5310;
        else if (ch === 100 || ch === 104) centerMhz = 5510;
        else if (ch === 108 || ch === 112) centerMhz = 5550;
        else if (ch === 116 || ch === 120) centerMhz = 5590;
        else if (ch === 124 || ch === 128) centerMhz = 5630;
        else if (ch === 132 || ch === 136) centerMhz = 5670;
        else if (ch === 149 || ch === 153) centerMhz = 5755;
        else if (ch === 157 || ch === 161) centerMhz = 5795;
        else centerMhz = 5000 + ch * 5;
      } else {
        centerMhz = 5000 + ch * 5;
      }
    } else {
      centerMhz = 5950 + recommendation.recommended_channel * 5;
    }
    const half = (band === "2.4ghz" ? 22 : w) / 2;
    return {
      x1: xForMhz(centerMhz - half),
      x2: xForMhz(centerMhz + half),
      ch: recommendation.recommended_channel,
      width: w,
    };
  }, [band, recommendation, domain, plotW]);

  // Compute distinct visual overlap zones from overlap pairs
  const overlapZones = useMemo(() => {
    const netByBssid = new Map(networks.map((n) => [n.bssid, n]));
    return overlaps
      .map((pair, idx) => {
        const a = netByBssid.get(pair.bssid_a);
        const b = netByBssid.get(pair.bssid_b);
        if (!a || !b) return null;
        const ovStart = Math.max(a.freq_start_mhz, b.freq_start_mhz);
        const ovEnd = Math.min(a.freq_end_mhz, b.freq_end_mhz);
        if (ovEnd <= ovStart) return null;
        const minRssi = Math.min(a.rssi_dbm, b.rssi_dbm);
        return {
          key: `${pair.bssid_a}-${pair.bssid_b}-${idx}`,
          x1: xForMhz(ovStart),
          x2: xForMhz(ovEnd),
          yTop: yForDbm(minRssi),
          type: pair.overlap_type,
          severity: pair.severity,
          bssidA: pair.bssid_a,
          bssidB: pair.bssid_b,
        };
      })
      .filter((z): z is NonNullable<typeof z> => z !== null);
  }, [networks, overlaps, domain, plotW, plotH]);

  const activeBssid = hoverBssid ?? selectedBssid;
  const activeNet = networks.find((n) => n.bssid === activeBssid) ?? null;
  const activeOverlapSet = useMemo(() => {
    if (!activeNet) return new Set<string>();
    return new Set(activeNet.overlapping_bssids);
  }, [activeNet]);

  // Sort curves back-to-front so selected/connected/hovered curve sits cleanly on top
  const orderedNetworks = useMemo(() => {
    return [...networks].sort((a, b) => {
      const aPri = (a.bssid === activeBssid ? 4 : 0) + (a.connected ? 2 : 0);
      const bPri = (b.bssid === activeBssid ? 4 : 0) + (b.connected ? 2 : 0);
      if (aPri !== bPri) return aPri - bPri;
      return b.channel_width_mhz - a.channel_width_mhz;
    });
  }, [networks, activeBssid]);

  const safePatternId = `wifi-ov-hatch-${band.replace(/[^a-z0-9]/gi, "")}`;

  return (
    <div className="wifi-band-card">
      <div className="wifi-band-card-head">
        <div className="wifi-band-title-row">
          <TuiTooltip {...bandExplanation(band)}>
            <span className="wifi-band-pill">{bandLabel(band)}</span>
          </TuiTooltip>
          <span className="wifi-band-sub">{bandTitleDetail(band)}</span>
        </div>
        <div className="wifi-band-badges">
          <TuiTooltip {...FIELD_EXPLANATIONS.wifiBandApCount}>
            <span className="tag">{networks.length} AP{networks.length === 1 ? "" : "s"}</span>
          </TuiTooltip>
          {overlaps.length > 0 ? (
            <TuiTooltip {...FIELD_EXPLANATIONS.wifiOverlap}>
              <span className="tag wifi-tag-overlap">
                ⚠ {overlaps.length} OVERLAP{overlaps.length === 1 ? "" : "S"}
              </span>
            </TuiTooltip>
          ) : (
            <TuiTooltip {...FIELD_EXPLANATIONS.wifiBandClean}>
              <span className="tag wifi-tag-clean">✓ NO OVERLAP</span>
            </TuiTooltip>
          )}
          {recommendation && recommendation.current_channel !== null && (
            <TuiTooltip {...FIELD_EXPLANATIONS.wifiBandConnCh}>
              <span
                className={`tag ${
                  recommendation.should_switch ? "tag-warn" : "wifi-tag-clean"
                }`}
              >
                CONN CH {recommendation.current_channel} ({recommendation.current_width_mhz ?? 20}M)
              </span>
            </TuiTooltip>
          )}
        </div>
      </div>

      <div className="wifi-spectrum-stage">
        <div ref={svgHostRef} className="wifi-svg-host">
          <svg
            className="wifi-spectrum-svg"
            viewBox={`0 0 ${vbW} ${vbH}`}
            preserveAspectRatio="xMidYMid meet"
          >
          <defs>
            <pattern
              id={safePatternId}
              width="7"
              height="7"
              patternUnits="userSpaceOnUse"
              patternTransform="rotate(45)"
            >
              <line
                x1="0"
                y1="0"
                x2="0"
                y2="7"
                stroke="rgba(217, 83, 79, 0.55)"
                strokeWidth="2.2"
              />
            </pattern>
            {orderedNetworks.map((net) => {
              const color = colorForBssid(net.bssid);
              const gid = `wifi-grad-${net.bssid.replace(/[^a-z0-9]/gi, "")}`;
              const isFocus = net.bssid === activeBssid || net.connected;
              return (
                <linearGradient key={gid} id={gid} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={color} stopOpacity={isFocus ? 0.42 : 0.25} />
                  <stop offset="85%" stopColor={color} stopOpacity="0.06" />
                  <stop offset="100%" stopColor={color} stopOpacity="0.01" />
                </linearGradient>
              );
            })}
          </defs>

          {/* 5 GHz DFS regions */}
          {band === "5ghz" && (
            <g>
              <rect
                x={xForMhz(5250)}
                y={padT}
                width={Math.max(0, xForMhz(5730) - xForMhz(5250))}
                height={plotH}
                fill="rgba(224, 142, 54, 0.045)"
              />
              <text
                x={(xForMhz(5250) + xForMhz(5730)) / 2}
                y={padT + 11}
                textAnchor="middle"
                fill="rgba(224, 142, 54, 0.5)"
                fontSize="8.5"
                fontFamily="var(--mono)"
              >
                DFS RADAR CHANNELS (52–144)
              </text>
            </g>
          )}

          {/* Recommended Channel Highlight Zone */}
          {recSpan && (
            <g>
              <rect
                x={recSpan.x1}
                y={padT}
                width={Math.max(6, recSpan.x2 - recSpan.x1)}
                height={plotH}
                fill="rgba(124, 179, 105, 0.1)"
                stroke="rgba(124, 179, 105, 0.55)"
                strokeWidth="1"
                strokeDasharray="3 3"
              />
              <text
                x={(recSpan.x1 + recSpan.x2) / 2}
                y={padT - 6}
                textAnchor="middle"
                fill="var(--safe)"
                fontSize="9.5"
                fontWeight="700"
                fontFamily="var(--mono)"
              >
                ★ REC CH {recSpan.ch}
              </text>
            </g>
          )}

          {/* Horizontal RSSI Gridlines */}
          {[-30, -50, -70, -90].map((dbm) => {
            const y = yForDbm(dbm);
            return (
              <g key={dbm}>
                <line
                  x1={padL}
                  y1={y}
                  x2={vbW - padR}
                  y2={y}
                  stroke={dbm === -70 ? "var(--chart-grid)" : "var(--chart-grid-sub)"}
                  strokeWidth="1"
                  strokeDasharray={dbm === -70 ? "3 3" : undefined}
                />
                <text
                  x={padL - 6}
                  y={y + 3}
                  textAnchor="end"
                  fill="var(--chart-label)"
                  fontSize="9.5"
                  fontFamily="var(--mono)"
                >
                  {dbm}
                </text>
              </g>
            );
          })}

          <text
            x={padL - 6}
            y={padT - 7}
            textAnchor="end"
            fill="var(--chart-label)"
            fontSize="8.5"
            fontFamily="var(--mono)"
          >
            dBm
          </text>

          {/* Baseline */}
          <line
            x1={padL}
            y1={yBase}
            x2={vbW - padR}
            y2={yBase}
            stroke="var(--chart-axis)"
            strokeWidth="1.2"
          />

          {/* X-axis Channel Ticks */}
          {axisTicks.map((tick, tIdx) => {
            const x = xForMhz(tick.mhz);
            const showLabel =
              band !== "5ghz" || vbW >= 420 || tIdx % 2 === 0;
            return (
              <g key={tick.ch}>
                <line
                  x1={x}
                  y1={padT}
                  x2={x}
                  y2={yBase + 4}
                  stroke={tick.accent ? "rgba(229, 159, 60, 0.28)" : "rgba(127, 118, 104, 0.16)"}
                  strokeWidth="1"
                  strokeDasharray="2 3"
                />
                {showLabel && (
                  <text
                    x={x}
                    y={yBase + 14}
                    textAnchor="middle"
                    fill={tick.accent ? "var(--chart-label-strong)" : "var(--chart-label)"}
                    fontSize={vbW < 400 ? "8.5" : "9.5"}
                    fontWeight={tick.accent ? "700" : "400"}
                    fontFamily="var(--mono)"
                  >
                    {tick.ch}
                  </text>
                )}
              </g>
            );
          })}
          <text
            x={vbW / 2}
            y={vbH - 4}
            textAnchor="middle"
            fill="var(--chart-label)"
            fontSize="8.5"
            fontFamily="var(--mono)"
          >
            CHANNEL · {band === "2.4ghz" ? "NON-OVERLAPPING 1 / 6 / 11 ACCENTED" : band === "5ghz" ? "UNII CHANNELS (CENTER ± WIDTH/2)" : "6 GHz PSC CHANNELS"}
          </text>

          {/* Overlapping Frequency Shaded Hatch Zones */}
          {overlapZones.map((oz) => {
            const highlighted =
              activeBssid !== null &&
              (oz.bssidA === activeBssid || oz.bssidB === activeBssid);
            return (
              <rect
                key={oz.key}
                x={oz.x1}
                y={oz.yTop}
                width={Math.max(3, oz.x2 - oz.x1)}
                height={Math.max(2, yBase - oz.yTop)}
                fill={`url(#${safePatternId})`}
                stroke={
                  highlighted
                    ? "rgba(217, 83, 79, 0.9)"
                    : "rgba(224, 142, 54, 0.35)"
                }
                strokeWidth={highlighted ? 1.2 : 0.7}
                pointerEvents="none"
              />
            );
          })}

          {/* Smooth RF Channel Envelopes */}
          {orderedNetworks.map((net) => {
            const color = colorForBssid(net.bssid);
            const gid = `wifi-grad-${net.bssid.replace(/[^a-z0-9]/gi, "")}`;
            const x1 = xForMhz(net.freq_start_mhz);
            const x2 = xForMhz(net.freq_end_mhz);
            const xCenter = (x1 + x2) / 2;
            const yPeak = yForDbm(net.rssi_dbm);
            const d = buildChannelEnvelopePath(x1, x2, yPeak, yBase);
            const areaD = `${d} Z`;

            const isSelected = net.bssid === selectedBssid;
            const isHovered = net.bssid === hoverBssid;
            const isOverlapPeer = activeOverlapSet.has(net.bssid);
            const isDimmed =
              activeBssid !== null &&
              net.bssid !== activeBssid &&
              !isOverlapPeer &&
              !net.connected;

            const hasOverlap = net.overlap_severity !== "none";
            const strokeColor = isOverlapPeer ? "var(--danger)" : color;

            return (
              <g
                key={net.bssid}
                className="wifi-curve-group"
                opacity={isDimmed ? 0.38 : 1}
                onMouseEnter={() => setHoverBssid(net.bssid)}
                onMouseLeave={() => setHoverBssid((cur) => (cur === net.bssid ? null : cur))}
                onClick={() => onSelectBssid(net.bssid)}
              >
                <path d={areaD} fill={`url(#${gid})`} />
                <path
                  d={d}
                  fill="none"
                  stroke={strokeColor}
                  strokeWidth={isHovered || isSelected ? 2.4 : net.connected ? 2.1 : 1.5}
                  strokeDasharray={isOverlapPeer ? "4 2" : undefined}
                />
                <circle
                  cx={xCenter}
                  cy={yPeak}
                  r={isHovered || isSelected ? 3.5 : 2.3}
                  fill={strokeColor}
                />
                {(networks.length <= 14 || isHovered || isSelected || net.connected) && (
                  <text
                    x={xCenter}
                    y={Math.max(padT + 9, yPeak - 6)}
                    textAnchor="middle"
                    fill={isHovered || isSelected ? "var(--chart-highlight-text)" : color}
                    fontSize={isHovered || isSelected ? "10" : "9"}
                    fontWeight={net.connected || isHovered || isSelected ? "700" : "600"}
                    fontFamily="var(--mono)"
                  >
                    {net.connected ? "★ " : ""}
                    {net.ssid.length > 15 ? `${net.ssid.slice(0, 14)}…` : net.ssid}
                    {hasOverlap && !net.connected ? " ⚠" : ""}
                  </text>
                )}
              </g>
            );
          })}

          {networks.length === 0 && (
            <text
              x={vbW / 2}
              y={vbH / 2 - 4}
              textAnchor="middle"
              fill="var(--chart-label)"
              fontSize="11"
              fontFamily="var(--mono)"
            >
              No {bandLabel(band)} access points detected in range
            </text>
          )}
          </svg>
        </div>

        <div className="wifi-chart-hud">
          {activeNet ? (
            <>
              <span
                className="wifi-hud-dot"
                style={{ backgroundColor: colorForBssid(activeNet.bssid) }}
              />
              <span className="mono-strong wifi-hud-truncate">{activeNet.ssid}</span>
              <span className="muted wifi-hud-truncate">({activeNet.bssid})</span>
              <span>
                CH {activeNet.channel} · {activeNet.channel_width_mhz} MHz
              </span>
              <span className="amber">
                {activeNet.rssi_dbm} dBm ({activeNet.signal_pct}%)
              </span>
              <span>{activeNet.security}</span>
              {activeNet.overlapping_bssids.length > 0 && (
                <span className="wifi-hud-ov">
                  ⚠ {activeNet.overlap_severity.toUpperCase()} ({activeNet.overlapping_bssids.length})
                </span>
              )}
              {(activeNet.last_seen_secs_ago ?? 0) > 0 && (
                <span className="muted">seen {activeNet.last_seen_secs_ago}s ago</span>
              )}
            </>
          ) : (
            <span className="muted wifi-hud-truncate">
              Hover or click a channel curve to inspect AP details
            </span>
          )}
        </div>
      </div>

      {/* Recommendation + Channel Quality Heatmap Strip */}
      {recommendation && (() => {
        const summaryText = hoverChannel
          ? `CH ${hoverChannel.channel} (${hoverChannel.freq_mhz} MHz) · ${hoverChannel.score}/100 · ${hoverChannel.co_channel_count} co, ${hoverChannel.adjacent_count} adj${
              hoverChannel.strongest_interference_dbm !== null
                ? ` · max ${hoverChannel.strongest_interference_dbm} dBm`
                : ""
            }${hoverChannel.is_dfs ? " · DFS" : ""}`
          : recommendation.reason;
        return (
          <div className="wifi-rec-strip">
            <div className="wifi-rec-summary">
              <TuiTooltip {...FIELD_EXPLANATIONS.wifiChannelRec}>
                <span
                  className={`wifi-rec-badge ${
                    recommendation.should_switch
                      ? "wifi-rec-switch"
                      : "wifi-rec-ok"
                  }`}
                >
                  {recommendation.should_switch
                    ? `REC: SWITCH CH ${recommendation.current_channel ?? "?"} → CH ${recommendation.recommended_channel}`
                    : recommendation.network_count === 0
                      ? `CLEAR: CH ${recommendation.recommended_channel}`
                      : `BEST: CH ${recommendation.recommended_channel} (${recommendation.recommended_score}/100)`}
                </span>
              </TuiTooltip>
              <span className="wifi-rec-reason" title={summaryText}>
                {summaryText}
              </span>
            </div>

          {recommendation.channel_scores.length > 0 && (
            <TuiTooltip {...FIELD_EXPLANATIONS.wifiChannelHeatmap} block>
              <div className="wifi-ch-bars" role="list" aria-label={`${band} channel scores`}>
              {recommendation.channel_scores.map((cs) => {
                const isRec = cs.channel === recommendation.recommended_channel;
                const isCur = cs.channel === recommendation.current_channel;
                const tone =
                  cs.score >= 85
                    ? "ch-good"
                    : cs.score >= 60
                      ? "ch-mid"
                      : "ch-bad";
                return (
                  <div
                    key={cs.channel}
                    role="listitem"
                    className={`wifi-ch-pill ${tone} ${isRec ? "is-rec" : ""} ${isCur ? "is-cur" : ""} ${cs.is_dfs ? "is-dfs" : ""}`}
                    onMouseEnter={() => setHoverChannel(cs)}
                    onMouseLeave={() => setHoverChannel((c) => (c?.channel === cs.channel ? null : c))}
                    title={`CH ${cs.channel} (${cs.freq_mhz} MHz) — Score ${cs.score}/100 (${cs.co_channel_count} co-ch, ${cs.adjacent_count} adj)${cs.is_dfs ? " [DFS]" : ""}`}
                  >
                    <span className="wifi-ch-num">
                      {isRec ? "★" : isCur ? "●" : ""}
                      {cs.channel}
                    </span>
                    <span className="wifi-ch-meter">
                      <span
                        className="wifi-ch-meter-fill"
                        style={{ width: `${cs.score}%` }}
                      />
                    </span>
                  </div>
                );
              })}
              </div>
            </TuiTooltip>
          )}
          </div>
        );
      })()}
    </div>
  );
}

export function WifiView({
  mainRef,
  snapshot,
  error,
  scanning,
  nextScanAtMs,
  scanMode,
  onScanModeChange,
  onScanNow,
  selectedBssid,
  onSelectBssid,
  signalHistory,
  inspectorWidth,
  draggingSplit,
  onSplitterPointerDown,
  onResetSplitter,
}: WifiViewProps) {
  const [bandScope, setBandScope] = useState<BandScope>("all");
  const [filter, setFilter] = useState<WifiFilterKey>("all");
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState<WifiSortKey>("signal");
  const [sortDir, setSortDir] = useState<SortDir>("desc");
  const [countdownNowMs, setCountdownNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (scanMode === "once" || scanning || nextScanAtMs === null) {
      return;
    }
    setCountdownNowMs(Date.now());
    const id = window.setInterval(() => {
      setCountdownNowMs(Date.now());
    }, 50);
    return () => window.clearInterval(id);
  }, [scanMode, scanning, nextScanAtMs]);

  const wifiViewRef = useRef<HTMLDivElement | null>(null);
  const bandCardRefs = useRef<Record<string, HTMLDivElement | null>>({});

  const computeOptimumSpectrumHeight = useCallback((scope: BandScope): number => {
    const fallbackH = typeof window !== "undefined" ? Math.max(520, window.innerHeight - 230) : 640;
    const viewH = wifiViewRef.current?.getBoundingClientRect().height || fallbackH;
    if (scope === "all") {
      return Math.round(Math.min(380, Math.max(325, viewH * 0.46)));
    }
    return Math.round(Math.min(350, Math.max(295, viewH * 0.41)));
  }, []);

  const heightBucket = (scope: BandScope): "all" | "single" =>
    scope === "all" ? "all" : "single";

  const [savedSpectrumHeights, setSavedSpectrumHeights] = useState<{
    all?: number;
    single?: number;
  }>(() => {
    try {
      const raw = localStorage.getItem("homesoc.ui.wifiSpectrumHeights");
      if (raw) {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        const next: { all?: number; single?: number } = {};
        if (typeof parsed.all === "number" && parsed.all >= 185 && parsed.all <= 680) {
          next.all = parsed.all;
        }
        if (typeof parsed.single === "number" && parsed.single >= 185 && parsed.single <= 680) {
          next.single = parsed.single;
        }
        return next;
      }
      const legacy = Number(localStorage.getItem("homesoc.ui.wifiSpectrumHeight"));
      if (Number.isFinite(legacy) && legacy >= 185 && legacy <= 680) {
        return { all: legacy };
      }
    } catch {
      // Ignore storage errors
    }
    return {};
  });

  const activeBucket = heightBucket(bandScope);
  const spectrumHeight =
    savedSpectrumHeights[activeBucket] ?? computeOptimumSpectrumHeight(bandScope);

  const handleSelectBandScope = useCallback((nextScope: BandScope) => {
    setBandScope(nextScope);
  }, []);

  // Row hover-over full-detail portal window
  const [hoveredRow, setHoveredRow] = useState<{
    net: WifiNetworkEntry;
    rect: DOMRect;
  } | null>(null);
  const rowTipRef = useRef<HTMLDivElement | null>(null);
  const rowHoverTimerRef = useRef<number | null>(null);
  const [rowTipCoords, setRowTipCoords] = useState<{
    top: number;
    left: number;
    ready: boolean;
  }>({ top: -9999, left: -9999, ready: false });

  const hideRowTooltip = useCallback(() => {
    if (rowHoverTimerRef.current !== null) {
      window.clearTimeout(rowHoverTimerRef.current);
      rowHoverTimerRef.current = null;
    }
    setHoveredRow(null);
    setRowTipCoords((prev) => (prev.ready ? { ...prev, ready: false } : prev));
  }, []);

  const handleRowMouseEnter = useCallback(
    (net: WifiNetworkEntry, el: HTMLTableRowElement) => {
      if (rowHoverTimerRef.current !== null) {
        window.clearTimeout(rowHoverTimerRef.current);
      }
      const rect = el.getBoundingClientRect();
      rowHoverTimerRef.current = window.setTimeout(() => {
        setHoveredRow({ net, rect });
      }, 150);
    },
    []
  );

  useEffect(() => {
    if (!hoveredRow) return;
    const onScrollOrDown = () => hideRowTooltip();
    window.addEventListener("scroll", onScrollOrDown, true);
    window.addEventListener("pointerdown", onScrollOrDown, true);
    return () => {
      window.removeEventListener("scroll", onScrollOrDown, true);
      window.removeEventListener("pointerdown", onScrollOrDown, true);
    };
  }, [hoveredRow, hideRowTooltip]);

  useEffect(
    () => () => {
      if (rowHoverTimerRef.current !== null) {
        window.clearTimeout(rowHoverTimerRef.current);
      }
    },
    []
  );

  useLayoutEffect(() => {
    if (!hoveredRow || !rowTipRef.current) return;
    const tipRect = rowTipRef.current.getBoundingClientRect();
    const { rect } = hoveredRow;
    const pad = 10;
    const gap = 8;

    let top = rect.top - tipRect.height - gap;
    if (top < pad) {
      top = rect.bottom + gap;
    }
    if (top + tipRect.height > window.innerHeight - pad) {
      top = Math.max(pad, window.innerHeight - tipRect.height - pad);
    }

    let left = rect.left + Math.min(260, rect.width * 0.35) - tipRect.width / 2;
    left = Math.max(pad, Math.min(left, window.innerWidth - tipRect.width - pad));

    setRowTipCoords({ top: Math.round(top), left: Math.round(left), ready: true });
  }, [hoveredRow]);
  const [draggingSpectrumH, setDraggingSpectrumH] = useState(false);

  const [bandWeights, setBandWeights] = useState<Record<string, number>>(() => {
    try {
      const raw = localStorage.getItem("homesoc.ui.wifiBandWeights");
      if (raw) {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        return {
          "2.4ghz": typeof parsed["2.4ghz"] === "number" && parsed["2.4ghz"] > 0.1 ? parsed["2.4ghz"] : 1,
          "5ghz": typeof parsed["5ghz"] === "number" && parsed["5ghz"] > 0.1 ? parsed["5ghz"] : 1,
          "6ghz": typeof parsed["6ghz"] === "number" && parsed["6ghz"] > 0.1 ? parsed["6ghz"] : 1,
        };
      }
    } catch {
      // Ignore storage errors
    }
    return { ...DEFAULT_BAND_WEIGHTS };
  });
  const [draggingBandIdx, setDraggingBandIdx] = useState<number | null>(null);

  const [sparkHeight, setSparkHeight] = useState<number>(() => {
    try {
      const raw = Number(localStorage.getItem("homesoc.ui.wifiSparkHeight"));
      return Number.isFinite(raw) && raw >= 48 && raw <= 240 ? raw : 74;
    } catch {
      return 74;
    }
  });
  const [draggingSparkH, setDraggingSparkH] = useState(false);

  const [colWidths, setColWidths] = useState<Record<WifiColKey, number>>(() => {
    try {
      const raw = localStorage.getItem("homesoc.ui.wifiColWidths");
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<Record<WifiColKey, unknown>>;
        return {
          ssid:
            typeof parsed.ssid === "number" && parsed.ssid >= MIN_WIFI_COL_WIDTHS.ssid
              ? parsed.ssid
              : DEFAULT_WIFI_COL_WIDTHS.ssid,
          channel:
            typeof parsed.channel === "number" && parsed.channel >= MIN_WIFI_COL_WIDTHS.channel
              ? parsed.channel
              : DEFAULT_WIFI_COL_WIDTHS.channel,
          signal:
            typeof parsed.signal === "number" && parsed.signal >= MIN_WIFI_COL_WIDTHS.signal
              ? parsed.signal
              : DEFAULT_WIFI_COL_WIDTHS.signal,
          phy:
            typeof parsed.phy === "number" && parsed.phy >= MIN_WIFI_COL_WIDTHS.phy
              ? parsed.phy
              : DEFAULT_WIFI_COL_WIDTHS.phy,
          security:
            typeof parsed.security === "number" && parsed.security >= MIN_WIFI_COL_WIDTHS.security
              ? parsed.security
              : DEFAULT_WIFI_COL_WIDTHS.security,
          load:
            typeof parsed.load === "number" && parsed.load >= MIN_WIFI_COL_WIDTHS.load
              ? parsed.load
              : DEFAULT_WIFI_COL_WIDTHS.load,
        };
      }
    } catch {
      // Ignore storage errors
    }
    return { ...DEFAULT_WIFI_COL_WIDTHS };
  });
  const [draggingCol, setDraggingCol] = useState<WifiColKey | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(
        "homesoc.ui.wifiSpectrumHeights",
        JSON.stringify(savedSpectrumHeights)
      );
    } catch {
      // Ignore storage errors
    }
  }, [savedSpectrumHeights]);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.wifiBandWeights", JSON.stringify(bandWeights));
    } catch {
      // Ignore storage errors
    }
  }, [bandWeights]);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.wifiSparkHeight", String(Math.round(sparkHeight)));
    } catch {
      // Ignore storage errors
    }
  }, [sparkHeight]);

  useEffect(() => {
    try {
      localStorage.setItem("homesoc.ui.wifiColWidths", JSON.stringify(colWidths));
    } catch {
      // Ignore storage errors
    }
  }, [colWidths]);

  const handleSpectrumHeightDown = useCallback(
    (e: ReactPointerEvent<HTMLDivElement>) => {
      e.preventDefault();
      const startY = e.clientY;
      const startH = spectrumHeight;
      const bucket = activeBucket;
      const viewHeight = wifiViewRef.current?.getBoundingClientRect().height ?? window.innerHeight;
      const maxH = Math.max(260, Math.floor(viewHeight * 0.72));
      setDraggingSpectrumH(true);
      const prevCursor = document.body.style.cursor;
      const prevSelect = document.body.style.userSelect;
      document.body.style.cursor = "row-resize";
      document.body.style.userSelect = "none";

      const onMove = (moveEvent: PointerEvent) => {
        const delta = moveEvent.clientY - startY;
        const clamped = Math.round(Math.min(maxH, Math.max(185, startH + delta)));
        setSavedSpectrumHeights((prev) => ({ ...prev, [bucket]: clamped }));
      };

      const onUp = () => {
        setDraggingSpectrumH(false);
        document.body.style.cursor = prevCursor;
        document.body.style.userSelect = prevSelect;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onUp);
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    },
    [spectrumHeight, activeBucket]
  );

  const handleBandSplitDown = useCallback(
    (
      e: ReactPointerEvent<HTMLDivElement>,
      leftBand: string,
      rightBand: string,
      idx: number
    ) => {
      e.preventDefault();
      const leftEl = bandCardRefs.current[leftBand];
      const rightEl = bandCardRefs.current[rightBand];
      if (!leftEl || !rightEl) return;

      const startX = e.clientX;
      const startLeftPx = leftEl.getBoundingClientRect().width;
      const startRightPx = rightEl.getBoundingClientRect().width;
      const totalPx = startLeftPx + startRightPx;
      if (totalPx <= 0) return;

      const wLeftStart = bandWeights[leftBand] ?? 1;
      const wRightStart = bandWeights[rightBand] ?? 1;
      const combinedWeight = wLeftStart + wRightStart;
      const minPx = Math.min(220, totalPx * 0.2);

      setDraggingBandIdx(idx);
      const prevCursor = document.body.style.cursor;
      const prevSelect = document.body.style.userSelect;
      document.body.style.cursor = "col-resize";
      document.body.style.userSelect = "none";

      const onMove = (moveEvent: PointerEvent) => {
        const dx = moveEvent.clientX - startX;
        const nextLeftPx = Math.min(totalPx - minPx, Math.max(minPx, startLeftPx + dx));
        const ratio = nextLeftPx / totalPx;
        setBandWeights((prev) => ({
          ...prev,
          [leftBand]: Number((combinedWeight * ratio).toFixed(4)),
          [rightBand]: Number((combinedWeight * (1 - ratio)).toFixed(4)),
        }));
      };

      const onUp = () => {
        setDraggingBandIdx(null);
        document.body.style.cursor = prevCursor;
        document.body.style.userSelect = prevSelect;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onUp);
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    },
    [bandWeights]
  );

  const handleSparkHeightDown = useCallback(
    (e: ReactPointerEvent<HTMLDivElement>) => {
      e.preventDefault();
      const startY = e.clientY;
      const startH = sparkHeight;
      setDraggingSparkH(true);
      const prevCursor = document.body.style.cursor;
      const prevSelect = document.body.style.userSelect;
      document.body.style.cursor = "row-resize";
      document.body.style.userSelect = "none";

      const onMove = (moveEvent: PointerEvent) => {
        const delta = moveEvent.clientY - startY;
        const clamped = Math.min(240, Math.max(48, startH + delta));
        setSparkHeight(Math.round(clamped));
      };

      const onUp = () => {
        setDraggingSparkH(false);
        document.body.style.cursor = prevCursor;
        document.body.style.userSelect = prevSelect;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onUp);
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    },
    [sparkHeight]
  );

  const handleColResizeDown = useCallback(
    (e: ReactPointerEvent<HTMLSpanElement>, col: WifiColKey) => {
      e.preventDefault();
      e.stopPropagation();
      const startX = e.clientX;
      const startW = colWidths[col];
      const minW = MIN_WIFI_COL_WIDTHS[col];
      setDraggingCol(col);
      const prevCursor = document.body.style.cursor;
      const prevSelect = document.body.style.userSelect;
      document.body.style.cursor = "col-resize";
      document.body.style.userSelect = "none";

      const onMove = (moveEvent: PointerEvent) => {
        const nextW = Math.min(640, Math.max(minW, Math.round(startW + (moveEvent.clientX - startX))));
        setColWidths((prev) => ({ ...prev, [col]: nextW }));
      };

      const onUp = () => {
        setDraggingCol(null);
        document.body.style.cursor = prevCursor;
        document.body.style.userSelect = prevSelect;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onUp);
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    },
    [colWidths]
  );

  const resetColWidth = useCallback((col: WifiColKey) => {
    setColWidths((prev) => ({ ...prev, [col]: DEFAULT_WIFI_COL_WIDTHS[col] }));
  }, []);

  const adapter = snapshot?.adapter ?? null;
  const allNetworks = snapshot?.networks ?? [];
  const allOverlaps = snapshot?.overlaps ?? [];
  const recommendations = snapshot?.recommendations ?? [];

  const supportedBands = useMemo(() => {
    const base = adapter?.supported_bands?.length
      ? [...adapter.supported_bands]
      : ["2.4ghz", "5ghz"];
    for (const r of recommendations) {
      if (r.supported && !base.includes(r.band)) {
        base.push(r.band);
      }
    }
    const order = (b: string) => (b === "2.4ghz" ? 0 : b === "5ghz" ? 1 : 2);
    return base.sort((a, b) => order(a) - order(b));
  }, [adapter, recommendations]);

  const visibleBands = useMemo(() => {
    if (bandScope === "all") return supportedBands;
    return supportedBands.filter((b) => b === bandScope);
  }, [bandScope, supportedBands]);

  const filteredNetworks = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = allNetworks.filter((net) => {
      if (bandScope !== "all" && net.band !== bandScope) return false;
      if (filter === "overlap" && net.overlap_severity === "none") return false;
      if (filter === "connected" && !net.connected) return false;
      if (filter === "insecure" && !isSecurityWeak(net)) return false;

      if (!q) return true;
      return (
        net.ssid.toLowerCase().includes(q) ||
        net.bssid.toLowerCase().includes(q) ||
        (net.vendor?.toLowerCase().includes(q) ?? false) ||
        net.band.toLowerCase().includes(q) ||
        `ch${net.channel}`.includes(q) ||
        String(net.channel) === q ||
        net.security.toLowerCase().includes(q) ||
        net.wifi_generation.toLowerCase().includes(q) ||
        net.phy_type.toLowerCase().includes(q)
      );
    });

    list.sort((a, b) => {
      let cmp = 0;
      switch (sortBy) {
        case "signal":
          cmp = a.rssi_dbm - b.rssi_dbm;
          break;
        case "ssid":
          cmp = a.ssid.toLowerCase().localeCompare(b.ssid.toLowerCase());
          break;
        case "channel":
          cmp = a.primary_freq_mhz - b.primary_freq_mhz;
          break;
        case "band":
          cmp = a.band.localeCompare(b.band) || a.channel - b.channel;
          break;
        case "security":
          cmp = a.security.localeCompare(b.security);
          break;
      }
      if (cmp === 0) cmp = a.bssid.localeCompare(b.bssid);
      return sortDir === "desc" ? -cmp : cmp;
    });

    return list;
  }, [allNetworks, bandScope, filter, search, sortBy, sortDir]);

  const selectedNet = useMemo(() => {
    if (filteredNetworks.length === 0) {
      return allNetworks.find((n) => n.bssid === selectedBssid) ?? null;
    }
    return (
      filteredNetworks.find((n) => n.bssid === selectedBssid) ??
      allNetworks.find((n) => n.bssid === selectedBssid) ??
      filteredNetworks[0]
    );
  }, [filteredNetworks, allNetworks, selectedBssid]);

  const selectedRec = useMemo(() => {
    if (!selectedNet) return undefined;
    return recommendations.find((r) => r.band === selectedNet.band);
  }, [selectedNet, recommendations]);

  const selectedOverlaps = useMemo(() => {
    if (!selectedNet) return [];
    return allOverlaps.filter(
      (o) => o.bssid_a === selectedNet.bssid || o.bssid_b === selectedNet.bssid
    );
  }, [selectedNet, allOverlaps]);

  const handleSortClick = (col: WifiSortKey) => {
    if (sortBy === col) {
      setSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(col);
      setSortDir(col === "signal" ? "desc" : "asc");
    }
  };

  const sortArrow = (col: WifiSortKey) =>
    sortBy === col ? (sortDir === "asc" ? " ▲" : " ▼") : "";

  const is404 = error?.includes("404") ?? false;
  const overlapNetworkCount = allNetworks.filter((n) => n.overlap_severity !== "none").length;
  const insecureCount = allNetworks.filter(isSecurityWeak).length;
  const totalColsWidth =
    colWidths.ssid +
    colWidths.channel +
    colWidths.signal +
    colWidths.phy +
    colWidths.security +
    colWidths.load;

  return (
    <div ref={wifiViewRef} className="wifi-view">
      {/* Top Control & Adapter Bar */}
      <div className="wifi-toolbar">
        <div className="wifi-adapter-group">
          <span className="wifi-section-tag">┌─[03: WIFI_SPECTRUM]</span>
          {adapter ? (
            <>
              <span className="mono-strong">{adapter.description}</span>
              <TuiTooltip {...FIELD_EXPLANATIONS.wifiAdapterStatus}>
                <span
                  className={`proc-etw-badge ${
                    adapter.state === "connected" ? "proc-etw-live" : "proc-etw-warn"
                  }`}
                >
                  {adapter.state.toUpperCase()}
                </span>
              </TuiTooltip>
              {adapter.connected_ssid && (
                <TuiTooltip {...FIELD_EXPLANATIONS.wifiConnectedSummary}>
                  <span className="wifi-conn-inline">
                    <span className="safe">★ {adapter.connected_ssid}</span>
                    <span className="muted">
                      {adapter.connected_band ? bandLabel(adapter.connected_band) : ""}
                      {adapter.connected_channel ? ` · CH ${adapter.connected_channel}` : ""}
                      {adapter.connected_rssi_dbm !== null
                        ? ` · ${adapter.connected_rssi_dbm} dBm`
                        : ""}
                      {adapter.connected_rx_kbps
                        ? ` · ${Math.round(adapter.connected_rx_kbps / 1000)} Mbps`
                        : ""}
                    </span>
                  </span>
                </TuiTooltip>
              )}
            </>
          ) : (
            <span className="muted">Querying Windows WLAN AutoConfig interface...</span>
          )}
        </div>

        <div className="wifi-controls-group">
          {/* Supported Band Tabs */}
          <div className="traffic-win-group" role="group" aria-label="Supported Wi-Fi Bands">
            <TuiTooltip {...FIELD_EXPLANATIONS.wifiBandAll}>
              <button
                type="button"
                className={`traffic-win-btn ${bandScope === "all" ? "active" : ""}`}
                onClick={() => handleSelectBandScope("all")}
              >
                ALL BANDS ({allNetworks.length})
              </button>
            </TuiTooltip>
            {supportedBands.map((b) => {
              const cnt = allNetworks.filter((n) => n.band === b).length;
              const ovCnt = allOverlaps.filter((o) => o.band === b).length;
              return (
                <TuiTooltip key={b} {...bandExplanation(b)}>
                  <button
                    type="button"
                    className={`traffic-win-btn ${bandScope === b ? "active" : ""}`}
                    onClick={() => handleSelectBandScope(b as BandScope)}
                  >
                    {bandLabel(b)} ({cnt})
                    {ovCnt > 0 ? " ⚠" : ""}
                  </button>
                </TuiTooltip>
              );
            })}
          </div>

          {/* 1-time / Continuous Scan Selector */}
          <TuiTooltip {...FIELD_EXPLANATIONS.wifiScanMode}>
            <div className="traffic-win-group" role="group" aria-label="Wi-Fi Scan Schedule">
              {(
                [
                  ["once", "ONCE"],
                  ["1s", "1s"],
                  ["5s", "5s"],
                  ["10s", "10s"],
                ] as [WifiScanMode, string][]
              ).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  className={`traffic-win-btn ${scanMode === mode ? "active" : ""}`}
                  onClick={() => onScanModeChange(mode)}
                  aria-pressed={scanMode === mode}
                >
                  {label}
                </button>
              ))}
            </div>
          </TuiTooltip>

          {(() => {
            const intervalMs =
              scanMode === "1s" ? 1000 : scanMode === "5s" ? 5000 : 10000;
            const remainingMs =
              !scanning && scanMode !== "once" && nextScanAtMs !== null
                ? Math.max(0, nextScanAtMs - countdownNowMs)
                : 0;
            const progressPct =
              !scanning && scanMode !== "once" && nextScanAtMs !== null
                ? Math.max(0, Math.min(100, (remainingMs / intervalMs) * 100))
                : 0;

            return (
              <TuiTooltip {...FIELD_EXPLANATIONS.wifiScanNowBtn}>
                <button
                  type="button"
                  className={`btn btn-sm btn-primary wifi-scan-btn ${
                    scanning ? "is-scanning" : ""
                  }`}
                  onClick={onScanNow}
                  disabled={scanning}
                >
                  {progressPct > 0 && (
                    <span
                      className="wifi-scan-progress-fill"
                      style={{ width: `${progressPct.toFixed(1)}%` }}
                      aria-hidden="true"
                    />
                  )}
                  <span className="wifi-scan-btn-label">
                    {scanning ? (
                      <>
                        <span className="wifi-spin-icon" aria-hidden="true">
                          ↻
                        </span>
                        SCANNING...
                      </>
                    ) : scanMode !== "once" && nextScanAtMs !== null ? (
                      `[↻ SCAN ${(remainingMs / 1000).toFixed(1)}s]`
                    ) : (
                      "[↻ SCAN NOW]"
                    )}
                  </span>
                </button>
              </TuiTooltip>
            );
          })()}

          <span className="muted" style={{ fontSize: 10.5, whiteSpace: "nowrap" }}>
            {scanMode === "once" ? "◆ 1-TIME" : `● LIVE ${scanMode.toUpperCase()}`}
            {snapshot ? ` · ${formatScanTime(snapshot.scanned_at)}` : ""}
          </span>
        </div>
      </div>

      {error && (
        <div className="proc-status-banner proc-status-warn">
          {is404
            ? '[!] BACKEND OUTDATED (/api/wifi/scan 404) — stop (Ctrl+C) and restart "npm run web" to load the native Wi-Fi scanner.'
            : `[!] WIFI SCAN ERROR — ${error}`}
        </div>
      )}

      {!error && snapshot?.status_note && (
        <div className="proc-status-banner proc-status-warn">
          [i] {snapshot.status_note}
        </div>
      )}

      {/* RF Spectrum Charts across Supported Bands */}
      <div
        className={`wifi-spectrum-grid ${
          visibleBands.length === 1 ? "single-band" : ""
        }`}
        style={{ height: `${spectrumHeight}px` }}
      >
        {visibleBands.map((band, idx) => (
          <Fragment key={band}>
            <div
              ref={(el) => {
                bandCardRefs.current[band] = el;
              }}
              className="wifi-band-slot"
              style={{
                flex:
                  visibleBands.length === 1
                    ? "1 1 auto"
                    : `${bandWeights[band] ?? 1} 1 0`,
              }}
            >
              <WifiBandSpectrumChart
                band={band}
                networks={allNetworks.filter((n) => n.band === band)}
                overlaps={allOverlaps.filter((o) => o.band === band)}
                recommendation={recommendations.find((r) => r.band === band)}
                selectedBssid={selectedNet?.bssid ?? null}
                onSelectBssid={(bssid) => onSelectBssid(bssid)}
                expanded={visibleBands.length === 1}
              />
            </div>
            {idx < visibleBands.length - 1 && (
              <div
                className={`mux-splitter wifi-band-splitter ${
                  draggingBandIdx === idx ? "dragging" : ""
                }`}
                role="separator"
                aria-orientation="vertical"
                title="Drag to resize band graphs (double-click to reset)"
                onPointerDown={(e) =>
                  handleBandSplitDown(e, band, visibleBands[idx + 1], idx)
                }
                onDoubleClick={() => setBandWeights({ ...DEFAULT_BAND_WEIGHTS })}
              />
            )}
          </Fragment>
        ))}
      </div>

      <div
        className={`traffic-splitter wifi-h-splitter ${draggingSpectrumH ? "dragging" : ""}`}
        role="separator"
        aria-orientation="horizontal"
        title="Drag to resize RF spectrum height (double-click to reset to optimum height)"
        onPointerDown={handleSpectrumHeightDown}
        onDoubleClick={() =>
          setSavedSpectrumHeights((prev) => {
            const next = { ...prev };
            delete next[activeBucket];
            return next;
          })
        }
      />

      {/* Bottom Split: Network Matrix + AP Inspector */}
      <main
        ref={mainRef}
        className="mux-grid proc-mux-grid wifi-mux-grid"
        style={{ "--proc-inspector-width": `${inspectorWidth}px` } as CSSProperties}
      >
        <section className="pane">
          <div className="pane-header">
            <span>┌─[03A: WIFI_NETWORK_MATRIX]</span>
            <span className="pane-header-meta">
              {filteredNetworks.length}/{allNetworks.length} BSSIDs ·{" "}
              {allOverlaps.length} OVERLAP PAIRS
            </span>
          </div>

          <div className="matrix-grep-bar proc-filter-bar">
            <div className="proc-grep-box">
              <span className="grep-prefix">&gt;</span>
              <input
                className="grep-input"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="grep ssid, bssid, vendor, ch, security..."
              />
              {search && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setSearch("")}
                >
                  [CLR]
                </button>
              )}
            </div>

            <div className="proc-filter-controls">
              <div className="traffic-win-group">
                {(
                  [
                    ["all", `ALL (${allNetworks.length})`, FIELD_EXPLANATIONS.wifiFilterAll],
                    ["overlap", `OVERLAP (${overlapNetworkCount})`, FIELD_EXPLANATIONS.wifiFilterOverlap],
                    ["connected", "CONNECTED", FIELD_EXPLANATIONS.wifiFilterConnected],
                    ["insecure", `OPEN/WPS (${insecureCount})`, FIELD_EXPLANATIONS.wifiFilterInsecure],
                  ] as [WifiFilterKey, string, typeof FIELD_EXPLANATIONS.wifiFilterAll][]
                ).map(([key, label, tip]) => (
                  <TuiTooltip key={key} {...tip}>
                    <button
                      type="button"
                      className={`traffic-win-btn ${filter === key ? "active" : ""}`}
                      onClick={() => setFilter(key)}
                    >
                      {label}
                    </button>
                  </TuiTooltip>
                ))}
              </div>
            </div>
          </div>

          {filteredNetworks.length === 0 ? (
            <div className="empty-state">
              <div className="mono-strong amber">NO WI-FI ACCESS POINTS MATCHING FILTER</div>
              <p>
                {allNetworks.length === 0
                  ? "Click [↻ SCAN NOW] or wait for driver beacon scan to populate nearby SSIDs."
                  : "Clear the grep/band filter above to view all discovered BSSIDs."}
              </p>
            </div>
          ) : (
            <div className="table-scroll">
              <table
                className="device-table wifi-table"
                style={{ minWidth: `${18 + totalColsWidth}px` }}
              >
                <colgroup>
                  <col className="wifi-col-cursor" />
                  <col style={{ width: `${colWidths.ssid}px` }} />
                  <col style={{ width: `${colWidths.channel}px` }} />
                  <col style={{ width: `${colWidths.signal}px` }} />
                  <col style={{ width: `${colWidths.phy}px` }} />
                  <col style={{ width: `${colWidths.security}px` }} />
                  <col style={{ width: `${colWidths.load}px` }} />
                  <col className="wifi-col-spacer" />
                </colgroup>
                <thead>
                  <tr>
                    <th />
                    <th>
                      <TuiTooltip {...FIELD_EXPLANATIONS.wifiColSsid} underline>
                        <button
                          type="button"
                          className={`th-sort-btn ${sortBy === "ssid" ? "active" : ""}`}
                          onClick={() => handleSortClick("ssid")}
                        >
                          SSID / BSSID / VENDOR{sortArrow("ssid")}
                        </button>
                      </TuiTooltip>
                      <span
                        className={`wifi-col-resizer ${draggingCol === "ssid" ? "dragging" : ""}`}
                        role="separator"
                        aria-orientation="vertical"
                        title="Drag to resize column (double-click to reset)"
                        onPointerDown={(e) => handleColResizeDown(e, "ssid")}
                        onClick={(e) => e.stopPropagation()}
                        onDoubleClick={(e) => {
                          e.stopPropagation();
                          resetColWidth("ssid");
                        }}
                      />
                    </th>
                    <th>
                      <TuiTooltip {...FIELD_EXPLANATIONS.wifiColChannel} underline>
                        <button
                          type="button"
                          className={`th-sort-btn ${sortBy === "channel" ? "active" : ""}`}
                          onClick={() => handleSortClick("channel")}
                        >
                          BAND / CHANNEL{sortArrow("channel")}
                        </button>
                      </TuiTooltip>
                      <span
                        className={`wifi-col-resizer ${draggingCol === "channel" ? "dragging" : ""}`}
                        role="separator"
                        aria-orientation="vertical"
                        title="Drag to resize column (double-click to reset)"
                        onPointerDown={(e) => handleColResizeDown(e, "channel")}
                        onClick={(e) => e.stopPropagation()}
                        onDoubleClick={(e) => {
                          e.stopPropagation();
                          resetColWidth("channel");
                        }}
                      />
                    </th>
                    <th className="text-right">
                      <TuiTooltip {...FIELD_EXPLANATIONS.wifiColSignal} underline>
                        <button
                          type="button"
                          className={`th-sort-btn th-sort-right ${sortBy === "signal" ? "active" : ""}`}
                          onClick={() => handleSortClick("signal")}
                        >
                          SIGNAL{sortArrow("signal")}
                        </button>
                      </TuiTooltip>
                      <span
                        className={`wifi-col-resizer ${draggingCol === "signal" ? "dragging" : ""}`}
                        role="separator"
                        aria-orientation="vertical"
                        title="Drag to resize column (double-click to reset)"
                        onPointerDown={(e) => handleColResizeDown(e, "signal")}
                        onClick={(e) => e.stopPropagation()}
                        onDoubleClick={(e) => {
                          e.stopPropagation();
                          resetColWidth("signal");
                        }}
                      />
                    </th>
                    <th>
                      <TuiTooltip {...FIELD_EXPLANATIONS.wifiColPhy} underline>
                        <span>GEN / RATE</span>
                      </TuiTooltip>
                      <span
                        className={`wifi-col-resizer ${draggingCol === "phy" ? "dragging" : ""}`}
                        role="separator"
                        aria-orientation="vertical"
                        title="Drag to resize column (double-click to reset)"
                        onPointerDown={(e) => handleColResizeDown(e, "phy")}
                        onClick={(e) => e.stopPropagation()}
                        onDoubleClick={(e) => {
                          e.stopPropagation();
                          resetColWidth("phy");
                        }}
                      />
                    </th>
                    <th>
                      <TuiTooltip {...FIELD_EXPLANATIONS.wifiColSecurity} underline>
                        <button
                          type="button"
                          className={`th-sort-btn ${sortBy === "security" ? "active" : ""}`}
                          onClick={() => handleSortClick("security")}
                        >
                          SECURITY{sortArrow("security")}
                        </button>
                      </TuiTooltip>
                      <span
                        className={`wifi-col-resizer ${draggingCol === "security" ? "dragging" : ""}`}
                        role="separator"
                        aria-orientation="vertical"
                        title="Drag to resize column (double-click to reset)"
                        onPointerDown={(e) => handleColResizeDown(e, "security")}
                        onClick={(e) => e.stopPropagation()}
                        onDoubleClick={(e) => {
                          e.stopPropagation();
                          resetColWidth("security");
                        }}
                      />
                    </th>
                    <th>
                      <TuiTooltip {...FIELD_EXPLANATIONS.wifiColLoad} underline>
                        <span>LOAD</span>
                      </TuiTooltip>
                      <span
                        className={`wifi-col-resizer ${draggingCol === "load" ? "dragging" : ""}`}
                        role="separator"
                        aria-orientation="vertical"
                        title="Drag to resize column (double-click to reset)"
                        onPointerDown={(e) => handleColResizeDown(e, "load")}
                        onClick={(e) => e.stopPropagation()}
                        onDoubleClick={(e) => {
                          e.stopPropagation();
                          resetColWidth("load");
                        }}
                      />
                    </th>
                    <th className="wifi-col-spacer" />
                  </tr>
                </thead>
                <tbody>
                  {filteredNetworks.map((net) => {
                    const selected = selectedNet?.bssid === net.bssid;
                    const curveColor = colorForBssid(net.bssid);
                    const hasOv = net.overlap_severity !== "none";
                    return (
                      <tr
                        key={net.bssid}
                        className={`device-row ${selected ? "selected" : ""} ${
                          hasOv ? "wifi-row-overlap" : ""
                        }`}
                        onClick={() => onSelectBssid(net.bssid)}
                        onMouseEnter={(e) => handleRowMouseEnter(net, e.currentTarget)}
                        onMouseLeave={hideRowTooltip}
                      >
                        <td className="cursor-col">
                          {selected ? ">" : net.connected ? "★" : ""}
                        </td>
                        <td>
                          <div className="wifi-ssid-row wifi-cell-line">
                            <span
                              className="wifi-swatch"
                              style={{ backgroundColor: curveColor }}
                            />
                            <span className="device-title proc-title-truncate">
                              {net.ssid}
                            </span>
                            {net.connected && (
                              <span className="tag wifi-tag-clean">CONN</span>
                            )}
                            {net.hidden && <span className="tag">HID</span>}
                            {(net.last_seen_secs_ago ?? 0) > 0 && (
                              <span className="tag wifi-tag-age">
                                {net.last_seen_secs_ago}s
                              </span>
                            )}
                          </div>
                          <div className="device-subline wifi-cell-line">
                            {net.bssid}
                            {net.vendor ? ` · ${net.vendor}` : ""}
                            {net.is_randomized_mac ? " · [LAA]" : ""}
                          </div>
                        </td>
                        <td>
                          <div className="wifi-ch-cell wifi-cell-line">
                            <span className="wifi-band-mini">
                              {bandShortLabel(net.band)}
                            </span>
                            <span className="mono-strong">
                              CH {net.channel}
                            </span>
                            <span className="muted">({net.channel_width_mhz}M)</span>
                          </div>
                          <div className="wifi-ov-subline wifi-cell-line">
                            {hasOv ? (
                              <span
                                className={`wifi-ov-chip ${
                                  net.overlap_severity === "adjacent"
                                    ? "ov-adj"
                                    : "ov-co"
                                }`}
                              >
                                ⚠ {net.overlap_severity === "adjacent" ? "ADJ" : "CO-CH"} (
                                {net.overlapping_bssids.length})
                              </span>
                            ) : (
                              <span className="muted">
                                {net.primary_freq_mhz} MHz · clr
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="text-right">
                          <div className="wifi-sig-top wifi-cell-line">
                            <span className="mono-strong amber">
                              {net.rssi_dbm} dBm
                            </span>
                            <span className="muted" style={{ fontSize: 10 }}>
                              {" "}
                              {net.signal_pct}%
                            </span>
                          </div>
                          <div className="wifi-sig-track">
                            <div
                              className={`wifi-sig-fill ${
                                net.signal_pct >= 70
                                  ? "sig-high"
                                  : net.signal_pct >= 45
                                    ? "sig-mid"
                                    : "sig-low"
                              }`}
                              style={{ width: `${net.signal_pct}%` }}
                            />
                          </div>
                        </td>
                        <td>
                          <div className="mono-strong wifi-cell-line">
                            {net.wifi_generation}
                          </div>
                          <div className="device-subline wifi-cell-line">
                            {net.phy_type.replace("802.11", "11")} · {Math.round(net.max_rate_mbps)}M
                          </div>
                        </td>
                        <td>
                          <div className="wifi-cell-line">
                            <span className={`wifi-sec-pill ${securityToneClass(net)}`}>
                              {compactSecurityLabel(net.security)}
                            </span>
                          </div>
                          <div className="device-subline wifi-cell-line">
                            {net.pmf_status ? `PMF:${net.pmf_status}` : net.cipher_suite ?? "—"}
                            {net.wps_enabled ? " · WPS!" : ""}
                          </div>
                        </td>
                        <td>
                          {net.bss_load_stations !== null ||
                          net.channel_utilization_pct !== null ? (
                            <>
                              <div className="mono-strong wifi-cell-line">
                                {net.channel_utilization_pct ?? "—"}% air
                              </div>
                              <div className="device-subline wifi-cell-line">
                                {net.bss_load_stations ?? 0} sta
                              </div>
                            </>
                          ) : (
                            <>
                              <div className="muted wifi-cell-line" style={{ fontSize: 10.5 }}>
                                —
                              </div>
                              <div className="device-subline wifi-cell-line">
                                n/a
                              </div>
                            </>
                          )}
                        </td>
                        <td className="wifi-col-spacer" />
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <div
          className={`mux-splitter ${draggingSplit ? "dragging" : ""}`}
          role="separator"
          aria-orientation="vertical"
          title="Drag to resize WIFI_NETWORK_MATRIX / AP_INSPECTOR (double-click to reset)"
          onPointerDown={onSplitterPointerDown}
          onDoubleClick={onResetSplitter}
        />

        <aside className="pane detail-pane">
          <div className="pane-header">
            <span>┌─[03B: AP_INSPECTOR]</span>
            <span className="pane-header-meta">
              {selectedNet ? selectedNet.bssid : "NONE"}
            </span>
          </div>

          {!selectedNet ? (
            <div className="empty-state">
              <div className="mono-strong amber">NO ACCESS POINT SELECTED</div>
              <p>Click a Wi-Fi curve or row on the left to inspect full 802.11 IE telemetry.</p>
            </div>
          ) : (
            <div className="detail-scroll proc-detail-scroll">
              <div className="detail-header">
                <div>
                  <div className="detail-title-row">
                    <span
                      className="wifi-swatch wifi-swatch-lg"
                      style={{ backgroundColor: colorForBssid(selectedNet.bssid) }}
                    />
                    <div className="detail-title">{selectedNet.ssid}</div>
                  </div>
                  <div className="detail-subtitle">
                    {selectedNet.bssid} · {selectedNet.vendor ?? "Unknown AP vendor"}
                    {selectedNet.is_randomized_mac ? " · [LOCAL/LAA MAC]" : ""}
                  </div>
                </div>
                <span
                  className={`trust-token ${
                    selectedNet.connected
                      ? "token-safe"
                      : selectedNet.overlap_severity !== "none"
                        ? "token-suspicious"
                        : "token-unknown"
                  }`}
                >
                  {selectedNet.connected
                    ? "[CONNECTED]"
                    : selectedNet.overlap_severity !== "none"
                      ? `[${selectedNet.overlap_severity.toUpperCase()}]`
                      : "[IN RANGE]"}
                </span>
              </div>

              <div className="section-card">
                <div className="section-title">
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiInspectSignal} underline>
                    <span>RF SIGNAL &amp; SPECTRUM</span>
                  </TuiTooltip>
                  <span className="amber mono-strong">
                    {selectedNet.rssi_dbm} dBm ({selectedNet.signal_pct}%)
                  </span>
                </div>
                <RssiSparkline
                  samples={signalHistory[selectedNet.bssid] ?? []}
                  color={colorForBssid(selectedNet.bssid)}
                  height={sparkHeight}
                />
                <div
                  className={`traffic-splitter wifi-spark-splitter ${draggingSparkH ? "dragging" : ""}`}
                  role="separator"
                  aria-orientation="horizontal"
                  title="Drag to resize signal history chart (double-click to reset)"
                  onPointerDown={handleSparkHeightDown}
                  onDoubleClick={() => setSparkHeight(74)}
                />
                <div className="kv-grid" style={{ marginTop: 8 }}>
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiInspectBandCh} underline>
                    <span className="kv-key">BAND / CHANNEL</span>
                  </TuiTooltip>
                  <span className="kv-val">
                    {bandLabel(selectedNet.band)} · Primary CH {selectedNet.channel} (Center CH{" "}
                    {selectedNet.center_channel})
                  </span>
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiInspectFreqSpan} underline>
                    <span className="kv-key">FREQUENCY SPAN</span>
                  </TuiTooltip>
                  <span className="kv-val">
                    {selectedNet.freq_start_mhz.toFixed(1)}–{selectedNet.freq_end_mhz.toFixed(1)} MHz
                    ({selectedNet.channel_width_mhz} MHz) · Primary {selectedNet.primary_freq_mhz} MHz
                  </span>
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiInspectPhyGen} underline>
                    <span className="kv-key">GENERATION / PHY</span>
                  </TuiTooltip>
                  <span className="kv-val">
                    {selectedNet.wifi_generation} ({selectedNet.phy_type}) · Max{" "}
                    {Math.round(selectedNet.max_rate_mbps)} Mbps · {selectedNet.bss_type}
                  </span>
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiInspectBeaconUptime} underline>
                    <span className="kv-key">BEACON / UPTIME</span>
                  </TuiTooltip>
                  <span className="kv-val">
                    Interval {selectedNet.beacon_interval_ms} ms · AP Uptime{" "}
                    {formatApUptime(selectedNet.ap_uptime_secs)}
                    {selectedNet.country_code ? ` · Reg ${selectedNet.country_code}` : ""}
                  </span>
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiInspectLastSeen} underline>
                    <span className="kv-key">LAST SEEN</span>
                  </TuiTooltip>
                  <span className="kv-val">
                    {(selectedNet.last_seen_secs_ago ?? 0) > 0 ? (
                      <span className="muted">
                        {selectedNet.last_seen_secs_ago}s ago (retained until &gt;60s unseen)
                      </span>
                    ) : (
                      <span className="safe">Live in latest scan</span>
                    )}
                  </span>
                </div>
              </div>

              <div className="section-card">
                <div className="section-title">
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiColSecurity} underline>
                    <span>SECURITY &amp; 802.11 CAPABILITIES</span>
                  </TuiTooltip>
                  <span className={`wifi-sec-pill ${securityToneClass(selectedNet)}`}>
                    {selectedNet.security}
                  </span>
                </div>
                <div className="kv-grid">
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiInspectAuthCipher} underline>
                    <span className="kv-key">AUTH / CIPHER</span>
                  </TuiTooltip>
                  <span className="kv-val">
                    {selectedNet.auth_suite ?? "—"} / {selectedNet.cipher_suite ?? "—"}
                  </span>
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiPmf} underline>
                    <span className="kv-key">PMF (802.11w)</span>
                  </TuiTooltip>
                  <span className="kv-val">{selectedNet.pmf_status ?? "Not advertised"}</span>
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiWps} underline>
                    <span className="kv-key">WPS</span>
                  </TuiTooltip>
                  <span className="kv-val">
                    {selectedNet.wps_enabled ? (
                      <span className="warn">ENABLED (Pin/PBC IE advertised)</span>
                    ) : (
                      <span className="safe">Disabled / Not advertised</span>
                    )}
                  </span>
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiInspectRoaming} underline>
                    <span className="kv-key">ROAMING</span>
                  </TuiTooltip>
                  <span className="kv-val">
                    {selectedNet.roaming_standards.length > 0
                      ? selectedNet.roaming_standards.join(" · ")
                      : "None advertised"}
                  </span>
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiBssLoad} underline>
                    <span className="kv-key">QBSS LOAD</span>
                  </TuiTooltip>
                  <span className="kv-val">
                    {selectedNet.bss_load_stations !== null ||
                    selectedNet.channel_utilization_pct !== null
                      ? `${selectedNet.bss_load_stations ?? 0} connected stations · ${selectedNet.channel_utilization_pct ?? 0}% airtime utilization`
                      : "Not advertised in beacon"}
                  </span>
                </div>
              </div>

              <div className="section-card">
                <div className="section-title">
                  <TuiTooltip {...FIELD_EXPLANATIONS.wifiInspectOverlapCard} underline>
                    <span>CHANNEL OVERLAP &amp; RECOMMENDATION</span>
                  </TuiTooltip>
                  <span className="muted">{bandLabel(selectedNet.band)}</span>
                </div>
                {selectedOverlaps.length === 0 ? (
                  <div className="safe" style={{ fontSize: 11.5, marginBottom: 6 }}>
                    ✓ No overlapping APs detected on {bandLabel(selectedNet.band)} for this BSS.
                  </div>
                ) : (
                  <div className="wifi-overlap-list">
                    {selectedOverlaps.map((ov, idx) => {
                      const peerBssid =
                        ov.bssid_a === selectedNet.bssid ? ov.bssid_b : ov.bssid_a;
                      const peerSsid =
                        ov.bssid_a === selectedNet.bssid ? ov.ssid_b : ov.ssid_a;
                      const peerCh =
                        ov.bssid_a === selectedNet.bssid ? ov.channel_b : ov.channel_a;
                      const peerWidth =
                        ov.bssid_a === selectedNet.bssid ? ov.width_b : ov.width_a;
                      const peerRssi =
                        ov.bssid_a === selectedNet.bssid ? ov.rssi_b : ov.rssi_a;
                      return (
                        <button
                          key={`${peerBssid}-${idx}`}
                          type="button"
                          className="wifi-overlap-item"
                          onClick={() => onSelectBssid(peerBssid)}
                        >
                          <span>
                            <span
                              className={`wifi-ov-chip ${
                                ov.overlap_type === "adjacent" ? "ov-adj" : "ov-co"
                              }`}
                            >
                              {ov.overlap_type.toUpperCase()}
                            </span>{" "}
                            <span className="mono-strong">{peerSsid}</span>{" "}
                            <span className="muted">({peerBssid})</span>
                          </span>
                          <span className="muted">
                            CH {peerCh} ({peerWidth}M) · {ov.overlap_mhz} MHz overlap ·{" "}
                            {peerRssi} dBm
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}
                {selectedRec && (
                  <div className="wifi-inspector-rec">
                    <span className="mono-strong safe">
                      ★ Recommended {bandLabel(selectedRec.band)} channel: CH{" "}
                      {selectedRec.recommended_channel} ({selectedRec.recommended_width_mhz} MHz ·
                      score {selectedRec.recommended_score}/100)
                    </span>
                    <div className="muted" style={{ fontSize: 11, marginTop: 2 }}>
                      {selectedRec.reason}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </aside>
      </main>

      {hoveredRow &&
        (() => {
          const tip = formatWifiNetworkTooltip(hoveredRow.net, allOverlaps);
          return createPortal(
            <div
              ref={rowTipRef}
              className="tui-tooltip wifi-row-tooltip"
              role="tooltip"
              style={{
                top: `${rowTipCoords.top}px`,
                left: `${rowTipCoords.left}px`,
                opacity: rowTipCoords.ready ? 1 : 0,
              }}
            >
              <div className="tui-tooltip-head">[AP // {tip.title}]</div>
              <div className="tui-tooltip-body">{tip.body}</div>
              <div className="tui-tooltip-note">&gt; {tip.note}</div>
            </div>,
            document.body
          );
        })()}
    </div>
  );
}
