import {
  type MouseEvent,
  type PointerEvent as ReactPointerEvent,
  type RefObject,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  checkProcessHash,
  getProcessHashCache,
  getThreatIntelKeyStatus,
  saveThreatIntelKeys,
} from "../api/client";
import {
  DeviceInfo,
  HashProviderResult,
  ProcessHashCheckResult,
  ProcessRating,
  ProcessSecuritySummary,
  ProcessTrafficInfo,
  ProcessTrafficSample,
  ProcessTrafficSnapshot,
  ProcTrafficFilter,
  ThreatIntelKeyStatus,
  TrafficWindow,
} from "../types/network";
import { FIELD_EXPLANATIONS } from "../utils/explanations";
import { buildIpWebUrl, classifyIpScope, ipScopeClass, ipScopeLabel } from "../utils/ipScope";
import { formatBytes, formatRate } from "./TrafficChart";
import { TuiTooltip } from "./TuiTooltip";
import { ExternalIpInfoLink } from "./ExternalIpInfoLink";
import { useUrlOpener } from "../context/UrlOpenContext";

type ProcFilterKey = "all" | "active" | "established" | "listening" | "risky";
type ProcSortKey = "traffic5m" | "live" | "name" | "sockets" | "risk";
type SocketSortKey = "proto" | "state" | "local" | "remote" | "traffic" | "lastSeen";
type SortDir = "asc" | "desc";

function ratingLabel(rating: ProcessRating): string {
  switch (rating) {
    case "verified":
      return "VERIFIED";
    case "malicious":
      return "MALICIOUS";
    case "suspicious":
      return "SUSPICIOUS";
    case "system":
      return "SYSTEM";
    default:
      return "UNVERIFIED";
  }
}

function ratingTokenClass(rating: ProcessRating): string {
  switch (rating) {
    case "verified":
      return "token-safe";
    case "malicious":
      return "token-untrusted";
    case "suspicious":
      return "token-suspicious";
    default:
      return "token-unknown";
  }
}

function signatureLabel(sec: ProcessSecuritySummary): string {
  switch (sec.signature_status) {
    case "trusted":
      return sec.signer ? `Trusted (${sec.signer})` : "Trusted Authenticode";
    case "catalog_trusted":
      return sec.signer ? `Windows Catalog (${sec.signer})` : "Windows Catalog";
    case "untrusted":
      return sec.signer ? `Untrusted (${sec.signer})` : "Untrusted Signature";
    case "unsigned":
      return "Unsigned";
    case "pending":
      return "Checking locally...";
    default:
      return "Unavailable (System/Protected)";
  }
}

function providerStatusLabel(status: HashProviderResult["status"]): string {
  switch (status) {
    case "malicious":
      return "MALICIOUS";
    case "suspicious":
      return "SUSPICIOUS";
    case "known_good":
      return "KNOWN GOOD";
    case "not_found":
      return "NOT FOUND";
    case "rate_limited":
      return "RATE LIMIT";
    case "skipped":
      return "SKIPPED";
    default:
      return "ERROR";
  }
}

function providerStatusClass(status: HashProviderResult["status"]): string {
  switch (status) {
    case "malicious":
      return "token-untrusted";
    case "suspicious":
    case "rate_limited":
    case "error":
      return "token-suspicious";
    case "known_good":
      return "token-safe";
    default:
      return "token-unknown";
  }
}

function isRiskyProcess(proc: ProcessTrafficInfo): boolean {
  const sec = proc.security;
  if (!sec) return false;
  if (sec.rating === "malicious" || sec.rating === "suspicious") return true;
  if (sec.rating === "unverified") {
    return (
      sec.suspicious_path ||
      sec.reasons.some((r) => r.severity === "warning" || r.severity === "high" || r.severity === "critical")
    );
  }
  return false;
}

const WINDOW_OPTIONS: { secs: TrafficWindow; label: string }[] = [
  { secs: 60, label: "1m" },
  { secs: 300, label: "5m" },
  { secs: 900, label: "15m" },
  { secs: 1800, label: "30m" },
  { secs: 3600, label: "1h" },
];

function windowLabel(secs: TrafficWindow): string {
  return WINDOW_OPTIONS.find((w) => w.secs === secs)?.label ?? `${secs}s`;
}

function halfWindowLabel(secs: TrafficWindow): string {
  if (secs === 60) return "-30s";
  if (secs === 300) return "-2.5m";
  if (secs === 900) return "-7.5m";
  if (secs === 1800) return "-15m";
  return "-30m";
}

function formatClock(tsMs: number): string {
  const d = new Date(tsMs);
  return d.toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatLastSeenAgo(lastSeenMs: number | null | undefined, nowMs: number | undefined): string {
  if (!lastSeenMs) return "closed";
  const refMs = nowMs ?? Date.now();
  const diffSecs = Math.max(0, Math.floor((refMs - lastSeenMs) / 1000));
  if (diffSecs < 60) return `${diffSecs}s ago`;
  const mins = Math.floor(diffSecs / 60);
  const secs = diffSecs % 60;
  if (mins < 60) return secs > 0 && mins < 5 ? `${mins}m ${secs}s ago` : `${mins}m ago`;
  return `${Math.floor(mins / 60)}h ago`;
}

function formatEndpoint(addr: string | null, port: number | null): string {
  if (!addr && port === null) return "—";
  const a = addr ?? "*";
  const p = port ?? "*";
  return a.includes(":") ? `[${a}]:${p}` : `${a}:${p}`;
}

function ColoredEndpoint({
  addr,
  port,
  selfIps,
  clickable = false,
}: {
  addr: string | null;
  port: number | null;
  selfIps: ReadonlySet<string>;
  clickable?: boolean;
}) {
  const { openUrlPrompt } = useUrlOpener();
  if (!addr && port === null) {
    return <span className="muted">—</span>;
  }
  const rawAddr = addr ?? "*";
  const hostText = rawAddr.includes(":") ? `[${rawAddr}]` : rawAddr;
  const scope = classifyIpScope(addr, selfIps);
  const title = ipScopeLabel(scope);
  const href = clickable ? buildIpWebUrl(addr, port) : null;
  const infoIcon =
    scope === "external" ? <ExternalIpInfoLink addr={addr} port={port} /> : null;
  if (href) {
    return (
      <span className="ip-endpoint-wrap">
        <a
          className="proc-col-nowrap ip-link"
          href={href}
          onClick={(e) => {
            e.preventDefault();
            e.stopPropagation();
            openUrlPrompt(
              href,
              `REMOTE ENDPOINT · ${hostText}${port !== null ? `:${port}` : ""}`
            );
          }}
          title={title ? `${title} · Open ${href}` : `Open ${href}`}
        >
          <span className={`ip-addr ${ipScopeClass(scope)}`}>{hostText}</span>
          {port !== null && <span className="ip-port">:{port}</span>}
        </a>
        {infoIcon}
      </span>
    );
  }
  return (
    <span className="ip-endpoint-wrap">
      <span className="proc-col-nowrap" title={title || undefined}>
        <span className={`ip-addr ${ipScopeClass(scope)}`}>{hostText}</span>
        {port !== null && <span className="ip-port">:{port}</span>}
      </span>
      {infoIcon}
    </span>
  );
}

function abbreviatePathMiddle(fullPath: string, maxLen = 34): string {
  if (fullPath.length <= maxLen) return fullPath;
  const lastSlash = Math.max(fullPath.lastIndexOf("\\"), fullPath.lastIndexOf("/"));
  if (lastSlash > 0) {
    const tail = fullPath.slice(lastSlash); // keeps leading "\" + exe filename
    const headBudget = maxLen - tail.length - 3;
    if (headBudget >= 6) {
      return `${fullPath.slice(0, headBudget)}...${tail}`;
    }
  }
  const keepStart = Math.max(6, Math.floor((maxLen - 3) * 0.45));
  const keepEnd = Math.max(6, maxLen - 3 - keepStart);
  return `${fullPath.slice(0, keepStart)}...${fullPath.slice(-keepEnd)}`;
}

function formatProcessTooltip(
  proc: ProcessTrafficInfo,
  windowSecs: TrafficWindow
): { title: string; body: string; note: string } {
  const winLbl = windowLabel(windowSecs);
  const secLine = proc.security
    ? `SECURITY: ${ratingLabel(proc.security.rating)} (score ${proc.security.score}/100 · ${signatureLabel(proc.security)})`
    : null;
  const parentLine = proc.parent_name
    ? `PARENT: ${proc.parent_name}${proc.parent_pid ? ` (PID ${proc.parent_pid})` : ""}`
    : null;
  const svcList = proc.services ?? [];
  const servicesLine =
    svcList.length > 0
      ? `SERVICES (${svcList.length}): ${svcList
          .slice(0, 6)
          .map((s) => s.name)
          .join(", ")}${svcList.length > 6 ? ` (+${svcList.length - 6} more)` : ""}`
      : null;
  const body = [
    `STATUS: ${proc.alive ? "RUNNING" : "EXITED"}`,
    secLine,
    parentLine,
    servicesLine,
    `PATH: ${proc.exe_path ?? "System / protected image"}`,
    `5M TOTAL: ${formatBytes(proc.total_5m_bytes)} (IN ${formatBytes(proc.total_5m_rx_bytes)} / OUT ${formatBytes(proc.total_5m_tx_bytes)})`,
    `LIVE: IN ${formatRate(proc.current_rx_bps)} · OUT ${formatRate(proc.current_tx_bps)}`,
    `PEAK (${winLbl}): IN ${formatRate(proc.peak_rx_bps)} · OUT ${formatRate(proc.peak_tx_bps)}`,
    `SOCKETS: TCP ${proc.tcp_count} (EST ${proc.established_count}, LSN ${proc.listen_count}) · UDP ${proc.udp_count}`,
  ]
    .filter((line): line is string => Boolean(line))
    .join("\n");

  const remotes: string[] = [];
  const seen = new Set<string>();
  for (const c of proc.connections) {
    if (c.remote_addr) {
      const ep = c.remote_hostname
        ? `${c.remote_hostname}${c.remote_port !== null ? `:${c.remote_port}` : ""}`
        : formatEndpoint(c.remote_addr, c.remote_port);
      if (!seen.has(ep)) {
        seen.add(ep);
        remotes.push(ep);
      }
    }
  }

  let note = "No active sockets";
  if (remotes.length > 0) {
    const shown = remotes.slice(0, 3).join(", ");
    note =
      remotes.length > 3
        ? `Remotes: ${shown} (+${remotes.length - 3} more)`
        : `Remotes: ${shown}`;
  } else if (proc.listen_count > 0 || proc.udp_count > 0) {
    const locals: string[] = [];
    const seenLocal = new Set<string>();
    for (const c of proc.connections) {
      const ep = `${c.protocol}:${c.local_port}`;
      if (!seenLocal.has(ep)) {
        seenLocal.add(ep);
        locals.push(ep);
      }
    }
    const shown = locals.slice(0, 3).join(", ");
    note =
      locals.length > 3
        ? `Listening/bound: ${shown} (+${locals.length - 3} more)`
        : `Listening/bound: ${shown}`;
  }

  return {
    title: `${proc.name} (PID ${proc.pid})`,
    body,
    note,
  };
}

interface ChartPoint {
  x: number;
  yRx: number;
  yTx: number;
  sample: ProcessTrafficSample;
}

function buildChartGeometry(
  samples: ProcessTrafficSample[],
  windowSecs: TrafficWindow,
  vbW: number,
  vbH: number,
  padL: number,
  padR: number,
  padT: number,
  padB: number,
  minScale: number,
  snapshotNowMs?: number
) {
  const plotW = vbW - padL - padR;
  const plotH = vbH - padT - padB;
  let rawMax = minScale;
  for (const s of samples) {
    if (s.rx_bps > rawMax) rawMax = s.rx_bps;
    if (s.tx_bps > rawMax) rawMax = s.tx_bps;
  }
  const maxY = Math.ceil(rawMax * 1.15);
  const nowMs =
    snapshotNowMs ??
    (samples.length > 0 ? samples[samples.length - 1].ts_ms : Date.now());
  const minMs = nowMs - windowSecs * 1000;
  const spanMs = Math.max(1000, nowMs - minMs);

  const pts: ChartPoint[] = samples.map((s) => {
    const ratioX = (s.ts_ms - minMs) / spanMs;
    const x = padL + ratioX * plotW;
    const yRx = padT + plotH - (s.rx_bps / maxY) * plotH;
    const yTx = padT + plotH - (s.tx_bps / maxY) * plotH;
    return { x, yRx, yTx, sample: s };
  });

  const rxLine = pts
    .map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.yRx.toFixed(1)}`)
    .join(" ");
  const txLine = pts
    .map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.yTx.toFixed(1)}`)
    .join(" ");

  const baseY = (padT + plotH).toFixed(1);
  const rxArea =
    pts.length >= 2
      ? `${rxLine} L${pts[pts.length - 1].x.toFixed(1)},${baseY} L${pts[0].x.toFixed(1)},${baseY} Z`
      : "";
  const txArea =
    pts.length >= 2
      ? `${txLine} L${pts[pts.length - 1].x.toFixed(1)},${baseY} L${pts[0].x.toFixed(1)},${baseY} Z`
      : "";

  return { maxY, plotW, plotH, pts, rxLine, txLine, rxArea, txArea };
}

function ProcessSparkline({
  proc,
  windowSecs,
  snapshotNowMs,
}: {
  proc: ProcessTrafficInfo;
  windowSecs: TrafficWindow;
  snapshotNowMs?: number;
}) {
  const clipId = useId();
  const vbW = 156;
  const vbH = 28;
  const geom = useMemo(
    () =>
      buildChartGeometry(
        proc.samples,
        windowSecs,
        vbW,
        vbH,
        2,
        2,
        3,
        3,
        1024,
        snapshotNowMs
      ),
    [proc.samples, windowSecs, snapshotNowMs]
  );

  const winLabel = windowLabel(windowSecs);

  return (
    <TuiTooltip
      title={`${proc.name} (${winLabel} HISTORY)`}
      body={`Window IN: ${formatBytes(proc.window_rx_bytes)} (peak ${formatRate(proc.peak_rx_bps)}) · OUT: ${formatBytes(proc.window_tx_bytes)} (peak ${formatRate(proc.peak_tx_bps)})`}
      note={`5m total: ${formatBytes(proc.total_5m_bytes)} · Chart max: ${formatRate(geom.maxY)}`}
    >
      <div className="proc-sparkline-box">
        <svg
          className="proc-sparkline-svg"
          viewBox={`0 0 ${vbW} ${vbH}`}
          preserveAspectRatio="none"
        >
          <defs>
            <clipPath id={clipId}>
              <rect x="2" y="3" width={vbW - 4} height={vbH - 6} />
            </clipPath>
          </defs>
          <line
            x1="2"
            y1={vbH - 3}
            x2={vbW - 2}
            y2={vbH - 3}
            stroke="var(--chart-grid)"
            strokeWidth="1"
          />
          <line
            x1="2"
            y1={vbH / 2}
            x2={vbW - 2}
            y2={vbH / 2}
            stroke="var(--chart-grid-sub)"
            strokeWidth="1"
            strokeDasharray="2 2"
          />
          <g clipPath={`url(#${clipId})`}>
            {geom.rxArea && (
              <path d={geom.rxArea} fill="var(--chart-rx-area)" />
            )}
            {geom.txArea && (
              <path d={geom.txArea} fill="var(--chart-tx-area)" />
            )}
            {geom.rxLine && (
              <path
                d={geom.rxLine}
                fill="none"
                stroke="var(--safe)"
                strokeWidth="1.4"
                vectorEffect="non-scaling-stroke"
              />
            )}
            {geom.txLine && (
              <path
                d={geom.txLine}
                fill="none"
                stroke="var(--accent)"
                strokeWidth="1.4"
                vectorEffect="non-scaling-stroke"
              />
            )}
            {geom.pts.length === 1 && (
              <g>
                <circle cx={geom.pts[0].x} cy={geom.pts[0].yRx} r="2" fill="var(--safe)" />
                <circle cx={geom.pts[0].x} cy={geom.pts[0].yTx} r="2" fill="var(--accent)" />
              </g>
            )}
          </g>
        </svg>
      </div>
    </TuiTooltip>
  );
}

function ProcessDetailChart({
  proc,
  windowSecs,
  snapshotNowMs,
}: {
  proc: ProcessTrafficInfo;
  windowSecs: TrafficWindow;
  snapshotNowMs?: number;
}) {
  const clipId = useId();
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const vbW = 540;
  const vbH = 118;
  const padL = 62;
  const padR = 10;
  const padT = 8;
  const padB = 18;

  const geom = useMemo(
    () =>
      buildChartGeometry(
        proc.samples,
        windowSecs,
        vbW,
        vbH,
        padL,
        padR,
        padT,
        padB,
        1024,
        snapshotNowMs
      ),
    [proc.samples, windowSecs, snapshotNowMs]
  );

  const handleMouseMove = (e: MouseEvent<SVGSVGElement>) => {
    if (geom.pts.length === 0) {
      setHoverIdx(null);
      return;
    }
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = ((e.clientX - rect.left) / rect.width) * vbW;
    let bestIdx = -1;
    let bestDist = Infinity;
    for (let i = 0; i < geom.pts.length; i++) {
      const px = geom.pts[i].x;
      if (px < padL - 1 || px > vbW - padR + 1) continue;
      const d = Math.abs(px - relX);
      if (d < bestDist) {
        bestDist = d;
        bestIdx = i;
      }
    }
    setHoverIdx(bestIdx >= 0 ? bestIdx : null);
  };

  const hovered = hoverIdx !== null ? geom.pts[hoverIdx] ?? null : null;

  return (
    <div className="proc-detail-chart-wrap">
      <svg
        className="traffic-svg"
        viewBox={`0 0 ${vbW} ${vbH}`}
        preserveAspectRatio="none"
        onMouseMove={handleMouseMove}
        onMouseLeave={() => setHoverIdx(null)}
      >
        <defs>
          <clipPath id={clipId}>
            <rect x={padL} y={padT} width={geom.plotW} height={geom.plotH} />
          </clipPath>
        </defs>
        {[0, 0.5, 1].map((frac) => {
          const y = padT + geom.plotH * (1 - frac);
          const val = Math.round(geom.maxY * frac);
          return (
            <g key={frac}>
              <line
                x1={padL}
                y1={y}
                x2={vbW - padR}
                y2={y}
                stroke="var(--chart-grid)"
                strokeWidth="1"
                strokeDasharray={frac === 0 ? undefined : "3 3"}
              />
              <text
                x={padL - 5}
                y={y + 3}
                textAnchor="end"
                fill="var(--chart-label)"
                fontSize="9"
                fontFamily="Cascadia Mono, Consolas, monospace"
              >
                {formatRate(val)}
              </text>
            </g>
          );
        })}

        <g clipPath={`url(#${clipId})`}>
          {geom.rxArea && (
            <path d={geom.rxArea} fill="var(--chart-rx-area)" />
          )}
          {geom.txArea && (
            <path d={geom.txArea} fill="var(--chart-tx-area)" />
          )}
          {geom.rxLine && (
            <path
              d={geom.rxLine}
              fill="none"
              stroke="var(--safe)"
              strokeWidth="1.6"
              vectorEffect="non-scaling-stroke"
            />
          )}
          {geom.txLine && (
            <path
              d={geom.txLine}
              fill="none"
              stroke="var(--accent)"
              strokeWidth="1.6"
              vectorEffect="non-scaling-stroke"
            />
          )}
          {geom.pts.length === 1 && (
            <g>
              <circle cx={geom.pts[0].x} cy={geom.pts[0].yRx} r="2.8" fill="var(--safe)" />
              <circle cx={geom.pts[0].x} cy={geom.pts[0].yTx} r="2.8" fill="var(--accent)" />
            </g>
          )}
          {hovered && (
            <g>
              <line
                x1={hovered.x}
                y1={padT}
                x2={hovered.x}
                y2={padT + geom.plotH}
                stroke="var(--chart-crosshair)"
                strokeWidth="1"
                strokeDasharray="2 2"
              />
              <circle cx={hovered.x} cy={hovered.yRx} r="3" fill="var(--safe)" />
              <circle cx={hovered.x} cy={hovered.yTx} r="3" fill="var(--accent)" />
            </g>
          )}
        </g>

        <text
          x={padL}
          y={vbH - 4}
          textAnchor="start"
          fill="var(--chart-label)"
          fontSize="9"
          fontFamily="Cascadia Mono, Consolas, monospace"
        >
          -{windowLabel(windowSecs)}
        </text>
        <text
          x={padL + geom.plotW / 2}
          y={vbH - 4}
          textAnchor="middle"
          fill="var(--chart-label)"
          fontSize="9"
          fontFamily="Cascadia Mono, Consolas, monospace"
        >
          {halfWindowLabel(windowSecs)}
        </text>
        <text
          x={vbW - padR}
          y={vbH - 4}
          textAnchor="end"
          fill="var(--accent)"
          fontSize="9"
          fontFamily="Cascadia Mono, Consolas, monospace"
        >
          NOW ({proc.samples.length} pts)
        </text>
      </svg>

      {hovered && (
        <div className="traffic-hover-readout">
          <span className="muted">{formatClock(hovered.sample.ts_ms)}</span>
          <span className="traffic-in">IN {formatRate(hovered.sample.rx_bps)}</span>
          <span className="traffic-out">OUT {formatRate(hovered.sample.tx_bps)}</span>
        </div>
      )}
    </div>
  );
}

interface ProcessTrafficViewProps {
  mainRef: RefObject<HTMLElement | null>;
  snapshot: ProcessTrafficSnapshot | null;
  error: string | null;
  windowSecs: TrafficWindow;
  onWindowChange: (win: TrafficWindow) => void;
  trafficFilter: ProcTrafficFilter;
  onTrafficFilterChange: (mode: ProcTrafficFilter) => void;
  onRefresh: () => void;
  devices: DeviceInfo[];
  selfIps: ReadonlySet<string>;
  inspectorWidth: number;
  draggingSplit: boolean;
  onSplitterPointerDown: (e: ReactPointerEvent<HTMLDivElement>) => void;
  onResetSplitter: () => void;
}

export function ProcessTrafficView({
  mainRef,
  snapshot,
  error,
  windowSecs,
  onWindowChange,
  trafficFilter,
  onTrafficFilterChange,
  onRefresh,
  devices,
  selfIps,
  inspectorWidth,
  draggingSplit,
  onSplitterPointerDown,
  onResetSplitter,
}: ProcessTrafficViewProps) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<ProcFilterKey>("all");
  const [sortBy, setSortBy] = useState<ProcSortKey>("traffic5m");
  const [sortDir, setSortDir] = useState<SortDir>("desc");
  const [socketSearch, setSocketSearch] = useState("");
  const [socketSortBy, setSocketSortBy] = useState<SocketSortKey>("lastSeen");
  const [socketSortDir, setSocketSortDir] = useState<SortDir>("desc");
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  const [hashCacheByPid, setHashCacheByPid] = useState<
    Record<number, ProcessHashCheckResult | null>
  >({});
  const [hashCheckLoading, setHashCheckLoading] = useState(false);
  const [hashCheckError, setHashCheckError] = useState<string | null>(null);
  const [copiedSha256, setCopiedSha256] = useState(false);
  const [showKeyConfig, setShowKeyConfig] = useState(false);
  const [keyStatus, setKeyStatus] = useState<ThreatIntelKeyStatus | null>(null);
  const [vtKeyInput, setVtKeyInput] = useState("");
  const [mbKeyInput, setMbKeyInput] = useState("");
  const [keySaveMsg, setKeySaveMsg] = useState<string | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const rowRefs = useRef<Map<number, HTMLTableRowElement>>(new Map());
  const { openUrlPrompt } = useUrlOpener();

  const lanByIp = useMemo(() => {
    const map = new Map<string, DeviceInfo>();
    for (const d of devices) {
      map.set(d.ip, d);
    }
    return map;
  }, [devices]);

  const handleSortClick = (key: ProcSortKey) => {
    if (key === sortBy) {
      setSortDir((prev) => (prev === "desc" ? "asc" : "desc"));
    } else {
      setSortBy(key);
      setSortDir(key === "name" ? "asc" : "desc");
    }
  };

  const sortArrow = (key: ProcSortKey) =>
    sortBy === key ? (sortDir === "desc" ? " ▼" : " ▲") : "";

  const handleSocketSortClick = (key: SocketSortKey) => {
    if (key === socketSortBy) {
      setSocketSortDir((prev) => (prev === "desc" ? "asc" : "desc"));
    } else {
      setSocketSortBy(key);
      setSocketSortDir(
        key === "traffic" || key === "lastSeen" ? "desc" : "asc"
      );
    }
  };

  const socketSortArrow = (key: SocketSortKey) =>
    socketSortBy === key ? (socketSortDir === "desc" ? " ▼" : " ▲") : "";

  const allProcs = snapshot?.processes ?? [];

  const filteredProcs = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = allProcs.filter((p) => {
      if (
        filter === "active" &&
        p.total_5m_bytes === 0 &&
        p.current_rx_bps === 0 &&
        p.current_tx_bps === 0
      ) {
        return false;
      }
      if (filter === "established" && p.established_count === 0) return false;
      if (filter === "listening" && p.listen_count === 0) return false;
      if (filter === "risky" && !isRiskyProcess(p)) return false;

      if (!q) return true;
      const hay = [
        String(p.pid),
        p.name,
        p.exe_path ?? "",
        p.parent_name ?? "",
        p.security?.rating ?? "",
        p.security?.signer ?? "",
        p.security?.signature_status ?? "",
        ...(p.services ?? []).map((s) => `${s.name} ${s.display_name}`),
        ...p.connections.map(
          (c) =>
            `${c.protocol} ${c.local_addr}:${c.local_port} ${c.remote_addr ?? ""}:${c.remote_port ?? ""} ${c.remote_hostname ?? ""} ${c.state}`
        ),
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });

    const dir = sortDir === "asc" ? 1 : -1;
    list.sort((a, b) => {
      if (sortBy === "risk") {
        const ra = a.security?.score ?? 0;
        const rb = b.security?.score ?? 0;
        return (
          (ra - rb) * dir ||
          b.total_5m_bytes - a.total_5m_bytes ||
          a.pid - b.pid
        );
      }
      if (sortBy === "live") {
        const la = a.current_rx_bps + a.current_tx_bps;
        const lb = b.current_rx_bps + b.current_tx_bps;
        return (la - lb) * dir || b.total_5m_bytes - a.total_5m_bytes || a.pid - b.pid;
      }
      if (sortBy === "name") {
        return (
          a.name.toLowerCase().localeCompare(b.name.toLowerCase()) * dir ||
          a.pid - b.pid
        );
      }
      if (sortBy === "sockets") {
        const sa = a.tcp_count + a.udp_count;
        const sb = b.tcp_count + b.udp_count;
        return (sa - sb) * dir || b.total_5m_bytes - a.total_5m_bytes || a.pid - b.pid;
      }
      // Default: "traffic5m" (5-minute total network traffic descending -> top consumers on top)
      return (
        (a.total_5m_bytes - b.total_5m_bytes) * dir ||
        (a.current_rx_bps + a.current_tx_bps - (b.current_rx_bps + b.current_tx_bps)) * dir ||
        (a.established_count - b.established_count) * dir ||
        a.name.toLowerCase().localeCompare(b.name.toLowerCase()) ||
        a.pid - b.pid
      );
    });
    return list;
  }, [allProcs, filter, search, sortBy, sortDir]);

  const selectedProc = useMemo(() => {
    if (selectedPid !== null) {
      const exact =
        filteredProcs.find((p) => p.pid === selectedPid) ??
        allProcs.find((p) => p.pid === selectedPid);
      if (exact) return exact;
    }
    return filteredProcs[0] ?? null;
  }, [filteredProcs, allProcs, selectedPid]);

  useEffect(() => {
    if (selectedPid === null && filteredProcs.length > 0) {
      setSelectedPid(filteredProcs[0].pid);
    }
  }, [filteredProcs, selectedPid]);

  useEffect(() => {
    getThreatIntelKeyStatus()
      .then((s) => setKeyStatus(s))
      .catch(() => {});
  }, []);

  const selectedPidVal = selectedProc?.pid ?? null;

  useEffect(() => {
    setHashCheckError(null);
    setCopiedSha256(false);
    if (selectedPidVal === null) return;
    let cancelled = false;
    getProcessHashCache(selectedPidVal)
      .then((cached) => {
        if (!cancelled) {
          setHashCacheByPid((prev) => ({ ...prev, [selectedPidVal]: cached }));
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [selectedPidVal]);

  const handleCheckHashOnline = async (forceRefresh = false) => {
    if (!selectedProc) return;
    const pid = selectedProc.pid;
    setHashCheckLoading(true);
    setHashCheckError(null);
    try {
      const res = await checkProcessHash(pid, forceRefresh);
      setHashCacheByPid((prev) => ({ ...prev, [pid]: res }));
    } catch (err) {
      setHashCheckError(err instanceof Error ? err.message : String(err));
    } finally {
      setHashCheckLoading(false);
    }
  };

  const handleCopySha256 = async (sha: string) => {
    try {
      await navigator.clipboard.writeText(sha);
      setCopiedSha256(true);
      window.setTimeout(() => setCopiedSha256(false), 1800);
    } catch {
      setHashCheckError("Clipboard copy failed");
    }
  };

  const handleSaveKeys = async (clear = false) => {
    setKeySaveMsg(null);
    try {
      const payload = clear
        ? { virustotal_api_key: "", malwarebazaar_auth_key: "" }
        : {
            virustotal_api_key: vtKeyInput.trim() ? vtKeyInput.trim() : null,
            malwarebazaar_auth_key: mbKeyInput.trim() ? mbKeyInput.trim() : null,
          };
      const status = await saveThreatIntelKeys(payload);
      setKeyStatus(status);
      setVtKeyInput("");
      setMbKeyInput("");
      setKeySaveMsg(clear ? "Keys cleared from local storage." : "Keys saved locally.");
    } catch (err) {
      setKeySaveMsg(err instanceof Error ? err.message : String(err));
    }
  };

  useEffect(() => {
    const procFilterByKey: Record<string, ProcFilterKey> = {
      "1": "all",
      "2": "active",
      "3": "established",
      "4": "listening",
      "5": "risky",
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const isEditing =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target instanceof HTMLSelectElement ||
        Boolean(target?.isContentEditable);

      if (e.key === "Escape") {
        if (isEditing && target) {
          target.blur();
        } else if (search) {
          setSearch("");
        }
        return;
      }

      if (isEditing || e.ctrlKey || e.metaKey || e.altKey) return;

      if (e.key === "/") {
        e.preventDefault();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
        return;
      }

      if (procFilterByKey[e.key]) {
        e.preventDefault();
        setFilter(procFilterByKey[e.key]);
        return;
      }

      if (e.key.toLowerCase() === "l") {
        e.preventDefault();
        const nextMode: ProcTrafficFilter =
          trafficFilter === "none"
            ? "localhost"
            : trafficFilter === "localhost"
              ? "intranet"
              : "none";
        onTrafficFilterChange(nextMode);
        return;
      }

      if (e.key.toLowerCase() === "r") {
        e.preventDefault();
        onRefresh();
        return;
      }

      if (
        (e.key === "j" || e.key === "J" || e.key === "ArrowDown") &&
        filteredProcs.length > 0
      ) {
        e.preventDefault();
        const curPid = selectedProc?.pid ?? selectedPid;
        const idx = filteredProcs.findIndex((p) => p.pid === curPid);
        const nextIdx = idx < 0 ? 0 : Math.min(idx + 1, filteredProcs.length - 1);
        const nextPid = filteredProcs[nextIdx].pid;
        setSelectedPid(nextPid);
        rowRefs.current.get(nextPid)?.scrollIntoView({ block: "nearest" });
        return;
      }

      if (
        (e.key === "k" || e.key === "K" || e.key === "ArrowUp") &&
        filteredProcs.length > 0
      ) {
        e.preventDefault();
        const curPid = selectedProc?.pid ?? selectedPid;
        const idx = filteredProcs.findIndex((p) => p.pid === curPid);
        const prevIdx = idx <= 0 ? 0 : idx - 1;
        const prevPid = filteredProcs[prevIdx].pid;
        setSelectedPid(prevPid);
        rowRefs.current.get(prevPid)?.scrollIntoView({ block: "nearest" });
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [filteredProcs, selectedProc, selectedPid, search, trafficFilter, onTrafficFilterChange, onRefresh]);

  const is404 = Boolean(error && /404/.test(error));

  return (
    <main
      ref={mainRef}
      className="mux-grid proc-mux-grid"
      style={{ "--proc-inspector-width": `${inspectorWidth}px` } as React.CSSProperties}
    >
      <section className="pane matrix-pane">
        <div className="pane-header proc-pane-header">
          <div className="pane-header-left">
            <span>┌─[04: LOCAL_PROCESS_MATRIX]</span>
            <span className="pane-header-meta">
              [{filteredProcs.length}/{allProcs.length} PROCS]
            </span>
            {snapshot && (
              <span className="proc-totals-inline">
                <span className="traffic-in">IN {formatRate(snapshot.total_rx_bps)}</span>
                <span className="traffic-out">OUT {formatRate(snapshot.total_tx_bps)}</span>
                <span className="muted">
                  (5m Σ {formatBytes(snapshot.total_5m_rx_bytes + snapshot.total_5m_tx_bytes)})
                </span>
              </span>
            )}
          </div>

          <div className="traffic-controls">
            <TuiTooltip {...FIELD_EXPLANATIONS.procEtwStatus}>
              <span
                className={
                  snapshot?.etw_active ? "proc-etw-badge proc-etw-live" : "proc-etw-badge proc-etw-warn"
                }
              >
                {snapshot?.etw_active ? "[ETW:LIVE]" : "[ETW:SOCKETS_ONLY]"}
              </span>
            </TuiTooltip>

            <div className="traffic-win-group">
              {WINDOW_OPTIONS.map((opt) => (
                <button
                  key={opt.secs}
                  type="button"
                  className={`traffic-win-btn ${windowSecs === opt.secs ? "active" : ""}`}
                  onClick={() => onWindowChange(opt.secs)}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="matrix-grep-bar proc-filter-bar">
          <div className="proc-grep-box">
            <span className="grep-prefix">&gt;</span>
            <input
              ref={searchInputRef}
              className="grep-input"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="grep pid, exe, svc, ip, :port..."
            />
            {search && (
              <button
                className="btn btn-sm"
                type="button"
                onClick={() => setSearch("")}
              >
                [CLR]
              </button>
            )}
          </div>

          <div className="proc-filter-controls">
            <TuiTooltip {...FIELD_EXPLANATIONS.procExcludeLocal}>
              <div className="traffic-win-group" role="group" aria-label="Traffic scope filter">
                {(
                  [
                    ["none", "ALL_IP", "Filter nothing (show all traffic)"],
                    ["localhost", "NO_LOC", "Filter localhost (loopback & local NIC IPs)"],
                    ["intranet", "NO_LAN", "Filter all intranet & localhost (external internet only)"],
                  ] as [ProcTrafficFilter, string, string][]
                ).map(([mode, label, title]) => (
                  <button
                    key={mode}
                    type="button"
                    title={title}
                    className={`traffic-win-btn ${trafficFilter === mode ? "active" : ""}`}
                    onClick={() => onTrafficFilterChange(mode)}
                    aria-pressed={trafficFilter === mode}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </TuiTooltip>

            <div className="traffic-win-group">
              {(
                [
                  ["all", "ALL", FIELD_EXPLANATIONS.procFilterAll],
                  ["active", "IO>0", FIELD_EXPLANATIONS.procFilterActive],
                  ["established", "ESTAB", FIELD_EXPLANATIONS.procFilterEstab],
                  ["listening", "LISTEN", FIELD_EXPLANATIONS.procFilterListen],
                  ["risky", "RISKY", FIELD_EXPLANATIONS.procFilterRisky],
                ] as [ProcFilterKey, string, typeof FIELD_EXPLANATIONS.procFilterAll][]
              ).map(([f, label, tip]) => (
                <TuiTooltip key={f} {...tip}>
                  <button
                    type="button"
                    className={`traffic-win-btn ${filter === f ? "active" : ""}`}
                    onClick={() => setFilter(f)}
                  >
                    {label}
                  </button>
                </TuiTooltip>
              ))}
            </div>
          </div>
        </div>

        {error && (
          <div className="proc-status-banner proc-status-warn">
            {is404
              ? '[!] BACKEND OUTDATED (/api/processes/traffic 404) — stop (Ctrl+C) and restart "npm run web" to load the process traffic collector.'
              : `[!] PROCESS POLL ERROR — ${error}`}
          </div>
        )}

        {!error && snapshot && !snapshot.etw_active && snapshot.etw_status && (
          <div className="proc-status-banner proc-status-warn">
            [!] {snapshot.etw_status}
          </div>
        )}

        {filteredProcs.length === 0 ? (
          <div className="empty-state">
            <div className="mono-strong amber">NO MATCHING NETWORK PROCESSES</div>
            <p>
              {allProcs.length === 0
                ? "Collecting 1-second Win32 ETW & socket samples..."
                : "Adjust your grep filter or socket state filter above."}
            </p>
          </div>
        ) : (
          <div className="table-scroll">
            <table className="device-table proc-table">
              <colgroup>
                <col className="proc-col-cursor" />
                <col className="proc-col-process" />
                <col className="proc-col-5m" />
                <col className="proc-col-live" />
                <col className="proc-col-history" />
                <col className="proc-col-sockets" />
              </colgroup>
              <thead>
                <tr>
                  <th className="cursor-cell" aria-label="Cursor" />
                  <th>
                    <div className="proc-th-split">
                      <TuiTooltip {...FIELD_EXPLANATIONS.procColProcess}>
                        <button
                          type="button"
                          className={`th-sort-btn ${sortBy === "name" ? "active" : ""}`}
                          onClick={() => handleSortClick("name")}
                        >
                          PROCESS / PID{sortArrow("name")}
                        </button>
                      </TuiTooltip>
                      <TuiTooltip {...FIELD_EXPLANATIONS.procColRisk}>
                        <button
                          type="button"
                          className={`th-sort-btn ${sortBy === "risk" ? "active" : ""}`}
                          onClick={() => handleSortClick("risk")}
                        >
                          RISK{sortArrow("risk")}
                        </button>
                      </TuiTooltip>
                    </div>
                  </th>
                  <th className="text-right">
                    <TuiTooltip {...FIELD_EXPLANATIONS.procCol5m}>
                      <button
                        type="button"
                        className={`th-sort-btn ${sortBy === "traffic5m" ? "active" : ""}`}
                        onClick={() => handleSortClick("traffic5m")}
                      >
                        5M TRAFFIC{sortArrow("traffic5m")}
                      </button>
                    </TuiTooltip>
                  </th>
                  <th className="text-right">
                    <TuiTooltip {...FIELD_EXPLANATIONS.procColLive}>
                      <button
                        type="button"
                        className={`th-sort-btn ${sortBy === "live" ? "active" : ""}`}
                        onClick={() => handleSortClick("live")}
                      >
                        LIVE (IN / OUT){sortArrow("live")}
                      </button>
                    </TuiTooltip>
                  </th>
                  <th>
                    <TuiTooltip {...FIELD_EXPLANATIONS.procColHistory}>
                      <span>HISTORY ({windowLabel(windowSecs)})</span>
                    </TuiTooltip>
                  </th>
                  <th>
                    <TuiTooltip {...FIELD_EXPLANATIONS.procColSockets}>
                      <button
                        type="button"
                        className={`th-sort-btn ${sortBy === "sockets" ? "active" : ""}`}
                        onClick={() => handleSortClick("sockets")}
                      >
                        SOCKETS{sortArrow("sockets")}
                      </button>
                    </TuiTooltip>
                  </th>
                </tr>
              </thead>
              <tbody>
                {filteredProcs.map((proc) => {
                  const selected = selectedProc?.pid === proc.pid;
                  const tip = formatProcessTooltip(proc, windowSecs);
                  const shortPath = proc.exe_path
                    ? abbreviatePathMiddle(proc.exe_path, 34)
                    : "System / protected image";
                  const otherTcp = Math.max(
                    0,
                    proc.tcp_count - proc.established_count - proc.listen_count,
                  );
                  return (
                    <tr
                      key={proc.pid}
                      ref={(el) => {
                        if (el) rowRefs.current.set(proc.pid, el);
                        else rowRefs.current.delete(proc.pid);
                      }}
                      className={`device-row ${selected ? "selected" : ""}`}
                      onClick={() => setSelectedPid(proc.pid)}
                    >
                      <td className="cursor-cell">{selected ? ">" : ""}</td>
                      <td>
                        <TuiTooltip
                          block
                          title={tip.title}
                          body={tip.body}
                          note={tip.note}
                        >
                          <div className="proc-cell-inner">
                            <div className="proc-name-row">
                              <span className="device-title proc-title-truncate">
                                {proc.name}
                              </span>
                              <span className="tag">PID:{proc.pid}</span>
                              {proc.services && proc.services.length > 0 && (
                                <span
                                  className="tag tag-accent"
                                  title={proc.services
                                    .map((s) => `${s.name} (${s.display_name})`)
                                    .join("\n")}
                                >
                                  SVC:{proc.services.length}
                                </span>
                              )}
                              {proc.security && (
                                <span
                                  className={`proc-sec-pill ${ratingTokenClass(proc.security.rating)}`}
                                >
                                  {proc.security.signature_status === "unsigned" &&
                                  proc.security.rating === "unverified"
                                    ? "UNSIGNED"
                                    : ratingLabel(proc.security.rating)}
                                  {proc.security.score > 0 ? `:${proc.security.score}` : ""}
                                </span>
                              )}
                              {!proc.alive && <span className="tag tag-warn">EXITED</span>}
                            </div>
                            <div className="device-subline proc-path-line">
                              {shortPath}
                            </div>
                          </div>
                        </TuiTooltip>
                      </td>
                      <td className="text-right proc-5m-cell">
                        <div className="mono-strong amber proc-5m-total">
                          {formatBytes(proc.total_5m_bytes)}
                        </div>
                        <div className="device-subline proc-5m-subline">
                          <span className="traffic-in">▼{formatBytes(proc.total_5m_rx_bytes)}</span>{" "}
                          <span className="traffic-out">▲{formatBytes(proc.total_5m_tx_bytes)}</span>
                        </div>
                      </td>
                      <td className="text-right">
                        <div className="traffic-in">{formatRate(proc.current_rx_bps)}</div>
                        <div className="traffic-out">{formatRate(proc.current_tx_bps)}</div>
                      </td>
                      <td>
                        <ProcessSparkline
                          proc={proc}
                          windowSecs={windowSecs}
                          snapshotNowMs={snapshot?.now_ms}
                        />
                      </td>
                      <td className="proc-sock-cell">
                        <div className="proc-sock-stack">
                          <div className="proc-sock-line">
                            {proc.established_count > 0 || proc.listen_count > 0 ? (
                              <>
                                {proc.established_count > 0 && (
                                  <span className="proc-sock-chip proc-chip-est">
                                    EST:{proc.established_count}
                                  </span>
                                )}
                                {proc.listen_count > 0 && (
                                  <span className="proc-sock-chip proc-chip-listen">
                                    LSN:{proc.listen_count}
                                  </span>
                                )}
                              </>
                            ) : (
                              <span
                                className={`proc-sock-chip ${proc.tcp_count > 0 ? "" : "proc-chip-muted"}`}
                              >
                                TCP:{proc.tcp_count}
                              </span>
                            )}
                          </div>
                          <div className="proc-sock-line">
                            <span
                              className={`proc-sock-chip ${proc.udp_count > 0 ? "" : "proc-chip-muted"}`}
                            >
                              UDP:{proc.udp_count}
                            </span>
                            {(proc.established_count > 0 || proc.listen_count > 0) &&
                              otherTcp > 0 && (
                                <span className="proc-sock-chip proc-chip-muted">
                                  OTH:{otherTcp}
                                </span>
                              )}
                          </div>
                        </div>
                      </td>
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
        title="Drag to resize LOCAL_PROCESS_MATRIX / PROC_INSPECTOR (double-click to reset)"
        onPointerDown={onSplitterPointerDown}
        onDoubleClick={onResetSplitter}
      />

      <aside className="pane detail-pane">
        <div className="pane-header">
          <span>┌─[05: PROC_INSPECTOR]</span>
          <span className="pane-header-meta">
            {selectedProc ? `PID:${selectedProc.pid}` : "NONE"}
          </span>
        </div>

        {!selectedProc ? (
          <div className="empty-state">
            <div className="mono-strong amber">NO PROCESS SELECTED</div>
            <p>Click a local process row on the left to inspect its traffic history and sockets.</p>
          </div>
        ) : (
          <div className="detail-scroll proc-detail-scroll">
            <div className="detail-header">
              <div>
                <div className="detail-title">{selectedProc.name}</div>
                <div className="detail-subtitle">
                  PID {selectedProc.pid} · {selectedProc.exe_path ?? "Protected / system process"}
                </div>
              </div>
              <span
                className={`trust-token ${
                  selectedProc.alive ? "token-safe" : "token-suspicious"
                }`}
              >
                {selectedProc.alive ? "[RUNNING]" : "[EXITED]"}
              </span>
            </div>

            <div className="section-card">
              <div className="section-title">
                <span>TRAFFIC HISTORY ({windowLabel(windowSecs)})</span>
                <span className="muted">
                  PK ▼{formatRate(selectedProc.peak_rx_bps)} · ▲{formatRate(selectedProc.peak_tx_bps)}
                </span>
              </div>
              <ProcessDetailChart
                proc={selectedProc}
                windowSecs={windowSecs}
                snapshotNowMs={snapshot?.now_ms}
              />
              <div className="kv-grid" style={{ marginTop: 8 }}>
                <span className="kv-key">LIVE IN / OUT</span>
                <span className="kv-val">
                  <span className="traffic-in">{formatRate(selectedProc.current_rx_bps)}</span>
                  {" · "}
                  <span className="traffic-out">{formatRate(selectedProc.current_tx_bps)}</span>
                </span>
                <span className="kv-key">LAST 5M TOTAL</span>
                <span className="kv-val">
                  <span className="mono-strong amber">
                    {formatBytes(selectedProc.total_5m_bytes)}
                  </span>{" "}
                  <span className="muted">
                    (IN {formatBytes(selectedProc.total_5m_rx_bytes)} / OUT{" "}
                    {formatBytes(selectedProc.total_5m_tx_bytes)})
                  </span>
                </span>
                <span className="kv-key">WINDOW ({windowLabel(windowSecs)})</span>
                <span className="kv-val">
                  {formatBytes(selectedProc.window_total_bytes)}{" "}
                  <span className="muted">
                    (IN {formatBytes(selectedProc.window_rx_bytes)} / OUT{" "}
                    {formatBytes(selectedProc.window_tx_bytes)})
                  </span>
                </span>
              </div>
            </div>

            {(() => {
              const hashResult = hashCacheByPid[selectedProc.pid] ?? null;
              const sec = hashResult?.security ?? selectedProc.security ?? null;
              const canHashOnline = Boolean(selectedProc.exe_path);
              return (
                <div className="section-card proc-sec-card">
                  <div className="section-title">
                    <TuiTooltip {...FIELD_EXPLANATIONS.procSecurityCard}>
                      <span>PROCESS SECURITY &amp; HASH CHECK</span>
                    </TuiTooltip>
                    <div className="proc-sec-actions">
                      {sec && (
                        <span className={`trust-token ${ratingTokenClass(sec.rating)}`}>
                          [{ratingLabel(sec.rating)} · {sec.score}/100]
                        </span>
                      )}
                      <TuiTooltip {...FIELD_EXPLANATIONS.procThreatKeys}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setShowKeyConfig((v) => !v)}
                        >
                          {showKeyConfig ? "[HIDE KEYS]" : "[API KEYS]"}
                        </button>
                      </TuiTooltip>
                      <TuiTooltip {...FIELD_EXPLANATIONS.procCheckHash}>
                        <button
                          type="button"
                          className="btn btn-sm btn-accent"
                          disabled={!canHashOnline || hashCheckLoading}
                          onClick={() => handleCheckHashOnline(Boolean(hashResult))}
                        >
                          {hashCheckLoading
                            ? "[CHECKING...]"
                            : hashResult
                              ? "[RE-CHECK HASH]"
                              : "[CHECK HASH ONLINE]"}
                        </button>
                      </TuiTooltip>
                    </div>
                  </div>

                  <div className="proc-sec-privacy-note">
                    {sec?.online_checked || hashResult
                      ? "Online SHA-256 check completed for this binary (binary file never uploaded)."
                      : "Offline checks only — no hash or executable data leaves this PC until you click [CHECK HASH ONLINE]."}
                  </div>

                  {showKeyConfig && (
                    <div className="proc-keys-drawer">
                      <div className="proc-keys-status muted">
                        VirusTotal:{" "}
                        <span className={keyStatus?.has_virustotal_key ? "proc-state-est" : ""}>
                          {keyStatus?.has_virustotal_key ? "CONFIGURED" : "NOT SET"}
                        </span>
                        {" · "}
                        MalwareBazaar:{" "}
                        <span className={keyStatus?.has_malwarebazaar_key ? "proc-state-est" : ""}>
                          {keyStatus?.has_malwarebazaar_key ? "CONFIGURED" : "NOT SET"}
                        </span>
                        {" (Cymru MHR & CIRCL work without keys)"}
                      </div>
                      <div className="proc-keys-grid">
                        <input
                          type="password"
                          className="grep-input proc-key-input"
                          value={vtKeyInput}
                          onChange={(e) => setVtKeyInput(e.target.value)}
                          placeholder="Optional VirusTotal v3 API key (4 req/min)"
                          autoComplete="off"
                        />
                        <input
                          type="password"
                          className="grep-input proc-key-input"
                          value={mbKeyInput}
                          onChange={(e) => setMbKeyInput(e.target.value)}
                          placeholder="Optional MalwareBazaar Auth-Key"
                          autoComplete="off"
                        />
                        <div className="proc-keys-btns">
                          <button
                            type="button"
                            className="btn btn-sm btn-accent"
                            onClick={() => handleSaveKeys(false)}
                          >
                            [SAVE KEYS]
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => handleSaveKeys(true)}
                          >
                            [CLEAR ALL]
                          </button>
                        </div>
                      </div>
                      {keySaveMsg && <div className="muted proc-key-msg">{keySaveMsg}</div>}
                    </div>
                  )}

                  {sec && (
                    <div className="kv-grid" style={{ marginTop: 6 }}>
                      <span className="kv-key">SIGNATURE</span>
                      <span className="kv-val">{signatureLabel(sec)}</span>
                      <span className="kv-key">PARENT PROC</span>
                      <span className="kv-val">
                        {selectedProc.parent_name
                          ? `${selectedProc.parent_name} (PID ${selectedProc.parent_pid ?? "?"})`
                          : selectedProc.parent_pid
                            ? `PID ${selectedProc.parent_pid} (exited)`
                            : "—"}
                      </span>
                      <span className="kv-key">HEURISTICS</span>
                      <span className="kv-val proc-sec-flags">
                        <span className={`tag ${sec.is_lotl_binary ? "tag-accent" : ""}`}>
                          LOTL: {sec.is_lotl_binary ? "YES" : "NO"}
                        </span>
                        <span className={`tag ${sec.suspicious_path ? "tag-warn" : ""}`}>
                          PATH: {sec.suspicious_path ? "SUSPICIOUS" : "NORMAL"}
                        </span>
                        {sec.masquerading && (
                          <span className="trust-token token-untrusted">[MASQUERADING]</span>
                        )}
                      </span>
                      {selectedProc.services && selectedProc.services.length > 0 && (
                        <>
                          <span className="kv-key">
                            HOSTED SERVICES ({selectedProc.services.length})
                          </span>
                          <span className="kv-val proc-svc-list">
                            {selectedProc.services.map((svc) => (
                              <span
                                key={svc.name}
                                className="tag tag-accent proc-svc-chip"
                                title={`${svc.display_name} (${svc.name})`}
                              >
                                {svc.name}
                              </span>
                            ))}
                          </span>
                        </>
                      )}
                    </div>
                  )}

                  {sec && sec.reasons.length > 0 && (
                    <div className="proc-sec-reasons">
                      {sec.reasons.map((reason, idx) => (
                        <div key={`${reason.code}-${idx}`} className="proc-sec-reason-row">
                          <span
                            className={`proc-sec-sev proc-sec-sev-${reason.severity}`}
                          >
                            [{reason.severity.toUpperCase()}]
                          </span>
                          <span className="proc-sec-reason-text">
                            <strong>{reason.title}:</strong> {reason.detail}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}

                  {hashCheckError && (
                    <div className="proc-status-banner proc-status-warn" style={{ marginTop: 6 }}>
                      [!] HASH CHECK ERROR — {hashCheckError}
                    </div>
                  )}

                  {hashResult && (
                    <div className="proc-hash-results">
                      <div className="proc-hash-sha-row">
                        <span className="kv-key">SHA-256</span>
                        <code className="proc-sha-code" title={hashResult.sha256}>
                          {hashResult.sha256}
                        </code>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => handleCopySha256(hashResult.sha256)}
                        >
                          {copiedSha256 ? "[COPIED]" : "[COPY]"}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            openUrlPrompt(
                              `https://www.virustotal.com/gui/file/${hashResult.sha256}`,
                              `VIRUSTOTAL · ${hashResult.name}`
                            )
                          }
                        >
                          [VT WEB]
                        </button>
                      </div>

                      <div className="proc-provider-list">
                        {hashResult.providers.map((prov) => (
                          <div key={prov.provider} className="proc-provider-row">
                            <div className="proc-provider-head">
                              <span className="mono-strong">{prov.display_name}</span>
                              <span className={`proc-sec-pill ${providerStatusClass(prov.status)}`}>
                                {providerStatusLabel(prov.status)}
                              </span>
                            </div>
                            <div className="proc-provider-summary">
                              {prov.summary}
                              {prov.detail && <span className="muted"> · {prov.detail}</span>}
                            </div>
                            {prov.tags.length > 0 && (
                              <div className="proc-provider-tags">
                                {prov.tags.map((t) => (
                                  <span key={t} className="tag">
                                    {t}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              );
            })()}

            <div className="section-card proc-sockets-card">
              <div className="section-title">
                <span>
                  SOCKETS ({selectedProc.connections.filter((c) => c.active !== false).length} OPEN ·{" "}
                  {selectedProc.connections.filter((c) => c.active === false).length} RECENT)
                </span>
                <span className="muted">
                  TCP:{selectedProc.tcp_count} (EST:{selectedProc.established_count} LSN:
                  {selectedProc.listen_count}) · UDP:{selectedProc.udp_count}
                </span>
              </div>
              {selectedProc.connections.length === 0 ? (
                <div className="muted" style={{ fontSize: 11.5 }}>
                  No active or recent (30m) TCP or UDP sockets.
                </div>
              ) : (
                <>
                  {(() => {
                    const q = socketSearch.trim().toLowerCase();
                    const filteredConns = selectedProc.connections.filter((conn) => {
                      if (!q) return true;
                      const lanMatch = conn.remote_addr ? lanByIp.get(conn.remote_addr) : undefined;
                      const isClosed = conn.active === false;
                      const hay = [
                        conn.protocol,
                        isClosed ? `closed ${conn.state}` : `${conn.state} open`,
                        conn.local_addr,
                        String(conn.local_port),
                        `${conn.local_addr}:${conn.local_port}`,
                        conn.remote_addr ?? "",
                        conn.remote_port !== null ? String(conn.remote_port) : "",
                        conn.remote_addr && conn.remote_port !== null
                          ? `${conn.remote_addr}:${conn.remote_port}`
                          : "",
                        conn.remote_hostname ?? "",
                        lanMatch?.display_name ?? "",
                      ]
                        .join(" ")
                        .toLowerCase();
                      return hay.includes(q);
                    });
                    const dir = socketSortDir === "desc" ? -1 : 1;
                    const sortedConns = [...filteredConns].sort((a, b) => {
                      let cmp = 0;
                      if (socketSortBy === "proto") {
                        cmp = a.protocol.localeCompare(b.protocol);
                      } else if (socketSortBy === "state") {
                        const sa = `${a.active === false ? "CLOSED " : ""}${a.state}`;
                        const sb = `${b.active === false ? "CLOSED " : ""}${b.state}`;
                        cmp = sa.localeCompare(sb);
                      } else if (socketSortBy === "local") {
                        cmp =
                          a.local_addr.localeCompare(b.local_addr) ||
                          a.local_port - b.local_port;
                      } else if (socketSortBy === "remote") {
                        const ra = a.remote_hostname || a.remote_addr || "";
                        const rb = b.remote_hostname || b.remote_addr || "";
                        cmp =
                          ra.localeCompare(rb) ||
                          (a.remote_port ?? 0) - (b.remote_port ?? 0);
                      } else if (socketSortBy === "traffic") {
                        const ta = (a.rx_bytes ?? 0) + (a.tx_bytes ?? 0);
                        const tb = (b.rx_bytes ?? 0) + (b.tx_bytes ?? 0);
                        cmp = ta - tb;
                      } else {
                        const la = a.active !== false ? Number.MAX_SAFE_INTEGER : (a.last_seen_ms ?? 0);
                        const lb = b.active !== false ? Number.MAX_SAFE_INTEGER : (b.last_seen_ms ?? 0);
                        cmp = la - lb;
                        if (cmp === 0) {
                          cmp =
                            (a.rx_bytes ?? 0) +
                            (a.tx_bytes ?? 0) -
                            ((b.rx_bytes ?? 0) + (b.tx_bytes ?? 0));
                        }
                      }
                      if (cmp !== 0) return cmp * dir;
                      return (a.local_port - b.local_port) * dir;
                    });

                    return (
                      <>
                        <div className="proc-socket-toolbar">
                          <div className="proc-grep-box proc-socket-grep">
                            <span className="grep-prefix">&gt;</span>
                            <input
                              className="grep-input"
                              value={socketSearch}
                              onChange={(e) => setSocketSearch(e.target.value)}
                              placeholder="grep proto, state, ip, :port, host..."
                            />
                            {socketSearch && (
                              <button
                                className="btn btn-sm"
                                type="button"
                                onClick={() => setSocketSearch("")}
                              >
                                [CLR]
                              </button>
                            )}
                          </div>
                          {socketSearch.trim() && (
                            <span className="muted proc-col-nowrap">
                              {sortedConns.length}/{selectedProc.connections.length}
                            </span>
                          )}
                        </div>
                        <div className="ip-legend">
                          <span className="muted">IP SCOPE:</span>
                          <span className="ip-self">■ SELF / LOOPBACK</span>
                          <span className="ip-lan">■ LOCAL LAN</span>
                          <span className="ip-external">■ EXTERNAL</span>
                        </div>
                        {sortedConns.length === 0 ? (
                          <div className="muted" style={{ fontSize: 11.5 }}>
                            No sockets match "{socketSearch.trim()}".
                          </div>
                        ) : (
                          <div className="proc-conn-wrap">
                            <table className="proc-conn-table">
                              <thead>
                                <tr>
                                  <th>
                                    <button
                                      type="button"
                                      className={`th-sort-btn ${socketSortBy === "proto" ? "active" : ""}`}
                                      onClick={() => handleSocketSortClick("proto")}
                                    >
                                      PROTO{socketSortArrow("proto")}
                                    </button>
                                  </th>
                                  <th>
                                    <button
                                      type="button"
                                      className={`th-sort-btn ${socketSortBy === "state" ? "active" : ""}`}
                                      onClick={() => handleSocketSortClick("state")}
                                    >
                                      STATE{socketSortArrow("state")}
                                    </button>
                                  </th>
                                  <th>
                                    <button
                                      type="button"
                                      className={`th-sort-btn ${socketSortBy === "local" ? "active" : ""}`}
                                      onClick={() => handleSocketSortClick("local")}
                                    >
                                      LOCAL{socketSortArrow("local")}
                                    </button>
                                  </th>
                                  <th>
                                    <button
                                      type="button"
                                      className={`th-sort-btn ${socketSortBy === "remote" ? "active" : ""}`}
                                      onClick={() => handleSocketSortClick("remote")}
                                    >
                                      REMOTE{socketSortArrow("remote")}
                                    </button>
                                  </th>
                                  <th className="text-right">
                                    <button
                                      type="button"
                                      className={`th-sort-btn ${socketSortBy === "traffic" ? "active" : ""}`}
                                      onClick={() => handleSocketSortClick("traffic")}
                                    >
                                      TRAFFIC{socketSortArrow("traffic")}
                                    </button>
                                  </th>
                                  <th className="text-right">
                                    <button
                                      type="button"
                                      className={`th-sort-btn ${socketSortBy === "lastSeen" ? "active" : ""}`}
                                      onClick={() => handleSocketSortClick("lastSeen")}
                                    >
                                      LAST SEEN{socketSortArrow("lastSeen")}
                                    </button>
                                  </th>
                                </tr>
                              </thead>
                              <tbody>
                                {sortedConns.map((conn, idx) => {
                                  const lanMatch = conn.remote_addr
                                    ? lanByIp.get(conn.remote_addr)
                                    : undefined;
                                  const isClosed = conn.active === false;
                                  return (
                                    <tr
                                      key={`${conn.protocol}-${conn.local_port}-${conn.remote_addr ?? "none"}-${conn.remote_port ?? 0}-${idx}`}
                                      className={isClosed ? "proc-conn-closed" : undefined}
                                    >
                                      <td className="mono-strong proc-col-nowrap">{conn.protocol}</td>
                                      <td className="proc-col-nowrap">
                                        <span
                                          className={
                                            isClosed
                                              ? "muted"
                                              : conn.state === "ESTABLISHED"
                                                ? "proc-state-est"
                                                : conn.state === "LISTEN"
                                                  ? "proc-state-listen"
                                                  : "muted"
                                          }
                                        >
                                          {isClosed ? `CLOSED (${conn.state})` : conn.state}
                                        </span>
                                      </td>
                                      <td className="proc-col-nowrap">
                                        <ColoredEndpoint
                                          addr={conn.local_addr}
                                          port={conn.local_port}
                                          selfIps={selfIps}
                                        />
                                      </td>
                                      <td>
                                        <div>
                                          <ColoredEndpoint
                                            addr={conn.remote_addr}
                                            port={conn.remote_port}
                                            selfIps={selfIps}
                                            clickable
                                          />
                                          {lanMatch && (
                                            <span className="proc-lan-tag">
                                              [LAN: {lanMatch.display_name}]
                                            </span>
                                          )}
                                        </div>
                                        {conn.remote_hostname && (
                                          <div
                                            className="proc-remote-host"
                                            title={conn.remote_hostname}
                                          >
                                            {conn.remote_hostname}
                                          </div>
                                        )}
                                      </td>
                                      <td className="text-right proc-col-nowrap">
                                        {(conn.rx_bytes ?? 0) > 0 || (conn.tx_bytes ?? 0) > 0 ? (
                                          <div>
                                            <div className="traffic-in">
                                              ▼{formatBytes(conn.rx_bytes ?? 0)}
                                            </div>
                                            <div className="traffic-out">
                                              ▲{formatBytes(conn.tx_bytes ?? 0)}
                                            </div>
                                          </div>
                                        ) : (
                                          <span className="muted">—</span>
                                        )}
                                      </td>
                                      <td className="text-right proc-col-nowrap">
                                        {isClosed ? (
                                          <span className="muted">
                                            {formatLastSeenAgo(conn.last_seen_ms, snapshot?.now_ms)}
                                          </span>
                                        ) : (
                                          <span className="proc-state-est">OPEN</span>
                                        )}
                                      </td>
                                    </tr>
                                  );
                                })}
                              </tbody>
                            </table>
                          </div>
                        )}
                      </>
                    );
                  })()}
                </>
              )}
            </div>
          </div>
        )}
      </aside>
    </main>
  );
}
