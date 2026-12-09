import { type MouseEvent as ReactMouseEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { CpuSample, TrafficSample, TrafficSnapshot, TrafficWindow } from "../types/network";
import { FIELD_EXPLANATIONS } from "../utils/explanations";
import { TuiTooltip } from "./TuiTooltip";

const CPU_DOCK_PCT_KEY = "homesoc.ui.cpuDockPct";
const DEFAULT_CPU_DOCK_PCT = 33.3;

function readInitialCpuDockPct(): number {
  try {
    const raw = localStorage.getItem(CPU_DOCK_PCT_KEY);
    if (raw) {
      const parsed = Number.parseFloat(raw);
      if (Number.isFinite(parsed)) {
        return Math.max(20, Math.min(55, parsed));
      }
    }
  } catch {
    // ignore storage errors
  }
  return DEFAULT_CPU_DOCK_PCT;
}

function findNearestIndex(pts: { x: number }[], targetX: number): number | null {
  if (pts.length === 0) return null;
  let bestIdx = 0;
  let bestDist = Infinity;
  for (let i = 0; i < pts.length; i++) {
    const d = Math.abs(pts[i].x - targetX);
    if (d < bestDist) {
      bestDist = d;
      bestIdx = i;
    }
  }
  return bestIdx;
}

interface TrafficChartProps {
  snapshot: TrafficSnapshot | null;
  error?: string | null;
  windowSecs: TrafficWindow;
  onWindowChange: (win: TrafficWindow) => void;
  scopeAll: boolean;
  onToggleScope: () => void;
  selectedIfaceName: string | null;
  open: boolean;
  onToggleOpen: () => void;
  height: number;
}

const WINDOW_OPTIONS: { secs: TrafficWindow; label: string }[] = [
  { secs: 60, label: "1m" },
  { secs: 300, label: "5m" },
  { secs: 900, label: "15m" },
  { secs: 1800, label: "30m" },
  { secs: 3600, label: "1h" },
];

export function formatRate(bytesPerSec: number): string {
  if (bytesPerSec < 1024) return `${bytesPerSec} B/s`;
  const kb = bytesPerSec / 1024;
  if (kb < 1024) return `${kb.toFixed(kb >= 100 ? 0 : 1)} KB/s`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(mb >= 100 ? 1 : 2)} MB/s`;
  const gb = mb / 1024;
  return `${gb.toFixed(2)} GB/s`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(2)} GB`;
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

export function TrafficChart({
  snapshot,
  error,
  windowSecs,
  onWindowChange,
  scopeAll,
  onToggleScope,
  selectedIfaceName,
  open,
  onToggleOpen,
  height,
}: TrafficChartProps) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [cpuHoverIdx, setCpuHoverIdx] = useState<number | null>(null);
  const [cpuDockPct, setCpuDockPct] = useState<number>(readInitialCpuDockPct);
  const splitRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(CPU_DOCK_PCT_KEY, cpuDockPct.toFixed(1));
    } catch {
      // ignore storage errors
    }
  }, [cpuDockPct]);

  const handleSplitterPointerDown = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    e.preventDefault();

    const onMove = (ev: PointerEvent) => {
      const container = splitRef.current;
      if (!container) return;
      const rect = container.getBoundingClientRect();
      if (rect.width <= 0) return;
      const nextCpuPct = ((rect.right - ev.clientX) / rect.width) * 100;
      setCpuDockPct(Math.max(20, Math.min(55, nextCpuPct)));
    };

    const onUp = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  }, []);

  const samples = snapshot?.samples ?? [];
  const curRx = snapshot?.current_rx_bps ?? 0;
  const curTx = snapshot?.current_tx_bps ?? 0;
  const peakRx = snapshot?.peak_rx_bps ?? 0;
  const peakTx = snapshot?.peak_tx_bps ?? 0;
  const totRx = snapshot?.total_rx_bytes ?? 0;
  const totTx = snapshot?.total_tx_bytes ?? 0;

  const cpuSamples = snapshot?.cpu_samples ?? [];
  const hasCpuSchema = snapshot?.cpu_samples !== undefined;
  const curCpu = snapshot?.current_cpu_pct ?? 0;
  const curUser = snapshot?.current_user_pct ?? 0;
  const curKernel = snapshot?.current_kernel_pct ?? 0;
  const peakCpu = snapshot?.peak_cpu_pct ?? 0;
  const avgCpu = snapshot?.avg_cpu_pct ?? 0;
  const cpuCores = snapshot?.cpu_cores ?? 0;

  // SVG logical coordinate box scales with container height so axis text stays crisp
  const vbW = 1000;
  const vbH = Math.max(64, Math.round(height - 8));
  const padL = 68;
  const padR = 10;
  const padT = 8;
  const padB = 18;
  const plotW = vbW - padL - padR;
  const plotH = vbH - padT - padB;
  const gridFracs = height >= 180 ? [0, 0.25, 0.5, 0.75, 1] : [0, 0.5, 1];

  const cpuVbW = 520;
  const cpuPadL = 42;
  const cpuPadR = 10;
  const cpuPlotW = cpuVbW - cpuPadL - cpuPadR;

  const chart = useMemo(() => {
    let rawMax = 4096;
    for (const s of samples) {
      if (s.rx_bps > rawMax) rawMax = s.rx_bps;
      if (s.tx_bps > rawMax) rawMax = s.tx_bps;
    }
    const maxY = Math.ceil(rawMax * 1.15);
    const nowMs =
      samples.length > 0 ? samples[samples.length - 1].ts_ms : Date.now();
    const minMs = nowMs - windowSecs * 1000;
    const spanMs = Math.max(1000, nowMs - minMs);

    const pts = samples.map((s) => {
      const ratioX = Math.max(0, Math.min(1, (s.ts_ms - minMs) / spanMs));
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

    return { maxY, pts, rxLine, txLine, rxArea, txArea };
  }, [samples, windowSecs, plotW, plotH]);

  const cpuChart = useMemo(() => {
    const nowMs =
      cpuSamples.length > 0 ? cpuSamples[cpuSamples.length - 1].ts_ms : Date.now();
    const minMs = nowMs - windowSecs * 1000;
    const spanMs = Math.max(1000, nowMs - minMs);

    const pts = cpuSamples.map((s) => {
      const ratioX = Math.max(0, Math.min(1, (s.ts_ms - minMs) / spanMs));
      const x = cpuPadL + ratioX * cpuPlotW;
      const yTotal = padT + plotH - (Math.min(100, Math.max(0, s.total_pct)) / 100) * plotH;
      const ySys = padT + plotH - (Math.min(100, Math.max(0, s.kernel_pct)) / 100) * plotH;
      return { x, yTotal, ySys, sample: s };
    });

    const totalLine = pts
      .map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.yTotal.toFixed(1)}`)
      .join(" ");
    const sysLine = pts
      .map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.ySys.toFixed(1)}`)
      .join(" ");

    const baseY = (padT + plotH).toFixed(1);
    const totalArea =
      pts.length >= 2
        ? `${totalLine} L${pts[pts.length - 1].x.toFixed(1)},${baseY} L${pts[0].x.toFixed(1)},${baseY} Z`
        : "";

    return { pts, totalLine, sysLine, totalArea };
  }, [cpuSamples, windowSecs, cpuPlotW, plotH]);

  const handleSvgMouseMove = (e: ReactMouseEvent<SVGSVGElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = ((e.clientX - rect.left) / rect.width) * vbW;
    setHoverIdx(findNearestIndex(chart.pts, relX));
  };

  const handleCpuSvgMouseMove = (e: ReactMouseEvent<SVGSVGElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = ((e.clientX - rect.left) / rect.width) * cpuVbW;
    setCpuHoverIdx(findNearestIndex(cpuChart.pts, relX));
  };

  const hoveredPoint =
    hoverIdx !== null && chart.pts[hoverIdx] ? chart.pts[hoverIdx] : null;
  const hoveredSample: TrafficSample | null = hoveredPoint?.sample ?? null;

  const hoveredCpuPoint =
    cpuHoverIdx !== null && cpuChart.pts[cpuHoverIdx] ? cpuChart.pts[cpuHoverIdx] : null;
  const hoveredCpuSample: CpuSample | null = hoveredCpuPoint?.sample ?? null;

  const scopeLabel =
    scopeAll || !selectedIfaceName ? "ALL_NICS" : selectedIfaceName;

  const is404Error = Boolean(error && /404/.test(error));
  const errorMessage = error
    ? is404Error
      ? 'BACKEND OUTDATED (/api/traffic 404) — stop (Ctrl+C) and restart "npm run web"'
      : `TRAFFIC POLL ERROR — ${error}`
    : null;

  return (
    <section className="traffic-pane">
      <div ref={splitRef} className="traffic-dock-split">
        <div
          className="traffic-dock-col traffic-dock-left"
          style={{ flexBasis: `${(100 - cpuDockPct).toFixed(1)}%` }}
        >
          <div className="traffic-bar">
            <div className="traffic-bar-left">
              <TuiTooltip {...FIELD_EXPLANATIONS.liveTraffic}>
                <span className="traffic-title">┌─[03: LIVE_TRAFFIC]</span>
              </TuiTooltip>

              <TuiTooltip {...FIELD_EXPLANATIONS.trafficIn} underline>
                <span className="traffic-stat">
                  <span className="traffic-in">IN ▼ {formatRate(curRx)}</span>
                  <span className="muted">
                    (pk {formatRate(peakRx)} · Σ {formatBytes(totRx)})
                  </span>
                </span>
              </TuiTooltip>

              <TuiTooltip {...FIELD_EXPLANATIONS.trafficOut} underline>
                <span className="traffic-stat">
                  <span className="traffic-out">OUT ▲ {formatRate(curTx)}</span>
                  <span className="muted">
                    (pk {formatRate(peakTx)} · Σ {formatBytes(totTx)})
                  </span>
                </span>
              </TuiTooltip>

              {errorMessage && (
                <span className="traffic-err-badge">
                  {is404Error ? "[! BACKEND RESTART NEEDED]" : "[! ERR]"}
                </span>
              )}
            </div>

            <div className="traffic-controls">
              <TuiTooltip {...FIELD_EXPLANATIONS.trafficScope}>
                <button
                  type="button"
                  className="pane-toggle-btn"
                  onClick={onToggleScope}
                >
                  [NIC: {scopeLabel}]
                </button>
              </TuiTooltip>

              <TuiTooltip {...FIELD_EXPLANATIONS.trafficWindow}>
                <div className="traffic-win-group">
                  {WINDOW_OPTIONS.map((opt) => (
                    <button
                      key={opt.secs}
                      type="button"
                      className={`traffic-win-btn ${
                        windowSecs === opt.secs ? "active" : ""
                      }`}
                      onClick={() => onWindowChange(opt.secs)}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </TuiTooltip>
            </div>
          </div>

          {open && (
            <div className="traffic-chart-wrap" style={{ height: `${height}px` }}>
              <svg
                className="traffic-svg"
                viewBox={`0 0 ${vbW} ${vbH}`}
                preserveAspectRatio="none"
                onMouseMove={handleSvgMouseMove}
                onMouseLeave={() => setHoverIdx(null)}
              >
                {/* Horizontal grid lines & Y-axis labels */}
                {gridFracs.map((frac) => {
                  const y = padT + plotH * (1 - frac);
                  const val = Math.round(chart.maxY * frac);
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
                    x={padL - 6}
                    y={y + 3}
                    textAnchor="end"
                    fill="var(--chart-label)"
                    fontSize="9.5"
                    fontFamily="Cascadia Mono, Consolas, monospace"
                  >
                    {formatRate(val)}
                  </text>
                </g>
              );
            })}

            {/* Area fills */}
            {chart.rxArea && (
              <path d={chart.rxArea} fill="var(--chart-rx-area)" />
            )}
            {chart.txArea && (
              <path d={chart.txArea} fill="var(--chart-tx-area)" />
            )}

            {/* Series lines */}
            {chart.rxLine && (
              <path
                d={chart.rxLine}
                fill="none"
                stroke="var(--safe)"
                strokeWidth="1.6"
                vectorEffect="non-scaling-stroke"
              />
            )}
            {chart.txLine && (
              <path
                d={chart.txLine}
                fill="none"
                stroke="var(--accent)"
                strokeWidth="1.6"
                vectorEffect="non-scaling-stroke"
              />
            )}

            {chart.pts.length === 1 && (
              <g>
                <circle cx={chart.pts[0].x} cy={chart.pts[0].yRx} r="2.5" fill="var(--safe)" />
                <circle cx={chart.pts[0].x} cy={chart.pts[0].yTx} r="2.5" fill="var(--accent)" />
              </g>
            )}

            {/* Hover crosshair */}
            {hoveredPoint && (
              <g>
                <line
                  x1={hoveredPoint.x}
                  y1={padT}
                  x2={hoveredPoint.x}
                  y2={padT + plotH}
                  stroke="var(--chart-crosshair)"
                  strokeWidth="1"
                  strokeDasharray="2 2"
                />
                <circle cx={hoveredPoint.x} cy={hoveredPoint.yRx} r="3" fill="var(--safe)" />
                <circle cx={hoveredPoint.x} cy={hoveredPoint.yTx} r="3" fill="var(--accent)" />
              </g>
            )}

            {/* X-axis window markers */}
            <text
              x={padL}
              y={vbH - 4}
              textAnchor="start"
              fill="var(--chart-label)"
              fontSize="9.5"
              fontFamily="Cascadia Mono, Consolas, monospace"
            >
              -{windowLabel(windowSecs)}
            </text>
            <text
              x={padL + plotW / 2}
              y={vbH - 4}
              textAnchor="middle"
              fill="var(--chart-label)"
              fontSize="9.5"
              fontFamily="Cascadia Mono, Consolas, monospace"
            >
              {halfWindowLabel(windowSecs)}
            </text>
            <text
              x={vbW - padR}
              y={vbH - 4}
              textAnchor="end"
              fill="var(--accent)"
              fontSize="9.5"
              fontFamily="Cascadia Mono, Consolas, monospace"
            >
              NOW ({samples.length} pts)
            </text>
          </svg>

          {hoveredSample && (
            <div className="traffic-hover-readout">
              <span className="muted">{formatClock(hoveredSample.ts_ms)}</span>
              <span className="traffic-in">
                IN {formatRate(hoveredSample.rx_bps)} ({hoveredSample.rx_pps} pps)
              </span>
              <span className="traffic-out">
                OUT {formatRate(hoveredSample.tx_bps)} ({hoveredSample.tx_pps} pps)
              </span>
            </div>
          )}

          {errorMessage && samples.length === 0 && (
            <div className="traffic-error-overlay">{errorMessage}</div>
          )}
            </div>
          )}
        </div>

        <div
          className="traffic-v-splitter"
          onPointerDown={handleSplitterPointerDown}
          onDoubleClick={() => setCpuDockPct(DEFAULT_CPU_DOCK_PCT)}
          title="Drag to resize Traffic / CPU panels (double-click to reset 2/3 : 1/3)"
        />

        <div
          className="traffic-dock-col traffic-dock-cpu"
          style={{ flexBasis: `${cpuDockPct.toFixed(1)}%` }}
        >
          <div className="traffic-bar cpu-bar">
            <div className="traffic-bar-left">
              <TuiTooltip {...FIELD_EXPLANATIONS.hostCpu}>
                <span className="traffic-title cpu-title">┌─[HOST_CPU]</span>
              </TuiTooltip>

              <TuiTooltip {...FIELD_EXPLANATIONS.cpuTotal} underline>
                <span className="traffic-stat">
                  <span className="cpu-total">
                    {hasCpuSchema ? `${curCpu.toFixed(1)}%` : "--.-%"}
                  </span>
                  {hasCpuSchema && (
                    <span className="muted">
                      (pk {peakCpu.toFixed(0)}% · avg {avgCpu.toFixed(0)}%)
                    </span>
                  )}
                </span>
              </TuiTooltip>

              <TuiTooltip {...FIELD_EXPLANATIONS.cpuBreakdown} underline>
                <span className="traffic-stat">
                  <span className="cpu-sys">
                    SYS {hasCpuSchema ? `${curKernel.toFixed(1)}%` : "--"}
                  </span>
                  <span className="muted">
                    · USR {hasCpuSchema ? `${curUser.toFixed(1)}%` : "--"}
                    {cpuCores > 0 ? ` · ${cpuCores}T` : ""}
                  </span>
                </span>
              </TuiTooltip>
            </div>

            <div className="traffic-controls">
              <TuiTooltip
                title="TOGGLE TELEMETRY DOCK"
                body="Collapse or expand the live network traffic and host CPU charts (hotkey: T)."
              >
                <button
                  type="button"
                  className="pane-toggle-btn"
                  onClick={onToggleOpen}
                >
                  {open ? "[–]" : "[+]"}
                </button>
              </TuiTooltip>
            </div>
          </div>

          {open && (
            <div className="traffic-chart-wrap cpu-chart-wrap" style={{ height: `${height}px` }}>
              <svg
                className="traffic-svg"
                viewBox={`0 0 ${cpuVbW} ${vbH}`}
                preserveAspectRatio="none"
                onMouseMove={handleCpuSvgMouseMove}
                onMouseLeave={() => setCpuHoverIdx(null)}
              >
                {gridFracs.map((frac) => {
                  const y = padT + plotH * (1 - frac);
                  const pct = Math.round(frac * 100);
                  return (
                    <g key={frac}>
                      <line
                        x1={cpuPadL}
                        y1={y}
                        x2={cpuVbW - cpuPadR}
                        y2={y}
                        stroke={frac === 0 ? "var(--chart-axis)" : "var(--chart-grid-sub)"}
                        strokeWidth="1"
                        strokeDasharray={frac === 0 ? undefined : "3 3"}
                      />
                      <text
                        x={cpuPadL - 6}
                        y={y + 3}
                        textAnchor="end"
                        fill="var(--chart-label)"
                        fontSize="10"
                        fontFamily="Cascadia Mono, Consolas, monospace"
                      >
                        {pct}%
                      </text>
                    </g>
                  );
                })}

                {cpuChart.totalArea && (
                  <path d={cpuChart.totalArea} fill="var(--chart-cpu-area)" stroke="none" />
                )}

                {cpuChart.totalLine && (
                  <path
                    d={cpuChart.totalLine}
                    fill="none"
                    stroke="var(--ip-self)"
                    strokeWidth="1.7"
                    vectorEffect="non-scaling-stroke"
                  />
                )}

                {cpuChart.sysLine && (
                  <path
                    d={cpuChart.sysLine}
                    fill="none"
                    stroke="var(--accent)"
                    strokeWidth="1.2"
                    strokeOpacity="0.85"
                    vectorEffect="non-scaling-stroke"
                  />
                )}

                {cpuChart.pts.length === 1 && (
                  <g>
                    <circle cx={cpuChart.pts[0].x} cy={cpuChart.pts[0].yTotal} r="2.5" fill="var(--ip-self)" />
                    <circle cx={cpuChart.pts[0].x} cy={cpuChart.pts[0].ySys} r="2.2" fill="var(--accent)" />
                  </g>
                )}

                {hoveredCpuPoint && (
                  <g>
                    <line
                      x1={hoveredCpuPoint.x}
                      y1={padT}
                      x2={hoveredCpuPoint.x}
                      y2={padT + plotH}
                      stroke="var(--chart-crosshair)"
                      strokeWidth="1"
                      strokeDasharray="2 2"
                    />
                    <circle cx={hoveredCpuPoint.x} cy={hoveredCpuPoint.yTotal} r="3" fill="var(--ip-self)" />
                    <circle cx={hoveredCpuPoint.x} cy={hoveredCpuPoint.ySys} r="2.5" fill="var(--accent)" />
                  </g>
                )}

                <text
                  x={cpuPadL}
                  y={vbH - 4}
                  textAnchor="start"
                  fill="var(--chart-label)"
                  fontSize="9.5"
                  fontFamily="Cascadia Mono, Consolas, monospace"
                >
                  -{windowLabel(windowSecs)}
                </text>
                <text
                  x={cpuPadL + cpuPlotW / 2}
                  y={vbH - 4}
                  textAnchor="middle"
                  fill="var(--chart-label)"
                  fontSize="9.5"
                  fontFamily="Cascadia Mono, Consolas, monospace"
                >
                  {halfWindowLabel(windowSecs)}
                </text>
                <text
                  x={cpuVbW - cpuPadR}
                  y={vbH - 4}
                  textAnchor="end"
                  fill="var(--ip-self)"
                  fontSize="9.5"
                  fontFamily="Cascadia Mono, Consolas, monospace"
                >
                  NOW ({cpuSamples.length} pts)
                </text>
              </svg>

              {hoveredCpuSample && (
                <div className="traffic-hover-readout">
                  <span className="muted">{formatClock(hoveredCpuSample.ts_ms)}</span>
                  <span className="cpu-total">CPU {hoveredCpuSample.total_pct.toFixed(1)}%</span>
                  <span className="cpu-sys">SYS {hoveredCpuSample.kernel_pct.toFixed(1)}%</span>
                  <span className="muted">USR {hoveredCpuSample.user_pct.toFixed(1)}%</span>
                </div>
              )}

              {!hasCpuSchema && snapshot && (
                <div className="cpu-wait-overlay">
                  Restart &quot;npm run web&quot; to stream live host CPU telemetry
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
