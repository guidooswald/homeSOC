import { type MouseEvent, useMemo, useState } from "react";
import { TrafficSample, TrafficSnapshot, TrafficWindow } from "../types/network";
import { FIELD_EXPLANATIONS } from "../utils/explanations";
import { TuiTooltip } from "./TuiTooltip";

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

  const samples = snapshot?.samples ?? [];
  const curRx = snapshot?.current_rx_bps ?? 0;
  const curTx = snapshot?.current_tx_bps ?? 0;
  const peakRx = snapshot?.peak_rx_bps ?? 0;
  const peakTx = snapshot?.peak_tx_bps ?? 0;
  const totRx = snapshot?.total_rx_bytes ?? 0;
  const totTx = snapshot?.total_tx_bytes ?? 0;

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

  const handleSvgMouseMove = (e: MouseEvent<SVGSVGElement>) => {
    if (chart.pts.length === 0) {
      setHoverIdx(null);
      return;
    }
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = ((e.clientX - rect.left) / rect.width) * vbW;
    let bestIdx = 0;
    let bestDist = Infinity;
    for (let i = 0; i < chart.pts.length; i++) {
      const d = Math.abs(chart.pts[i].x - relX);
      if (d < bestDist) {
        bestDist = d;
        bestIdx = i;
      }
    }
    setHoverIdx(bestIdx);
  };

  const hoveredPoint =
    hoverIdx !== null && chart.pts[hoverIdx] ? chart.pts[hoverIdx] : null;
  const hoveredSample: TrafficSample | null = hoveredPoint?.sample ?? null;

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

          <TuiTooltip
            title="TOGGLE TRAFFIC CHART"
            body="Collapse or expand the live network traffic history chart (hotkey: T)."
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
                    stroke="#2e2922"
                    strokeWidth="1"
                    strokeDasharray={frac === 0 ? undefined : "3 3"}
                  />
                  <text
                    x={padL - 6}
                    y={y + 3}
                    textAnchor="end"
                    fill="#6f6556"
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
              <path d={chart.rxArea} fill="rgba(124, 179, 105, 0.14)" />
            )}
            {chart.txArea && (
              <path d={chart.txArea} fill="rgba(229, 159, 60, 0.12)" />
            )}

            {/* Series lines */}
            {chart.rxLine && (
              <path
                d={chart.rxLine}
                fill="none"
                stroke="#7cb369"
                strokeWidth="1.6"
                vectorEffect="non-scaling-stroke"
              />
            )}
            {chart.txLine && (
              <path
                d={chart.txLine}
                fill="none"
                stroke="#e59f3c"
                strokeWidth="1.6"
                vectorEffect="non-scaling-stroke"
              />
            )}

            {chart.pts.length === 1 && (
              <g>
                <circle cx={chart.pts[0].x} cy={chart.pts[0].yRx} r="2.5" fill="#7cb369" />
                <circle cx={chart.pts[0].x} cy={chart.pts[0].yTx} r="2.5" fill="#e59f3c" />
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
                  stroke="#a89d8a"
                  strokeWidth="1"
                  strokeDasharray="2 2"
                />
                <circle cx={hoveredPoint.x} cy={hoveredPoint.yRx} r="3" fill="#7cb369" />
                <circle cx={hoveredPoint.x} cy={hoveredPoint.yTx} r="3" fill="#e59f3c" />
              </g>
            )}

            {/* X-axis window markers */}
            <text
              x={padL}
              y={vbH - 4}
              textAnchor="start"
              fill="#6f6556"
              fontSize="9.5"
              fontFamily="Cascadia Mono, Consolas, monospace"
            >
              -{windowLabel(windowSecs)}
            </text>
            <text
              x={padL + plotW / 2}
              y={vbH - 4}
              textAnchor="middle"
              fill="#6f6556"
              fontSize="9.5"
              fontFamily="Cascadia Mono, Consolas, monospace"
            >
              {halfWindowLabel(windowSecs)}
            </text>
            <text
              x={vbW - padR}
              y={vbH - 4}
              textAnchor="end"
              fill="#e59f3c"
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
    </section>
  );
}
