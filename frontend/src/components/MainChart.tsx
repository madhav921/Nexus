import {
  AreaSeries, BaselineSeries, ColorType, CrosshairMode, HistogramSeries, LineSeries, createChart, createSeriesMarkers,
  type IChartApi, type SeriesMarker, type Time, type UTCTimestamp,
} from "lightweight-charts";
import { useEffect, useRef, useState } from "react";

export type ChartStyle = "area" | "line" | "baseline" | "bars";
export interface SeriesIn { name: string; points: [number, number][] }
export interface Marker { time: number; kind: "deploy" | "config" | "flag" | "incident" | "other"; text: string }
export interface VolumeBucket { t: number; error?: number; warning?: number; info?: number }

const PALETTE = ["#2962ff", "#f7a600", "#c158dc", "#26c6da"];
const MARK: Record<Marker["kind"], { color: string; shape: "arrowUp" | "circle" | "square" }> = {
  deploy: { color: "#2962ff", shape: "arrowUp" }, config: { color: "#c158dc", shape: "square" },
  flag: { color: "#26c6da", shape: "square" }, incident: { color: "#f23645", shape: "circle" }, other: { color: "#787b86", shape: "square" },
};

/**
 * TradingView-style main chart: primary series (+ compare overlays) in pane 0, log volume histogram in pane 1,
 * deploy/config/incident markers on the primary series, crosshair legend.
 */
export default function MainChart({ series, style, markers, volume, unit }: {
  series: SeriesIn[]; style: ChartStyle; markers: Marker[]; volume: VolumeBucket[]; unit: string;
}) {
  const el = useRef<HTMLDivElement>(null);
  const chart = useRef<IChartApi | null>(null);
  const [legend, setLegend] = useState<{ time: string; values: { name: string; v: number | null; color: string }[] } | null>(null);

  useEffect(() => {
    if (!el.current) return;
    const c = createChart(el.current, {
      autoSize: true,
      layout: { background: { type: ColorType.Solid, color: "#131722" }, textColor: "#b2b5be", fontSize: 11,
        panes: { separatorColor: "#2a2e39", enableResize: true } },
      grid: { vertLines: { color: "#1e222d" }, horzLines: { color: "#1e222d" } },
      crosshair: { mode: CrosshairMode.Normal },
      rightPriceScale: { borderColor: "#2a2e39" },
      timeScale: { borderColor: "#2a2e39", timeVisible: true, secondsVisible: false },
    });
    chart.current = c;
    return () => { c.remove(); chart.current = null; };
  }, []);

  useEffect(() => {
    const c = chart.current;
    if (!c) return;
    const added = series.map((s, i) => {
      const color = PALETTE[i % PALETTE.length];
      const data = s.points.map(([t, v]) => ({ time: t as UTCTimestamp, value: v }));
      const primary = i === 0;
      const priceFormat = { type: "custom" as const, formatter: (p: number) => fmtValue(p, unit), minMove: 0.0001 };
      const api = primary && style === "area"
        ? c.addSeries(AreaSeries, { lineColor: color, topColor: "rgba(41,98,255,0.35)", bottomColor: "rgba(41,98,255,0.02)", lineWidth: 2, priceFormat })
        : primary && style === "baseline"
          ? c.addSeries(BaselineSeries, { baseValue: { type: "price", price: avg(s.points) }, topLineColor: "#f23645",
              topFillColor1: "rgba(242,54,69,0.28)", topFillColor2: "rgba(242,54,69,0.03)", bottomLineColor: "#089981",
              bottomFillColor1: "rgba(8,153,129,0.03)", bottomFillColor2: "rgba(8,153,129,0.28)", lineWidth: 2, priceFormat })
          : primary && style === "bars"
            ? c.addSeries(HistogramSeries, { color, priceFormat })
            : c.addSeries(LineSeries, { color, lineWidth: primary ? 2 : 1, priceFormat });
      api.setData(data);
      return { api, name: s.name, color };
    });
    if (added[0]) {
      const ms: SeriesMarker<Time>[] = markers
        .filter((m) => series[0].points.length && m.time >= series[0].points[0][0] - 60)
        .sort((a, b) => a.time - b.time)
        .map((m) => ({ time: m.time as UTCTimestamp, position: m.kind === "incident" ? "aboveBar" : "belowBar",
          color: MARK[m.kind].color, shape: MARK[m.kind].shape, text: m.text.slice(0, 24) }));
      createSeriesMarkers(added[0].api, ms);
    }
    const vol = volume.length ? [
      c.addSeries(HistogramSeries, { color: "#f2364588", priceFormat: { type: "volume" }, priceScaleId: "vol" }, 1),
      c.addSeries(HistogramSeries, { color: "#f7a60066", priceFormat: { type: "volume" }, priceScaleId: "vol" }, 1),
    ] : [];
    if (vol.length) {
      // stacked look: warning bar drawn as warning+error height behind the error bar
      vol[1].setData(volume.map((b) => ({ time: b.t as UTCTimestamp, value: (b.warning ?? 0) + (b.error ?? 0) })));
      vol[0].setData(volume.map((b) => ({ time: b.t as UTCTimestamp, value: b.error ?? 0 })));
      const panes = c.panes();
      panes[0]?.setStretchFactor(4);
      panes[1]?.setStretchFactor(1);
    }
    c.timeScale().fitContent();
    const onMove = (p: { time?: Time; seriesData: Map<unknown, unknown> }) => {
      if (!p.time) { setLegend(null); return; }
      setLegend({
        time: new Date((p.time as number) * 1000).toLocaleTimeString(),
        values: added.map((a) => {
          const d = p.seriesData.get(a.api) as { value?: number } | undefined;
          return { name: a.name, v: d?.value ?? null, color: a.color };
        }),
      });
    };
    c.subscribeCrosshairMove(onMove);
    return () => {
      c.unsubscribeCrosshairMove(onMove);
      [...added.map((a) => a.api), ...vol].forEach((s) => { try { c.removeSeries(s); } catch { /* already removed */ } });
    };
  }, [series, style, markers, volume, unit]);

  return (
    <div className="mainchart">
      <div className="legend">
        {(legend?.values ?? series.map((s, i) => ({ name: s.name, v: s.points.at(-1)?.[1] ?? null, color: PALETTE[i % 4] }))).map((x) => (
          <span key={x.name}><i style={{ background: x.color }} />{x.name} <b>{x.v === null ? "—" : fmtValue(x.v, unit)}</b></span>
        ))}
        {legend && <span className="muted">{legend.time}</span>}
      </div>
      <div ref={el} className="chart-host" />
    </div>
  );
}

const avg = (pts: [number, number][]) => (pts.length ? pts.reduce((a, [, v]) => a + v, 0) / pts.length : 0);

export function fmtValue(v: number, unit: string): string {
  if (unit === "%") return `${(v * 100).toFixed(v < 0.1 ? 2 : 1)}%`;
  if (unit === "ms") return v >= 1000 ? `${(v / 1000).toFixed(2)}s` : `${v.toFixed(v < 10 ? 1 : 0)}ms`;
  if (unit === "B") return v >= 1e9 ? `${(v / 1e9).toFixed(2)}GB` : `${(v / 1e6).toFixed(0)}MB`;
  if (Math.abs(v) >= 1000) return `${(v / 1000).toFixed(1)}k`;
  return v.toFixed(Math.abs(v) < 10 ? 2 : 1);
}

export const METRIC_UNIT: Record<string, string> = {
  error_rate: "%", availability: "%", cpu_utilization: "%", db_pool_utilization: "%", latency_p99_ms: "ms",
  db_connection_wait_ms: "ms", memory_bytes: "B",
};
