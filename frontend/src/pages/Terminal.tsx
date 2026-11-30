import {
  ChartArea, ChartColumn, ChartLine, Flag, Maximize2, Minimize2, Play, Plus, Rocket, ScrollText, Siren, TrendingDown, TrendingUp, X,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { post, type Incident } from "../api";
import { Badge, useApi } from "../components";
import MainChart, { METRIC_UNIT, fmtValue, type ChartStyle, type Marker, type SeriesIn, type VolumeBucket } from "../components/MainChart";
import Sparkline from "../components/Sparkline";
import { qs, useTime } from "../time";

interface MetricCell { last: number | null; change_pct: number | null; anomalous: boolean; higher_is_worse: boolean; spark: number[] }
interface WatchRow { service: string; status: "critical" | "warning" | "ok" | "no_data"; anomalies: string[]; metrics: Record<string, MetricCell> }
interface Watchlist { services: WatchRow[]; summary: Record<string, number> }
interface Catalog { services: string[]; metrics: string[]; series: { metric: string; service: string | null }[] }
interface Events {
  changes: { change_id: string; timestamp: string; kind: string; service: string | null; description: string; version: string | null }[];
  incidents: { id: string; title: string; severity: string | null; status: string; onset: string; root_cause: string | null }[];
}
interface LogEvent { event_id: string; timestamp: string; service: string | null; severity: string | null; message: string; trace_id: string | null }

const MAIN_METRICS = ["latency_p99_ms", "error_rate", "request_rate", "availability", "cpu_utilization", "memory_bytes"];
const LABEL: Record<string, string> = { latency_p99_ms: "p99 latency", error_rate: "Error rate", request_rate: "Throughput",
  availability: "Availability", cpu_utilization: "CPU", memory_bytes: "Memory" };
const STATUS_COLOR = { critical: "#f23645", warning: "#f7a600", ok: "#089981", no_data: "#787b86" };
const SCENARIOS = ["database_connection_exhaustion", "deployment_regression", "service_crash", "memory_leak", "cache_failure",
  "dns_exfiltration", "brute_force", "healthy"];

export default function Terminal() {
  const t = useTime();
  const [params, setParams] = useSearchParams();
  const win = { start: t.start, end: t.end };
  const watch = useApi<Watchlist>(`/api/v1/observe/watchlist?${qs(win)}`, [t.tick]);
  const catalog = useApi<Catalog>(`/api/v1/observe/catalog?${qs(win)}`, [t.tick]);
  const rows = watch.data?.services ?? [];
  const allEvents = useApi<Events>(`/api/v1/observe/events?${qs(win)}`, [t.tick]);
  // root-cause candidates from completed investigations overlapping the window: "category @ component"
  const rca = useMemo(() => {
    const m = new Map<string, Events["incidents"][number]>();
    for (const i of allEvents.data?.incidents ?? []) {
      const comp = i.root_cause?.split(" @ ")[1];
      if (comp && comp !== "None" && !m.has(comp)) m.set(comp, i);
    }
    return m;
  }, [allEvents.data]);
  const defaultService = [...rca.keys()].find((c) => rows.some((r) => r.service === c)) ?? rows[0]?.service ?? null;
  const service = params.get("service") ?? defaultService;
  const [metric, setMetric] = useState("latency_p99_ms");
  const [style, setStyle] = useState<ChartStyle>("area");
  const [compare, setCompare] = useState<string[]>([]);
  const [focus, setFocus] = useState(false);
  const selected = rows.find((r) => r.service === service);
  const available = useMemo(() => {
    const m = new Set((catalog.data?.series ?? []).filter((s) => s.service === service).map((s) => s.metric));
    return [...MAIN_METRICS.filter((x) => m.has(x)), ...[...m].filter((x) => !MAIN_METRICS.includes(x)).sort()];
  }, [catalog.data, service]);
  useEffect(() => { if (available.length && !available.includes(metric)) setMetric(available[0]); }, [available, metric]);

  const svcs = service ? [service, ...compare.filter((c) => c !== service)] : [];
  const series = useApi<{ series: { service: string; points: [number, number][] }[] }>(
    service ? `/api/v1/observe/series?${qs({ ...win, metric, service: svcs, points: 240 })}` : null, [t.tick]);
  const events = useApi<Events>(service ? `/api/v1/observe/events?${qs({ ...win, service })}` : null, [t.tick]);
  const volume = useApi<{ buckets: VolumeBucket[] }>(service ? `/api/v1/observe/log-volume?${qs({ ...win, service, buckets: 120 })}` : null, [t.tick]);

  const chartSeries = useMemo<SeriesIn[]>(() => (series.data?.series ?? []).map((s) => ({ name: s.service, points: s.points })), [series.data]);
  const markers = useMemo<Marker[]>(() => [
    ...(events.data?.changes ?? []).map((c) => ({ time: Date.parse(c.timestamp) / 1000,
      kind: (c.kind === "deployment" ? "deploy" : c.kind === "config" ? "config" : c.kind === "feature_flag" ? "flag" : "other") as Marker["kind"],
      text: c.version ? `deploy ${c.version}` : c.kind })),
    ...(events.data?.incidents ?? []).map((i) => ({ time: Date.parse(i.onset) / 1000, kind: "incident" as const, text: i.severity ?? "incident" })),
  ], [events.data]);
  const vol = useMemo(() => volume.data?.buckets ?? [], [volume.data]);
  const unit = METRIC_UNIT[metric] ?? "";
  const select = (s: string) => { setParams({ service: s }); setCompare([]); };

  return (
    <div className={`terminal ${focus ? "focus" : ""}`}>
      <Ticker rows={rows} onPick={select} summary={watch.data?.summary ?? {}} />
      <section className="panel watch">
        <header><span>Services</span><span className="muted">{rows.length}</span></header>
        <div className="watch-head"><span>Service</span><span>Err %</span><span>p99</span><span /></div>
        <div className="watch-body">
          {rows.map((r) => <WatchItem key={r.service} r={r} rca={rca.has(r.service)} active={r.service === service} onClick={() => select(r.service)} />)}
          {!rows.length && <p className="muted pad">{watch.error ?? "No telemetry in this window. Start a demo incident →"}</p>}
        </div>
      </section>

      <section className="panel chart">
        <header className="chart-head">
          <div className="sym">
            <i className="dot" style={{ background: selected ? STATUS_COLOR[selected.status] : "#787b86" }} />
            <b>{service ?? "—"}</b>
            {selected && <span className={`pill ${selected.status}`}>{selected.status.replace("_", " ")}</span>}
            {selected?.anomalies.map((a) => <span key={a} className="pill warn-outline">{LABEL[a] ?? a} anomaly</span>)}
          </div>
          <div className="tabs-inline">
            {available.slice(0, 8).map((m) => (
              <button key={m} className={m === metric ? "on" : ""} onClick={() => setMetric(m)}>{LABEL[m] ?? m.replaceAll("_", " ")}</button>
            ))}
          </div>
          <div className="tools">
            {([["area", ChartArea], ["line", ChartLine], ["baseline", TrendingUp], ["bars", ChartColumn]] as const).map(([s, Icon]) => (
              <button key={s} className={`icon-btn ${style === s ? "on" : ""}`} title={`${s} chart`} aria-label={`${s} chart`} onClick={() => setStyle(s)}><Icon size={15} /></button>
            ))}
            <CompareMenu options={(catalog.data?.services ?? []).filter((s) => s !== service && !compare.includes(s))}
              onAdd={(s) => setCompare((c) => [...c, s].slice(0, 3))} />
            <button className="icon-btn" title={focus ? "Exit focus" : "Focus chart"} aria-label="Toggle focus" onClick={() => setFocus((f) => !f)}>
              {focus ? <Minimize2 size={15} /> : <Maximize2 size={15} />}
            </button>
          </div>
        </header>
        {service && rca.get(service) && (
          <Link to={`/incidents/${rca.get(service)!.id}`} className="rca-banner">
            <Siren size={13} /> Root-cause candidate from investigation: <b>{rca.get(service)!.root_cause?.split(" @ ")[0].replaceAll("_", " ")}</b>
            <span className="muted">— {rca.get(service)!.title}</span><span className="open">open incident →</span>
          </Link>
        )}
        {compare.length > 0 && (
          <div className="compare-chips">{compare.map((c) => (
            <span key={c} className="chip">{c}<button onClick={() => setCompare((x) => x.filter((y) => y !== c))} aria-label={`remove ${c}`}><X size={11} /></button></span>
          ))}</div>
        )}
        {service && chartSeries.length > 0
          ? <MainChart series={chartSeries} style={style} markers={markers} volume={vol} unit={unit} />
          : <div className="empty">{series.error ?? "Select a service"}</div>}
        <div className="legend-keys">
          <span><Rocket size={11} color="#2962ff" /> deploy</span><span><Flag size={11} color="#c158dc" /> config / flag</span>
          <span><Siren size={11} color="#f23645" /> incident onset</span><span><ScrollText size={11} color="#f23645" /> error / warning log volume</span>
        </div>
      </section>

      <SidePanel events={events.data} />

      <section className="stats-row">
        {["error_rate", "latency_p99_ms", "request_rate", "availability"].map((m) => <StatTile key={m} name={m} cell={selected?.metrics[m]} />)}
      </section>

      <LogsPanel service={service} />
    </div>
  );
}

function Ticker({ rows, onPick, summary }: { rows: WatchRow[]; onPick: (s: string) => void; summary: Record<string, number> }) {
  return (
    <div className="ticker">
      <div className="ticker-summary">
        <span className="crit">{summary.critical ?? 0} critical</span><span className="warn">{summary.warning ?? 0} warning</span>
        <span className="ok">{summary.ok ?? 0} healthy</span>
      </div>
      <div className="ticker-track">
        {rows.map((r) => {
          const e = r.metrics.error_rate;
          const up = (e?.change_pct ?? 0) > 0;
          return (
            <button key={r.service} onClick={() => onPick(r.service)} className="tick">
              <i className="dot" style={{ background: STATUS_COLOR[r.status] }} />{r.service}
              <b>{e?.last != null ? fmtValue(e.last, "%") : "—"}</b>
              {e?.change_pct != null && <span className={up ? "neg" : "pos"}>{up ? "▲" : "▼"}{Math.abs(e.change_pct).toFixed(0)}%</span>}
            </button>
          );
        })}
      </div>
    </div>
  );
}

function WatchItem({ r, active, rca, onClick }: { r: WatchRow; active: boolean; rca: boolean; onClick: () => void }) {
  const e = r.metrics.error_rate;
  const l = r.metrics.latency_p99_ms;
  return (
    <button className={`watch-row ${active ? "active" : ""}`} onClick={onClick}>
      <span className="name"><i className="dot" style={{ background: STATUS_COLOR[r.status] }} />{r.service}{rca && <em className="rca-tag" title="root-cause candidate">RCA</em>}</span>
      <span className={e?.anomalous ? "neg" : ""}>{e?.last != null ? fmtValue(e.last, "%") : "—"}</span>
      <span className={l?.anomalous ? "neg" : ""}>{l?.last != null ? fmtValue(l.last, "ms") : "—"}</span>
      <Sparkline values={(l ?? e)?.spark ?? []} color={STATUS_COLOR[r.status]} width={64} height={22} />
    </button>
  );
}

function StatTile({ name, cell }: { name: string; cell?: MetricCell }) {
  const unit = METRIC_UNIT[name] ?? "";
  const ch = cell?.change_pct ?? null;
  const bad = ch !== null && (cell?.higher_is_worse ? ch > 5 : ch < -5);
  const good = ch !== null && (cell?.higher_is_worse ? ch < -5 : ch > 5);
  return (
    <div className={`stat-tile ${cell?.anomalous ? "anomalous" : ""}`}>
      <div className="stat-label">{LABEL[name]}</div>
      <div className="stat-value">{cell?.last != null ? fmtValue(cell.last, unit) : "—"}</div>
      <div className={`stat-delta ${bad ? "neg" : good ? "pos" : "muted"}`}>
        {ch === null ? "no prior window" : <>{ch > 0 ? <TrendingUp size={12} /> : <TrendingDown size={12} />} {ch > 0 ? "+" : ""}{ch}% vs previous window</>}
      </div>
      <Sparkline values={cell?.spark ?? []} color={cell?.anomalous ? "#f23645" : "#2962ff"} width={220} height={34} />
    </div>
  );
}

function CompareMenu({ options, onAdd }: { options: string[]; onAdd: (s: string) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="menu">
      <button className="icon-btn" title="Compare with another service" aria-label="Compare" onClick={() => setOpen((o) => !o)}><Plus size={15} /></button>
      {open && (
        <ul className="menu-list">
          {options.map((o) => <li key={o}><button onClick={() => { onAdd(o); setOpen(false); }}>{o}</button></li>)}
          {!options.length && <li className="muted">No other services</li>}
        </ul>
      )}
    </div>
  );
}

function SidePanel({ events }: { events: Events | null }) {
  const t = useTime();
  const open = useApi<{ items: Incident[] }>("/api/v1/incidents?limit=15", [t.tick]);
  const navigate = useNavigate();
  const [scenario, setScenario] = useState(SCENARIOS[0]);
  const [busy, setBusy] = useState(false);
  return (
    <section className="panel side">
      <header><span>Incidents</span><Link to="/incidents" className="muted">all</Link></header>
      <ul className="feed">
        {(open.data?.items ?? []).map((i) => (
          <li key={i.id}><Link to={`/incidents/${i.id}`}>
            <div className="feed-top"><Badge value={i.severity} /> <Badge value={i.status} /></div>
            <div className="feed-title">{i.title}</div>
            <div className="muted small">{i.category ? i.category.replaceAll("_", " ") : "uncategorised"} · {new Date(i.created_at).toLocaleTimeString()}</div>
          </Link></li>
        ))}
        {open.data?.items.length === 0 && <li className="muted pad">No incidents.</li>}
      </ul>
      <header><span>Changes in window</span></header>
      <ul className="feed compact">
        {(events?.changes ?? []).slice(-8).reverse().map((c) => (
          <li key={c.change_id}><Rocket size={12} color="#2962ff" /> <span className="small">{new Date(c.timestamp).toLocaleTimeString()}</span> {c.description}</li>
        ))}
        {!events?.changes.length && <li className="muted small">No deploys or config changes for this service.</li>}
      </ul>
      <div className="demo-box">
        <div className="muted small">Fault-injection demo</div>
        <div className="row">
          <select value={scenario} onChange={(e) => setScenario(e.target.value)}>{SCENARIOS.map((s) => <option key={s}>{s}</option>)}</select>
          <button disabled={busy} className="icon-text" onClick={async () => {
            setBusy(true);
            try { const inc = await post<Incident>("/api/v1/incidents/demo", { scenario }); t.bump(); navigate(`/incidents/${inc.id}`); }
            finally { setBusy(false); }
          }}><Play size={13} /> {busy ? "Generating…" : "Run"}</button>
        </div>
      </div>
    </section>
  );
}

function LogsPanel({ service }: { service: string | null }) {
  const t = useTime();
  const [sev, setSev] = useState("40");
  const [q, setQ] = useState("");
  const [applied, setApplied] = useState("");
  const logs = useApi<{ events: LogEvent[]; total_scanned: number }>(
    `/api/v1/observe/logs?${qs({ start: t.start, end: t.end, service, min_severity: sev, q: applied, limit: 150 })}`, [t.tick]);
  return (
    <section className="panel logs">
      <header>
        <span><ScrollText size={13} /> Logs {service ? `· ${service}` : ""}</span>
        <div className="row">
          <select value={sev} onChange={(e) => setSev(e.target.value)} aria-label="Minimum severity">
            <option value="">all levels</option><option value="30">warning+</option><option value="40">error+</option>
          </select>
          <input placeholder="filter text, Enter" value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Enter" && setApplied(q)} />
        </div>
      </header>
      <div className="log-body">
        {(logs.data?.events ?? []).map((e) => (
          <div key={e.event_id} className={`log-line lvl-${(e.severity ?? "none").toLowerCase()}`}>
            <span className="ts">{new Date(e.timestamp).toLocaleTimeString()}</span>
            <span className="lvl">{e.severity ?? "-"}</span>
            <span className="svc">{e.service}</span>
            <span className="msg">{e.message}</span>
          </div>
        ))}
        {logs.data?.events.length === 0 && <p className="muted pad">No matching log lines in this window.</p>}
      </div>
    </section>
  );
}
