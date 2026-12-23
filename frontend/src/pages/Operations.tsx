import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, post, type Action, type Json } from "../api";
import { Badge, Card, ErrorBox, fmt, useApi } from "../components";

type RemediationRow = Action & { id: string; incident_id: string; created_at: string };

export function Approvals() {
  const { data, error, reload } = useApi<RemediationRow[]>("/api/v1/remediations?status=pending");
  const [err, setErr] = useState<string | null>(null);
  const decide = async (id: string, approve: boolean) => {
    try {
      await post(`/api/v1/remediations/${id}/${approve ? "approve" : "reject"}`, { reason: "approvals page" });
      reload();
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  return (
    <>
      <h1>Remediation approvals</h1>
      <ErrorBox error={error ?? err} />
      <Card title="Pending actions (only admins can decide; nothing executes without approval)">
        <table><thead><tr><th>Action</th><th>Target</th><th>Risk</th><th>Expected result</th><th>Incident</th><th>Proposed</th><th /></tr></thead><tbody>
          {data?.map((a) => (
            <tr key={a.id}><td>{a.action_type}</td><td>{a.target}</td><td><Badge value={a.risk} /></td><td>{a.expected_result}</td>
              <td><Link to={`/incidents/${a.incident_id}`}>open</Link></td><td>{fmt(a.created_at)}</td>
              <td className="row"><button onClick={() => decide(a.id, true)}>Approve</button><button className="secondary" onClick={() => decide(a.id, false)}>Reject</button></td></tr>
          ))}
          {data?.length === 0 && <tr><td colSpan={7} className="muted">Nothing awaiting approval.</td></tr>}
        </tbody></table>
      </Card>
    </>
  );
}

interface Finding { kind: string; confirmed: boolean; summary: string; src: string | null; score: number; event_ids: string[] }
interface NetOut { events_scanned: number; findings: Finding[]; cross_sensor_flows: number }

export function Network() {
  const [hours, setHours] = useState(1);
  const [data, setData] = useState<Record<string, NetOut> | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const run = async () => {
    const end = new Date();
    const start = new Date(end.getTime() - hours * 3600_000);
    try {
      setData(await api(`/api/v1/network/findings?start=${start.toISOString()}&end=${end.toISOString()}`));
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  // eslint-disable-next-line react-hooks/exhaustive-deps -- first load only; the button re-runs it
  useEffect(() => { void run(); }, []);
  return (
    <>
      <h1>Network traffic findings</h1>
      <ErrorBox error={err} />
      <Card title="Analyse Zeek and Suricata telemetry" actions={<div className="row">
        <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>{[1, 6, 24, 72].map((h) => <option key={h} value={h}>last {h}h</option>)}</select>
        <button onClick={run}>Analyse</button></div>}>
        <p className="muted">Confirmed signature alerts are distinguished from heuristic indicators. IP reputation is never assumed.</p>
        {data && Object.entries(data).map(([tool, out]) => (
          <div key={tool}>
            <h4>{tool} — {out.events_scanned} events, {out.cross_sensor_flows} flows seen by both sensors (Community ID)</h4>
            <table><tbody>{out.findings.map((f, i) => (
              <tr key={i}><td><Badge value={f.confirmed ? "confirmed" : "heuristic"} /></td><td><span className="chip">{f.kind}</span></td><td>{f.src}</td><td>{f.summary}</td><td>{f.score}</td></tr>
            ))}{!out.findings.length && <tr><td className="muted">No findings.</td></tr>}</tbody></table>
          </div>
        ))}
      </Card>
    </>
  );
}

interface Search { incidents: { incident_ref: string; title: string; root_cause_category: string | null; resolution: string | null; score: number; source: string }[]; runbooks: { title: string; source: string; text: string; score: number }[] }

export function Knowledge() {
  const [q, setQ] = useState("connection pool timeout");
  const [res, setRes] = useState<Search | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const docs = useApi<Json[]>("/api/v1/knowledge/documents");
  const search = async () => {
    try {
      setRes(await api(`/api/v1/knowledge/search?q=${encodeURIComponent(q)}&k=5`));
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  return (
    <>
      <h1>Historical incident search</h1>
      <ErrorBox error={err ?? docs.error} />
      <Card title="Hybrid search (semantic + keyword) with source attribution" actions={
        <button className="secondary" onClick={async () => { await post("/api/v1/knowledge/seed"); docs.reload(); }}>Load sample knowledge</button>}>
        <div className="row"><input value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Enter" && search()} /><button onClick={search}>Search</button></div>
        {res && <>
          <h4>Incidents</h4>
          <ul>{res.incidents.map((i) => <li key={i.incident_ref}><b>{i.incident_ref}</b> {i.title} <span className="chip">{i.root_cause_category}</span> — {i.resolution} <span className="muted">{i.source}</span></li>)}</ul>
          <h4>Runbooks</h4>
          {res.runbooks.map((r, i) => <details key={i}><summary>{r.title} <span className="muted">{r.source}</span></summary><pre>{r.text}</pre></details>)}
        </>}
      </Card>
      <Card title={`Knowledge documents (${docs.data?.length ?? 0})`}>
        <ul>{docs.data?.map((d) => <li key={String(d.id)}>{String(d.title)} <span className="chip">{String(d.doc_type)}</span> <span className="muted">{String(d.source)}</span></li>)}</ul>
      </Card>
    </>
  );
}

export function Integrations() {
  const list = useApi<Json[]>("/api/v1/integrations");
  const health = useApi<Json[]>("/api/v1/integrations/health");
  return (
    <>
      <h1>Integration health</h1>
      <ErrorBox error={list.error ?? health.error} />
      <Card title="Health" actions={<button onClick={health.reload}>Refresh</button>}>
        <table><tbody>{health.data?.map((h) => <tr key={String(h.name)}><td>{String(h.name)}</td><td><Badge value={String(h.status)} /></td><td className="muted">{String(h.detail ?? h.http ?? "")}</td></tr>)}</tbody></table>
      </Card>
      <Card title="Configured sources and backends">
        <table><thead><tr><th>Name</th><th>Kind</th><th>Enabled</th><th>Details</th></tr></thead><tbody>
          {list.data?.map((i) => <tr key={String(i.name) + String(i.kind)}><td>{String(i.name)}</td><td>{String(i.kind)}</td><td><Badge value={i.enabled ? "ok" : "disabled"} /></td><td className="muted">{String(i.description ?? i.url ?? i.model ?? "")}</td></tr>)}
        </tbody></table>
      </Card>
    </>
  );
}

interface EvalRun { id: string; status: string; created_at: string; error: string | null; results: { summary?: Record<string, Record<string, number | null>>; disclaimer?: string } | null }

const METRICS = ["root_cause_top1", "root_cause_recall_at_3", "mrr", "classification_accuracy", "evidence_precision",
  "unsupported_causal_attribution_rate", "false_positive_rate", "retrieval_recall_at_5", "remediation_verification_success",
  "latency_p50_s", "tokens_per_investigation"];

export function Evaluations() {
  const { data, error, reload } = useApi<EvalRun[]>("/api/v1/evaluations");
  const [err, setErr] = useState<string | null>(null);
  const run = async () => {
    try {
      await post("/api/v1/evaluations/run", {});
      reload();
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  const latest = data?.find((r) => r.status === "completed");
  const summary = latest?.results?.summary ?? {};
  return (
    <>
      <h1>Evaluation dashboard</h1>
      <ErrorBox error={error ?? err} />
      <Card title="Benchmark runs" actions={<><button onClick={run}>Run benchmark</button> <button className="secondary" onClick={reload}>Refresh</button></>}>
        <table><tbody>{data?.map((r) => <tr key={r.id}><td>{fmt(r.created_at)}</td><td><Badge value={r.status} /></td><td className="muted">{r.error}</td></tr>)}</tbody></table>
      </Card>
      {latest && (
        <Card title={`Latest results (${fmt(latest.created_at)})`}>
          <p className="muted">{latest.results?.disclaimer}</p>
          <table><thead><tr><th>Metric</th>{Object.keys(summary).map((a) => <th key={a}>{a}</th>)}</tr></thead><tbody>
            {METRICS.map((m) => <tr key={m}><td>{m}</td>{Object.keys(summary).map((a) => <td key={a}>{String(summary[a][m] ?? "—")}</td>)}</tr>)}
          </tbody></table>
        </Card>
      )}
    </>
  );
}

export function Settings() {
  const me = useApi<Json>("/api/v1/auth/me");
  const list = useApi<Json[]>("/api/v1/integrations");
  const llm = list.data?.find((i) => i.name === "llm");
  return (
    <>
      <h1>Settings</h1>
      <Card title="Account"><p>Role: <b>{String(me.data?.role ?? "")}</b> · Tenant: <code>{String(me.data?.tenant_id ?? "")}</code></p></Card>
      <Card title="Model providers">
        <p>Investigation model: <b>{String(llm?.model ?? "—")}</b> · Embeddings: <b>{String(llm?.embedding ?? "—")}</b></p>
        <p className="muted">Providers are configured with environment variables (NEXUS_INVESTIGATION_MODEL, NEXUS_CLASSIFICATION_MODEL,
          NEXUS_EMBEDDING_MODEL, NEXUS_FALLBACK_MODELS and provider API keys). With no model configured Nexus runs in deterministic mode.
          Secrets are never shown in the UI.</p>
      </Card>
    </>
  );
}
