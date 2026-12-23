import { useEffect, useMemo, useState } from "react";
import { useParams } from "react-router-dom";
import { api, post, streamEvents, type Action, type Evidence, type Hypothesis, type Incident, type Page, type Report } from "../api";
import { Badge, Card, ErrorBox, KIND_LABEL, fmt, useApi } from "../components";
import Topology from "./Topology";

interface Investigation {
  id: string; status: string; stage: string | null; tool_calls: number; mode: string; error: string | null;
  attempts: number; created_at: string; finished_at: string | null;
}
const TABS = ["Overview", "Hypotheses", "Timeline", "Evidence", "Topology", "Remediation"] as const;

export default function IncidentDetail() {
  const { id } = useParams();
  const [tab, setTab] = useState<(typeof TABS)[number]>("Overview");
  const [tick, setTick] = useState(0);
  const inc = useApi<Incident>(`/api/v1/incidents/${id}`, [tick]);
  const invs = useApi<Investigation[]>(`/api/v1/incidents/${id}/investigations`, [tick]);
  const report = useApi<Report>(inc.data?.has_report ? `/api/v1/incidents/${id}/report` : null, [tick, inc.data?.status]);
  const evidence = useApi<Page<Evidence>>(inc.data?.has_report ? `/api/v1/incidents/${id}/evidence?limit=200` : null, [tick, inc.data?.status]);
  const latest = invs.data?.[0];
  const [progress, setProgress] = useState<{ stage: string; message: string }[]>([]);

  useEffect(() => {
    if (!latest || !["queued", "running"].includes(latest.status)) return;
    const ctrl = new AbortController();
    setProgress([]);
    streamEvents(`/api/v1/investigations/${latest.id}/events`, (ev, data) => {
      if (ev === "progress") setProgress((p) => [...p, data as { stage: string; message: string }]);
      if (ev === "status") setTick((t) => t + 1);
    }, ctrl.signal).catch(() => undefined);
    return () => ctrl.abort();
  }, [latest?.id, latest?.status]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (latest && ["queued", "running"].includes(latest.status)) {
      const t = setInterval(() => setTick((x) => x + 1), 4000);
      return () => clearInterval(t);
    }
  }, [latest]);

  const evById = useMemo(() => Object.fromEntries((evidence.data?.items ?? []).map((e) => [e.evidence_id, e])), [evidence.data]);
  const r = report.data;
  if (!inc.data) return <ErrorBox error={inc.error} />;
  return (
    <>
      <h1>{inc.data.title}</h1>
      <div className="row">
        <Badge value={inc.data.severity} /> <Badge value={inc.data.status} /> <span className="muted">{inc.data.domain} · {inc.data.category ?? "uncategorised"}</span>
        {latest && <span className="muted">investigation {latest.status} · {latest.mode} · {latest.tool_calls} tool calls</span>}
        {latest && ["failed", "cancelled", "completed"].includes(latest.status) && (
          <button onClick={async () => { await post("/api/v1/investigations", { incident_id: id }); setTick((t) => t + 1); }}>Re-investigate</button>
        )}
      </div>
      {latest?.error && <div className="error">{latest.error}</div>}
      {progress.length > 0 && (
        <Card title="Live investigation progress">
          <ol className="progress">{progress.map((p, i) => <li key={i}><b>{p.stage}</b> {p.message}</li>)}</ol>
        </Card>
      )}
      {!r && <p className="muted">No report yet.</p>}
      {r && (
        <>
          <div className="tabs">{TABS.map((t) => <button key={t} className={t === tab ? "active" : ""} onClick={() => setTab(t)}>{t}</button>)}</div>
          {tab === "Overview" && <Overview r={r} />}
          {tab === "Hypotheses" && r.hypotheses.map((h, i) => <HypothesisCard key={h.hypothesis_id} h={h} rank={i + 1} ev={evById} />)}
          {tab === "Timeline" && (
            <Card title={`Timeline (onset ${fmt(r.onset)})`}>
              <table><tbody>{r.timeline.map((t, i) => (
                <tr key={i}><td>{fmt(t.timestamp)}</td><td><span className="chip">{t.signal}</span></td><td>{t.service}</td><td>{t.label}</td><td className="muted">{KIND_LABEL[t.kind]}</td></tr>
              ))}</tbody></table>
            </Card>
          )}
          {tab === "Evidence" && <EvidenceExplorer items={evidence.data?.items ?? []} />}
          {tab === "Topology" && inc.data && <Topology start={inc.data.window_start} end={inc.data.window_end} affected={r.affected_services} root={r.top_hypothesis?.component ?? null} />}
          {tab === "Remediation" && <Remediation r={r} awaiting={latest?.status === "awaiting_approval"} onChange={() => setTick((t) => t + 1)} />}
        </>
      )}
      {(invs.data?.length ?? 0) > 0 && <History items={invs.data ?? []} />}
    </>
  );
}

export function Overview({ r }: { r: Report }) {
  return (
    <>
      <Card title="Summary"><p>{r.summary}</p>
        <p className="muted">Affected: {r.affected_services.join(", ") || "—"} · Downstream symptoms: {r.symptom_services.join(", ") || "—"} · Mode: {r.mode}</p>
      </Card>
      {r.verification && <Card title="Recovery verification"><Badge value={r.verification.outcome} /> {r.verification.summary}</Card>}
      {r.preceding_changes.length > 0 && <Card title="Changes before onset (correlation only)"><ul>{r.preceding_changes.map((c) => <li key={c}>{c}</li>)}</ul></Card>}
      <Card title="Similar historical incidents"><ul>{r.similar_incidents.map((s) => (
        <li key={s.incident_ref}><b>{s.incident_ref}</b> {s.title} — <span className="chip">{s.root_cause_category}</span> {s.resolution}</li>
      ))}</ul></Card>
      <Card title="Unknowns & caveats"><ul>{[...r.unknowns, ...r.caveats].map((u) => <li key={u}>{u}</li>)}</ul></Card>
    </>
  );
}

export function HypothesisCard({ h, rank, ev }: { h: Hypothesis; rank: number; ev: Record<string, Evidence> }) {
  const list = (ids: string[]) => <ul>{ids.map((id) => <li key={id}><code>{id}</code> {ev[id] ? <><span className="chip">{ev[id].signal}</span> {ev[id].summary}</> : <span className="muted">(not loaded)</span>}</li>)}</ul>;
  return (
    <Card title={`${rank}. ${h.category.replaceAll("_", " ")} @ ${h.component}`} actions={<><Badge value={h.status} /> <Badge value={h.confidence} /> <span className="muted">score {h.support_score} (heuristic, uncalibrated) · {KIND_LABEL[h.kind]}</span></>}>
      <p>{h.description}</p>
      {h.supporting_evidence.length > 0 && <><h4>Supporting evidence</h4>{list(h.supporting_evidence)}</>}
      {h.contradicting_evidence.length > 0 && <><h4>Contradicting evidence</h4>{list(h.contradicting_evidence)}</>}
      {h.missing_evidence.length > 0 && <p><b>Missing:</b> {h.missing_evidence.join("; ")}</p>}
      {h.next_action && <p><b>Next action:</b> {h.next_action}</p>}
    </Card>
  );
}

function EvidenceExplorer({ items }: { items: Evidence[] }) {
  const [signal, setSignal] = useState("");
  const [hideNormal, setHideNormal] = useState(true);
  const shown = items.filter((e) => (!signal || e.signal === signal) && (!hideNormal || !e.tags.some((t) => t.endsWith(":normal"))));
  return (
    <Card title={`Evidence (${shown.length}/${items.length})`} actions={<div className="row">
      <select value={signal} onChange={(e) => setSignal(e.target.value)}>{["", "log", "metric", "trace", "change", "network", "historical"].map((s) => <option key={s} value={s}>{s || "all signals"}</option>)}</select>
      <label className="inline"><input type="checkbox" checked={hideNormal} onChange={(e) => setHideNormal(e.target.checked)} /> hide normal checks</label></div>}>
      <table><thead><tr><th>Signal</th><th>Kind</th><th>Service/host</th><th>Summary</th><th>References</th></tr></thead><tbody>
        {shown.map((e) => (
          <tr key={e.evidence_id}><td><span className="chip">{e.signal}</span></td><td className="muted">{KIND_LABEL[e.kind]}</td><td>{e.service}</td>
            <td>{e.summary}<div className="tags">{e.tags.map((t) => <span key={t} className="tag">{t}</span>)}</div></td>
            <td className="refs">{e.references.slice(0, 3).map((r) => <code key={r}>{r}</code>)}{e.references.length > 3 && <span className="muted"> +{e.references.length - 3}</span>}</td></tr>
        ))}</tbody></table>
    </Card>
  );
}

function History({ items }: { items: Investigation[] }) {
  return (
    <Card title={`Investigation history (${items.length})`}>
      <table><thead><tr><th>Started</th><th>Finished</th><th>Status</th><th>Stage</th><th>Mode</th><th>Tool calls</th><th>Attempts</th><th>Error</th></tr></thead><tbody>
        {items.map((i) => (
          <tr key={i.id} data-testid="investigation-row"><td>{fmt(i.created_at)}</td><td>{i.finished_at ? fmt(i.finished_at) : "—"}</td><td><Badge value={i.status} /></td>
            <td className="muted">{i.stage ?? "—"}</td><td>{i.mode}</td><td>{i.tool_calls}</td><td>{i.attempts}</td><td className="muted">{i.error ?? ""}</td></tr>
        ))}</tbody></table>
    </Card>
  );
}

function Remediation({ r, awaiting, onChange }: { r: Report; awaiting: boolean; onChange: () => void }) {
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const decide = async (a: Action, approve: boolean) => {
    setBusy(true);
    try {
      await api(`/api/v1/remediations/${a.action_id}/${approve ? "approve" : "reject"}`, { method: "POST", body: JSON.stringify({ reason: "decided in UI" }) });
      onChange();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const actions = r.remediation?.actions ?? [];
  return (
    <Card title="Remediation plan — every action requires explicit approval (admin)">
      <ErrorBox error={err} />
      {r.remediation?.notes.map((n) => <p key={n} className="muted">{n}</p>)}
      {awaiting
        ? <p className="muted">The first approval resumes the investigation; actions still undecided then expire and are never executed.</p>
        : <p className="muted">The investigation is not awaiting approval, so these actions can no longer be decided here.</p>}
      <table><thead><tr><th>Action</th><th>Target</th><th>Risk</th><th>Preconditions</th><th>Expected result</th><th>Approval</th><th>Execution</th><th /></tr></thead><tbody>
        {actions.map((a) => (
          <tr key={a.action_id}><td>{a.action_type}</td><td>{a.target}</td><td><Badge value={a.risk} /></td><td>{a.preconditions.join("; ")}</td><td>{a.expected_result}</td>
            <td><Badge value={a.approval_status} /></td><td><Badge value={a.execution_status} /></td>
            <td>{awaiting && a.approval_status === "pending" && <div className="row"><button disabled={busy} onClick={() => decide(a, true)}>Approve</button><button className="secondary" disabled={busy} onClick={() => decide(a, false)}>Reject</button></div>}</td></tr>
        ))}</tbody></table>
      {r.verification && <p><b>Verification:</b> <Badge value={r.verification.outcome} /> {r.verification.summary}</p>}
    </Card>
  );
}
