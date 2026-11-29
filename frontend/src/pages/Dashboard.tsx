import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { post, type Action, type Incident, type Page } from "../api";
import { Badge, Card, ErrorBox, fmt, useApi } from "../components";

const SCENARIOS = [
  "database_connection_exhaustion", "deployment_regression", "service_crash", "memory_leak", "cache_failure",
  "dns_exfiltration", "brute_force", "port_scan", "healthy",
];

export default function Dashboard() {
  const { data, error, reload } = useApi<Page<Incident>>("/api/v1/incidents?limit=100");
  const pending = useApi<Action[]>("/api/v1/remediations?status=pending");
  const [scenario, setScenario] = useState(SCENARIOS[0]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const navigate = useNavigate();
  const items = data?.items ?? [];
  const count = (f: (i: Incident) => boolean) => items.filter(f).length;
  const startDemo = async () => {
    setBusy(true);
    setErr(null);
    try {
      const inc = await post<Incident>("/api/v1/incidents/demo", { scenario });
      navigate(`/incidents/${inc.id}`);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
      reload();
    }
  };
  return (
    <>
      <h1>Dashboard</h1>
      <ErrorBox error={error ?? err} />
      <div className="stats">
        <div className="stat"><b>{count((i) => !["resolved", "closed"].includes(i.status))}</b>open</div>
        <div className="stat"><b>{count((i) => i.severity === "sev1" || i.severity === "sev2")}</b>sev1–2</div>
        <div className="stat"><b>{count((i) => i.status === "investigating")}</b>investigating</div>
        <div className="stat"><b>{pending.data?.length ?? 0}</b>awaiting approval</div>
        <div className="stat"><b>{count((i) => i.status === "resolved")}</b>verified resolved</div>
      </div>
      <Card title="Demo environment" actions={null}>
        <p className="muted">
          Injects a fault into simulated Astronomy-Shop-style telemetry (logs, metrics, traces, changes, Zeek/Suricata)
          and opens a symptom-level incident. Nexus is not told the cause.
        </p>
        <div className="row">
          <select value={scenario} onChange={(e) => setScenario(e.target.value)}>
            {SCENARIOS.map((s) => <option key={s}>{s}</option>)}
          </select>
          <button disabled={busy} onClick={startDemo}>{busy ? "Generating…" : "Start demo incident"}</button>
        </div>
      </Card>
      <Card title="Recent incidents">
        <table>
          <thead><tr><th>Incident</th><th>Severity</th><th>Status</th><th>Category</th><th>Created</th></tr></thead>
          <tbody>
            {items.slice(0, 10).map((i) => (
              <tr key={i.id}>
                <td><Link to={`/incidents/${i.id}`}>{i.title}</Link></td>
                <td><Badge value={i.severity} /></td><td><Badge value={i.status} /></td>
                <td>{i.category ?? "—"}</td><td>{fmt(i.created_at)}</td>
              </tr>
            ))}
            {!items.length && <tr><td colSpan={5} className="muted">No incidents yet.</td></tr>}
          </tbody>
        </table>
      </Card>
    </>
  );
}
