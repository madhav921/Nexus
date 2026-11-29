import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { post, type Incident, type Page } from "../api";
import { Badge, Card, ErrorBox, fmt, useApi } from "../components";

export default function Incidents() {
  const [status, setStatus] = useState("");
  const [q, setQ] = useState("");
  const [offset, setOffset] = useState(0);
  const params = new URLSearchParams({ limit: "25", offset: String(offset), ...(status && { status }), ...(q && { q }) });
  const { data, error, reload } = useApi<Page<Incident>>(`/api/v1/incidents?${params}`);
  const [form, setForm] = useState({ title: "", services: "", minutes: "60" });
  const [err, setErr] = useState<string | null>(null);
  const create = async (e: FormEvent) => {
    e.preventDefault();
    const end = new Date();
    const start = new Date(end.getTime() - Number(form.minutes) * 60000);
    try {
      await post("/api/v1/incidents", {
        title: form.title, window_start: start.toISOString(), window_end: end.toISOString(),
        services: form.services.split(",").map((s) => s.trim()).filter(Boolean),
      });
      setForm({ title: "", services: "", minutes: "60" });
      reload();
    } catch (ex) {
      setErr((ex as Error).message);
    }
  };
  return (
    <>
      <h1>Incidents</h1>
      <ErrorBox error={error ?? err} />
      <Card title="Report an incident (starts an investigation over your ingested telemetry)">
        <form className="row" onSubmit={create}>
          <input placeholder="Title, e.g. Checkout 5xx spike" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} required minLength={3} />
          <input placeholder="Services hint (comma separated)" value={form.services} onChange={(e) => setForm({ ...form, services: e.target.value })} />
          <select value={form.minutes} onChange={(e) => setForm({ ...form, minutes: e.target.value })}>
            {["15", "30", "60", "180", "720"].map((m) => <option key={m} value={m}>last {m} min</option>)}
          </select>
          <button type="submit">Create & investigate</button>
        </form>
      </Card>
      <Card title={`All incidents (${data?.total ?? 0})`} actions={
        <div className="row">
          <input placeholder="Search" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} />
          <select value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }}>
            {["", "open", "investigating", "awaiting_approval", "investigated", "resolved", "unresolved"].map((s) => <option key={s} value={s}>{s || "any status"}</option>)}
          </select>
        </div>}>
        <table>
          <thead><tr><th>Incident</th><th>Severity</th><th>Status</th><th>Domain</th><th>Category</th><th>Window</th></tr></thead>
          <tbody>
            {data?.items.map((i) => (
              <tr key={i.id}>
                <td><Link to={`/incidents/${i.id}`}>{i.title}</Link></td><td><Badge value={i.severity} /></td>
                <td><Badge value={i.status} /></td><td>{i.domain ?? "—"}</td><td>{i.category ?? "—"}</td>
                <td>{fmt(i.window_start)} → {fmt(i.window_end)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="row">
          <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 25))}>Previous</button>
          <button disabled={!data || offset + 25 >= data.total} onClick={() => setOffset(offset + 25)}>Next</button>
        </div>
      </Card>
    </>
  );
}
