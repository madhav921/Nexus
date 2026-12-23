import { useEffect, useState } from "react";
import type { Evidence, Report } from "../api";
import { Badge, Card, KIND_LABEL, fmt } from "../components";
import sample from "../sample/investigation.json";
import { HypothesisCard, Overview } from "./IncidentDetail";

const report = sample.report as unknown as Report;
const evidence = Object.fromEntries((sample.evidence as unknown as Evidence[]).map((e) => [e.evidence_id, e]));

/** Says so when the live backend cannot be reached; never blocks rendering. */
export function BackendNotice() {
  const [down, setDown] = useState(false);
  useEffect(() => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => { setDown(true); ctrl.abort(); }, 10_000);
    fetch("/ready", { signal: ctrl.signal })
      .then((r) => { clearTimeout(timer); setDown(!r.ok); })
      .catch(() => { clearTimeout(timer); if (!ctrl.signal.aborted) setDown(true); });
    return () => { clearTimeout(timer); ctrl.abort(); };
  }, []);
  if (!down) return null;
  return (
    <div className="error" role="status" data-testid="backend-down">
      The live demo database is not reachable right now, so sign-in may fail. The sample investigation below still works.
    </div>
  );
}

/** Investigation bundled at build time: renders with no API call. */
export default function Sample() {
  const actions = report.remediation?.actions ?? [];
  return (
    <section className="sample" data-testid="sample-investigation" aria-label="Sample investigation">
      <div className="sample-label">
        <b>SAMPLE</b> Pre-computed by the Nexus engine from simulated telemetry ({sample.scenario.replaceAll("_", " ")}). Not live data and not a real incident.
      </div>
      <h1>{report.title}</h1>
      <div className="row">
        <Badge value={report.severity} /> <span className="muted">{report.domain} · {report.category.replaceAll("_", " ")} · {report.mode} · {sample.tool_calls} tool calls</span>
      </div>
      <Overview r={report} />
      {report.hypotheses.map((h, i) => <HypothesisCard key={h.hypothesis_id} h={h} rank={i + 1} ev={evidence} />)}
      <Card title={`Timeline (onset ${fmt(report.onset)})`}>
        <table><tbody>{report.timeline.map((t, i) => (
          <tr key={i}><td>{fmt(t.timestamp)}</td><td><span className="chip">{t.signal}</span></td><td>{t.service}</td><td>{t.label}</td><td className="muted">{KIND_LABEL[t.kind]}</td></tr>
        ))}</tbody></table>
      </Card>
      <Card title="Proposed remediation (needs human approval)">
        <ul>{actions.map((a) => <li key={a.action_id}><b>{a.action_type}</b> on {a.target} <Badge value={a.risk} /> {a.expected_result}</li>)}</ul>
      </Card>
    </section>
  );
}
