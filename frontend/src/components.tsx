import { useEffect, useState, type ReactNode } from "react";
import { api } from "./api";

export function useApi<T>(path: string | null, deps: unknown[] = []): { data: T | null; error: string | null; reload: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (!path) return;
    let alive = true;
    api<T>(path)
      .then((d) => alive && (setData(d), setError(null)))
      .catch((e: Error) => alive && setError(e.message));
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, tick, ...deps]);
  return { data, error, reload: () => setTick((t) => t + 1) };
}

const TONE: Record<string, string> = {
  sev1: "bad", sev2: "warn", sev3: "info", sev4: "muted", resolved: "good", recovered: "good", verified: "good",
  unresolved: "bad", not_recovered: "bad", awaiting_approval: "warn", pending: "warn", investigating: "info",
  high: "good", medium: "info", low: "warn", insufficient: "muted", rejected: "muted", supported: "good",
  needs_evidence: "warn", approved: "good", succeeded: "good", failed: "bad", partial: "warn", ok: "good",
  error: "bad", disabled: "muted", unreachable: "bad", degraded: "warn", completed: "good", running: "info",
  queued: "info", remediating: "info", cancelled: "muted", expired: "muted",
};

export function Badge({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="badge muted">—</span>;
  return <span className={`badge ${TONE[value] ?? "muted"}`}>{value.replaceAll("_", " ")}</span>;
}

export function Card({ title, children, actions }: { title?: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className="card">
      {(title || actions) && (
        <header>
          <h3>{title}</h3>
          <div>{actions}</div>
        </header>
      )}
      {children}
    </section>
  );
}

export function ErrorBox({ error }: { error: string | null }) {
  return error ? <div className="error">{error}</div> : null;
}

export const fmt = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : "—");

export const KIND_LABEL: Record<string, string> = {
  observed_fact: "observed fact", derived_correlation: "correlation", ai_hypothesis: "AI hypothesis",
  verified_conclusion: "verified", unknown: "unknown",
};
