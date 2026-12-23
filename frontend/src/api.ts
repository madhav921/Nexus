// Thin typed API client. Access tokens live in memory; the refresh token in sessionStorage
// (cleared when the tab closes). On 401 the client rotates the refresh token once and retries.

export type Json = Record<string, unknown>;

let accessToken: string | null = null;
const REFRESH_KEY = "nexus.refresh";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export function isLoggedIn(): boolean {
  return accessToken !== null || sessionStorage.getItem(REFRESH_KEY) !== null;
}

function storeTokens(t: { access_token: string; refresh_token: string }) {
  accessToken = t.access_token;
  sessionStorage.setItem(REFRESH_KEY, t.refresh_token);
}

let inflight: Promise<boolean> | null = null;

// Single-flight: concurrent callers share one rotation. Rotating the same refresh token twice would be
// detected server-side as token reuse and revoke the session.
function refresh(): Promise<boolean> {
  inflight ??= doRefresh().finally(() => {
    inflight = null;
  });
  return inflight;
}

async function doRefresh(): Promise<boolean> {
  const rt = sessionStorage.getItem(REFRESH_KEY);
  if (!rt) return false;
  const r = await fetch("/api/v1/auth/refresh", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: rt }),
  });
  if (!r.ok) {
    // Only a rejected token ends the session; an unavailable database (503) must not sign the user out.
    if (r.status < 500) {
      sessionStorage.removeItem(REFRESH_KEY);
      accessToken = null;
    }
    return false;
  }
  storeTokens(await r.json());
  return true;
}

const TRANSIENT = new Set([502, 503, 504]);
const sleep = (ms: number) => new Promise((res) => setTimeout(res, ms));

export async function api<T = unknown>(path: string, init: RequestInit = {}, retry = true): Promise<T> {
  if (!accessToken && retry) await refresh();
  const headers = new Headers(init.headers);
  if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);
  if (init.body && !(init.body instanceof FormData)) headers.set("Content-Type", "application/json");
  const idempotent = (init.method ?? "GET").toUpperCase() === "GET";
  let r = await fetch(path, { ...init, headers });
  // Serverless cold starts / a briefly saturated database: retry safe reads once with jitter.
  if (idempotent && TRANSIENT.has(r.status)) {
    await sleep(500 + Math.random() * 700);
    r = await fetch(path, { ...init, headers });
  }
  if (r.status === 401 && retry && (await refresh())) return api<T>(path, init, false);
  if (!r.ok) {
    let msg = r.statusText;
    try {
      const err = (await r.json()).error;
      msg = err?.message ?? msg;
      if (r.status >= 500 && err?.request_id) msg = `${msg} (ref ${String(err.request_id).slice(0, 8)}) — try again`;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(r.status, msg);
  }
  return (r.status === 204 ? undefined : await r.json()) as T;
}

export const post = <T = unknown>(path: string, body: unknown = {}) =>
  api<T>(path, { method: "POST", body: JSON.stringify(body) });

export async function login(email: string, password: string) {
  storeTokens(await post("/api/v1/auth/login", { email, password }));
}

export async function register(email: string, password: string, organisation: string) {
  await post("/api/v1/auth/register", { email, password, organisation });
  await login(email, password);
}

export async function logout() {
  const rt = sessionStorage.getItem(REFRESH_KEY);
  if (rt) await post("/api/v1/auth/logout", { refresh_token: rt }).catch(() => undefined);
  sessionStorage.removeItem(REFRESH_KEY);
  accessToken = null;
}

/** Server-sent events over fetch (EventSource cannot send Authorization headers). */
export async function streamEvents(path: string, onEvent: (event: string, data: Json) => void, signal: AbortSignal) {
  if (!accessToken) await refresh();
  const r = await fetch(path, { headers: { Authorization: `Bearer ${accessToken}` }, signal });
  if (!r.ok || !r.body) return;
  const reader = r.body.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return;
    buf += decoder.decode(value, { stream: true });
    let idx;
    while ((idx = buf.indexOf("\n\n")) >= 0) {
      const chunk = buf.slice(0, idx);
      buf = buf.slice(idx + 2);
      const ev = /^event: (.*)$/m.exec(chunk)?.[1] ?? "message";
      const data = /^data: (.*)$/m.exec(chunk)?.[1];
      if (data) onEvent(ev, JSON.parse(data));
    }
  }
}

// ---- domain types (subset of the backend schemas)
export interface Incident {
  id: string; title: string; description: string; severity: string | null; status: string;
  category: string | null; domain: string | null; window_start: string; window_end: string;
  services: string[]; created_at: string; has_report: boolean;
}
export interface Page<T> { items: T[]; total: number; limit: number; offset: number }
export interface Hypothesis {
  hypothesis_id: string; category: string; component: string | null; description: string;
  supporting_evidence: string[]; contradicting_evidence: string[]; confidence: string; support_score: number;
  status: string; missing_evidence: string[]; next_action: string | null; kind: string; origin: string; symptoms: string[];
}
export interface Action {
  action_id: string; action_type: string; target: string; description: string; risk: string;
  preconditions: string[]; expected_result: string; approval_status: string; execution_status: string;
  execution_output?: string | null;
}
export interface Report {
  incident_id: string; title: string; category: string; domain: string; severity: string; onset: string | null;
  affected_services: string[]; symptom_services: string[]; summary: string; top_hypothesis: Hypothesis | null;
  hypotheses: Hypothesis[]; timeline: { timestamp: string; label: string; kind: string; signal: string; service: string | null; evidence_id: string | null }[];
  preceding_changes: string[]; similar_incidents: { incident_ref: string; title: string; root_cause_category: string | null; resolution: string | null; score: number }[];
  remediation: { actions: Action[]; notes: string[] } | null;
  verification: { outcome: string; summary: string; checks: Json[] } | null;
  unknowns: string[]; caveats: string[]; mode: string;
}
export interface Evidence {
  evidence_id: string; signal: string; kind: string; agent: string; summary: string; service: string | null;
  timestamp: string | null; tags: string[]; references: string[]; data: Json; score: number;
}
