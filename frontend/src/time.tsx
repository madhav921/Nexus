import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export const RANGES = { "15m": 15, "1h": 60, "6h": 360, "24h": 1440, "7d": 10080 } as const;
export type RangeKey = keyof typeof RANGES;
export const REFRESH = { off: 0, "10s": 10, "30s": 30, "1m": 60 } as const;
export type RefreshKey = keyof typeof REFRESH;

interface TimeCtx {
  range: RangeKey; setRange: (r: RangeKey) => void;
  refresh: RefreshKey; setRefresh: (r: RefreshKey) => void;
  start: string; end: string; tick: number; bump: () => void;
}

const Ctx = createContext<TimeCtx | null>(null);
const load = <T extends string>(k: string, fallback: T, allowed: readonly string[]): T => {
  try {
    const v = localStorage.getItem(k);
    return v && allowed.includes(v) ? (v as T) : fallback;
  } catch {
    return fallback;
  }
};

/** Global time range + auto-refresh shared by every panel (Grafana-style). */
export function TimeProvider({ children }: { children: ReactNode }) {
  const [range, setRangeState] = useState<RangeKey>(() => load("nexus.range", "1h", Object.keys(RANGES)));
  const [refresh, setRefreshState] = useState<RefreshKey>(() => load("nexus.refresh", "30s", Object.keys(REFRESH)));
  const [tick, setTick] = useState(0);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const s = REFRESH[refresh];
    if (!s) return;
    const t = setInterval(() => { setNow(Date.now()); setTick((x) => x + 1); }, s * 1000);
    return () => clearInterval(t);
  }, [refresh]);
  const value = useMemo<TimeCtx>(() => {
    const end = new Date(now);
    const start = new Date(now - RANGES[range] * 60_000);
    const persist = (k: string, v: string) => { try { localStorage.setItem(k, v); } catch { /* storage unavailable */ } };
    return {
      range, refresh, tick, start: start.toISOString(), end: end.toISOString(),
      setRange: (r) => { persist("nexus.range", r); setRangeState(r); setNow(Date.now()); setTick((x) => x + 1); },
      setRefresh: (r) => { persist("nexus.refresh", r); setRefreshState(r); },
      bump: () => { setNow(Date.now()); setTick((x) => x + 1); },
    };
  }, [range, refresh, tick, now]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useTime(): TimeCtx {
  const v = useContext(Ctx);
  if (!v) throw new Error("useTime outside TimeProvider");
  return v;
}

export const qs = (params: Record<string, string | number | string[] | undefined | null>) => {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => u.append(k, x));
    else u.set(k, String(v));
  }
  return u.toString();
};
