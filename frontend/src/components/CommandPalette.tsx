import { Play, Search, Server, Siren } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, post, type Incident, type Page } from "../api";
import { NAV } from "../App";
import { useTime, qs } from "../time";

const SCENARIOS = ["database_connection_exhaustion", "deployment_regression", "service_crash", "memory_leak", "cache_failure",
  "dns_exfiltration", "brute_force", "port_scan", "healthy"];

interface Item { key: string; label: string; hint: string; icon: typeof Search; run: () => void | Promise<void> }

/** Ctrl/Cmd+K palette: jump to pages, services and incidents, or launch a demo scenario. */
export default function CommandPalette({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const t = useTime();
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const [services, setServices] = useState<string[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    input.current?.focus();
    api<{ services: string[] }>(`/api/v1/observe/catalog?${qs({ start: t.start, end: t.end })}`).then((c) => setServices(c.services)).catch(() => undefined);
    api<Page<Incident>>("/api/v1/incidents?limit=50").then((p) => setIncidents(p.items)).catch(() => undefined);
  }, [t.start, t.end]);
  const items = useMemo<Item[]>(() => {
    const go = (to: string) => () => { navigate(to); onClose(); };
    const all: Item[] = [
      ...NAV.map((n) => ({ key: `nav${n.to}`, label: n.label, hint: "page", icon: n.icon, run: go(n.to) })),
      ...services.map((s) => ({ key: `svc${s}`, label: s, hint: "service", icon: Server, run: go(`/?service=${encodeURIComponent(s)}`) })),
      ...incidents.map((i) => ({ key: `inc${i.id}`, label: i.title, hint: `${i.severity ?? ""} ${i.status}`, icon: Siren, run: go(`/incidents/${i.id}`) })),
      ...SCENARIOS.map((s) => ({ key: `demo${s}`, label: `Start demo: ${s.replaceAll("_", " ")}`, hint: "demo", icon: Play,
        run: async () => { const inc = await post<Incident>("/api/v1/incidents/demo", { scenario: s }); navigate(`/incidents/${inc.id}`); onClose(); } })),
    ];
    const needle = q.toLowerCase().trim();
    return (needle ? all.filter((i) => `${i.label} ${i.hint}`.toLowerCase().includes(needle)) : all).slice(0, 40);
  }, [q, services, incidents, navigate, onClose]);
  return (
    <div className="palette-backdrop" onMouseDown={onClose}>
      <div className="palette" onMouseDown={(e) => e.stopPropagation()} role="dialog" aria-label="Command palette">
        <div className="palette-input"><Search size={16} />
          <input ref={input} value={q} placeholder="Type a page, service, incident or 'demo'…"
            onChange={(e) => { setQ(e.target.value); setSel(0); }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(s + 1, items.length - 1)); }
              if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(s - 1, 0)); }
              if (e.key === "Enter" && items[sel]) void items[sel].run();
            }} />
        </div>
        <ul>
          {items.map((it, i) => (
            <li key={it.key} className={i === sel ? "sel" : ""} onMouseEnter={() => setSel(i)} onClick={() => void it.run()}>
              <it.icon size={15} /> <span>{it.label}</span> <em>{it.hint}</em>
            </li>
          ))}
          {!items.length && <li className="muted">No matches</li>}
        </ul>
      </div>
    </div>
  );
}
