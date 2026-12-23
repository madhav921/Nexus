import {
  Activity, BookOpen, CheckCheck, FlaskConical, LayoutDashboard, LogOut, PlugZap, Radar, RefreshCw, Search, Settings as SettingsIcon, Siren,
} from "lucide-react";
import { Suspense, lazy, useEffect, useState } from "react";
import { NavLink, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { isLoggedIn, logout } from "./api";
import CommandPalette from "./components/CommandPalette";
import Dashboard from "./pages/Dashboard";
import Incidents from "./pages/Incidents";
import IncidentDetail from "./pages/IncidentDetail";
import Login from "./pages/Login";
import { Approvals, Evaluations, Integrations, Knowledge, Network, Settings } from "./pages/Operations";
import { RANGES, REFRESH, TimeProvider, useTime, type RangeKey, type RefreshKey } from "./time";

// Charting library: loaded after sign-in so the public home page stays small.
const Terminal = lazy(() => import("./pages/Terminal"));

export const NAV = [
  { to: "/", label: "Ops terminal", icon: Activity },
  { to: "/overview", label: "Incident overview", icon: LayoutDashboard },
  { to: "/incidents", label: "Incidents", icon: Siren },
  { to: "/approvals", label: "Remediation approvals", icon: CheckCheck },
  { to: "/network", label: "Network security", icon: Radar },
  { to: "/knowledge", label: "Historical search", icon: BookOpen },
  { to: "/integrations", label: "Integration health", icon: PlugZap },
  { to: "/evaluations", label: "Evaluation", icon: FlaskConical },
  { to: "/settings", label: "Settings", icon: SettingsIcon },
] as const;

export default function App() {
  const [authed, setAuthed] = useState(isLoggedIn());
  if (!authed) return <Login onDone={() => setAuthed(true)} />;
  return (
    <TimeProvider>
      <Shell onLogout={() => setAuthed(false)} />
    </TimeProvider>
  );
}

function Shell({ onLogout }: { onLogout: () => void }) {
  const navigate = useNavigate();
  const loc = useLocation();
  const [palette, setPalette] = useState(false);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => !p); }
      if (e.key === "Escape") setPalette(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  const title = NAV.find((n) => n.to === loc.pathname)?.label ?? (loc.pathname.startsWith("/incidents/") ? "Incident" : "Nexus");
  return (
    <div className="shell">
      <aside className="rail">
        <div className="logo" title="Nexus">◆</div>
        {NAV.map(({ to, label, icon: Icon }) => (
          <NavLink key={to} to={to} end={to === "/"} className="rail-item" data-tip={label} aria-label={label}>
            <Icon size={19} strokeWidth={1.7} />
          </NavLink>
        ))}
        <div className="rail-spacer" />
        <button className="rail-item" data-tip="Sign out" aria-label="Sign out"
          onClick={async () => { await logout(); onLogout(); navigate("/"); }}>
          <LogOut size={18} strokeWidth={1.7} />
        </button>
      </aside>
      <div className="workspace">
        <TopBar title={title} onSearch={() => setPalette(true)} />
        <main className={loc.pathname === "/" ? "full" : ""}>
          <Routes>
            <Route path="/" element={<Suspense fallback={<p className="muted">Loading…</p>}><Terminal /></Suspense>} />
            <Route path="/overview" element={<Dashboard />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/incidents/:id" element={<IncidentDetail />} />
            <Route path="/approvals" element={<Approvals />} />
            <Route path="/network" element={<Network />} />
            <Route path="/knowledge" element={<Knowledge />} />
            <Route path="/integrations" element={<Integrations />} />
            <Route path="/evaluations" element={<Evaluations />} />
            <Route path="/settings" element={<Settings />} />
            <Route path="*" element={<Navigate to="/" />} />
          </Routes>
        </main>
      </div>
      {palette && <CommandPalette onClose={() => setPalette(false)} />}
    </div>
  );
}

function TopBar({ title, onSearch }: { title: string; onSearch: () => void }) {
  const t = useTime();
  return (
    <header className="topbar">
      <div className="crumb">{title}</div>
      <button className="search-btn" onClick={onSearch}>
        <Search size={14} /> Search services, incidents, actions… <kbd>Ctrl K</kbd>
      </button>
      <div className="seg" role="group" aria-label="Time range">
        {(Object.keys(RANGES) as RangeKey[]).map((r) => (
          <button key={r} className={r === t.range ? "on" : ""} onClick={() => t.setRange(r)}>{r}</button>
        ))}
      </div>
      <div className="refresh">
        <button className="icon-btn" onClick={t.bump} title="Refresh now" aria-label="Refresh now"><RefreshCw size={14} /></button>
        <select value={t.refresh} onChange={(e) => t.setRefresh(e.target.value as RefreshKey)} aria-label="Auto refresh">
          {(Object.keys(REFRESH) as RefreshKey[]).map((r) => <option key={r} value={r}>{r === "off" ? "auto: off" : `every ${r}`}</option>)}
        </select>
      </div>
    </header>
  );
}
