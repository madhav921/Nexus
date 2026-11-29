import { useState } from "react";
import { NavLink, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { isLoggedIn, logout } from "./api";
import Dashboard from "./pages/Dashboard";
import Incidents from "./pages/Incidents";
import IncidentDetail from "./pages/IncidentDetail";
import Login from "./pages/Login";
import { Approvals, Evaluations, Integrations, Knowledge, Network, Settings } from "./pages/Operations";

const NAV = [
  ["/", "Dashboard"], ["/incidents", "Incidents"], ["/approvals", "Remediation approvals"], ["/network", "Network security"],
  ["/knowledge", "Historical search"], ["/integrations", "Integration health"], ["/evaluations", "Evaluation"],
  ["/settings", "Settings"],
] as const;

export default function App() {
  const [authed, setAuthed] = useState(isLoggedIn());
  const navigate = useNavigate();
  if (!authed) return <Login onDone={() => setAuthed(true)} />;
  return (
    <div className="shell">
      <aside>
        <div className="brand">◆ Nexus</div>
        <nav>
          {NAV.map(([to, label]) => (
            <NavLink key={to} to={to} end={to === "/"}>
              {label}
            </NavLink>
          ))}
        </nav>
        <button
          className="link"
          onClick={async () => {
            await logout();
            setAuthed(false);
            navigate("/");
          }}
        >
          Sign out
        </button>
      </aside>
      <main>
        <Routes>
          <Route path="/" element={<Dashboard />} />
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
  );
}
