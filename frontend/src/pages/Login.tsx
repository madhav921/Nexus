import { useState, type FormEvent } from "react";
import { login, register } from "../api";
import Sample, { BackendNotice } from "./Sample";

export default function Login({ onDone }: { onDone: () => void }) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [org, setOrg] = useState("");
  const [error, setError] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      if (mode === "login") await login(email, password);
      else await register(email, password, org);
      onDone();
    } catch (err) {
      setError((err as Error).message);
    }
  };
  return (
    <div className="login">
      <form onSubmit={submit} className="card">
        <h2>◆ NEXUS</h2>
        <p className="muted">Network Event eXamination and Understanding System</p>
        <BackendNotice />
        <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required /></label>
        <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={mode === "register" ? 12 : 1} /></label>
        {mode === "register" && (
          <label>Organisation<input value={org} onChange={(e) => setOrg(e.target.value)} required minLength={2} /></label>
        )}
        {error && <div className="error">{error}</div>}
        <button type="submit">{mode === "login" ? "Sign in" : "Create organisation"}</button>
        <button type="button" className="link" onClick={() => setMode(mode === "login" ? "register" : "login")}>
          {mode === "login" ? "New here? Create an organisation" : "Have an account? Sign in"}
        </button>
      </form>
      <Sample />
    </div>
  );
}
