import { useCallback, useEffect, useState } from "react";
import { apiRequest } from "../api/client";
import { EmptyState, formatBytes, formatTime, InlineError, KeyValues, Panel, StatusBadge } from "../components/ui";
import { tools } from "../data/tools";
import type { AuthSession } from "../types/platform";

export function SystemPages({ mode, session, onNotice }: { mode: "health" | "updates" | "backups" | "settings" | "tools"; session: AuthSession; onNotice: (m: string) => void }) {
  const [health, setHealth] = useState<any | null>(null);
  const [updates, setUpdates] = useState<any | null>(null);
  const [backups, setBackups] = useState<any[]>([]);
  const [mfa, setMfa] = useState<any | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    if (mode === "health") apiRequest("/api/v1/health").then(setHealth).catch((e) => setError(e.message));
    if (mode === "updates") apiRequest("/api/v1/updates").then(setUpdates).catch((e) => setError(e.message));
    if (mode === "backups") apiRequest<{ items: any[] }>("/api/v1/backups").then((r) => setBackups(r.items)).catch((e) => setError(e.message));
  }, [mode]);
  useEffect(() => { load(); }, [load]);

  async function runBackup() {
    try {
      const res = await apiRequest("/api/v1/backups", { method: "POST" });
      onNotice(`Backup created: ${res.file_name} (${res.status}).`);
      load();
    } catch (err: any) { setError(err.message); }
  }

  async function verifyBackup(id: string) {
    try {
      const res = await apiRequest(`/api/v1/backups/${id}/verify`, { method: "POST" });
      onNotice(`Backup verification: ${res.status}`);
      load();
    } catch (err: any) { setError(err.message); }
  }

  async function setupMfa() {
    try {
      setMfa(await apiRequest("/api/v1/auth/mfa/setup", { method: "POST" }));
    } catch (err: any) { setError(err.message); }
  }

  async function verifyMfa() {
    try {
      await apiRequest("/api/v1/auth/mfa/verify", { method: "POST", body: JSON.stringify({ code: mfaCode }) });
      onNotice("TOTP MFA enabled on your account.");
      setMfa(null); setMfaCode("");
    } catch (err: any) { setError(err.message); }
  }

  if (mode === "tools") {
    return (
      <Panel title="Preserved Security Tool Library" subtitle="Existing FROGÉ Cyber tool catalog (local desktop execution available inside Tauri app)">
        <div className="card-grid">
          {tools.map((t) => (
            <div className="info-card" key={t.id}>
              <div className="info-card-head"><strong>{t.name}</strong><StatusBadge value={t.state || "External"} /></div>
              <div className="muted">{t.category}</div>
              <div className="muted">{t.purpose}</div>
            </div>
          ))}
        </div>
      </Panel>
    );
  }

  if (mode === "health") {
    return (
      <>
        {error && <InlineError message={error} />}
        <Panel title="System Health" action={<button className="btn btn-sm" onClick={load}>Refresh</button>}>
          {!health ? <EmptyState text="Loading…" /> : (
            <KeyValues rows={[
              ["Status", health.status],
              ["Service", health.service],
              ["Version", health.version],
              ["Environment", health.environment],
              ["Database", `${health.database.ok ? "Connected" : "Error"} (${health.database.dialect})`],
              ["Background Worker", `${health.worker.running ? "Running" : "Stopped"} (processed=${health.worker.processed_total})`],
            ]} />
          )}
        </Panel>
      </>
    );
  }

  if (mode === "updates") {
    return (
      <Panel title="System Update Center" subtitle="Verified releases & controlled terminal upgrades">
        {!updates ? <EmptyState text="Loading…" /> : (
          <KeyValues rows={[
            ["Application Version", updates.application_version],
            ["Backend Version", updates.backend_version],
            ["Min Connector Version", updates.min_connector_version],
            ["Release Channel", updates.release_channel],
            ["Release Verification", updates.release_verification],
          ]} />
        )}
      </Panel>
    );
  }

  if (mode === "backups") {
    return (
      <>
        {error && <InlineError message={error} />}
        <Panel title="Backup & Disaster Recovery Center" action={<button className="btn btn-primary btn-sm" onClick={runBackup}>Create Backup Snapshot</button>}>
          {backups.length === 0 ? <EmptyState text="No backups recorded yet." /> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>File</th><th>Type</th><th>Size</th><th>SHA-256</th><th>Status</th><th>Created</th><th>Action</th></tr></thead>
                <tbody>
                  {backups.map((b) => (
                    <tr key={b.id}>
                      <td><code>{b.file_name}</code></td>
                      <td>{b.backup_type}</td>
                      <td>{formatBytes(b.size_bytes)}</td>
                      <td><code>{b.sha256.slice(0, 12)}…</code></td>
                      <td><StatusBadge value={b.status} /></td>
                      <td className="muted">{formatTime(b.created_at)}</td>
                      <td><button className="btn btn-sm" onClick={() => verifyBackup(b.id)}>Verify Integrity</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </>
    );
  }

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel title="Account Security & MFA">
        <KeyValues rows={[
          ["Signed-in User", session.user.email],
          ["Role", session.role.name],
          ["TOTP MFA", session.user.mfa_enabled ? "Enabled" : "Not enabled"],
        ]} />
        <div style={{ marginTop: 12 }}>
          {!mfa ? (
            <button className="btn btn-primary btn-sm" onClick={setupMfa}>{session.user.mfa_enabled ? "Rotate MFA Secret" : "Enable TOTP MFA"}</button>
          ) : (
            <div className="form-stack">
              <div className="code-block">Secret: {mfa.secret}{"\n"}URI: {mfa.otpauth_uri}</div>
              <div className="toolbar">
                <input value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="Enter 6-digit code" maxLength={6} />
                <button className="btn btn-success btn-sm" onClick={verifyMfa}>Verify & Enable MFA</button>
              </div>
            </div>
          )}
        </div>
      </Panel>
    </>
  );
}
