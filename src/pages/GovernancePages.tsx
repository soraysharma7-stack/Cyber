import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiRequest } from "../api/client";
import { EmptyState, formatTime, InlineError, KeyValues, Panel, StatusBadge } from "../components/ui";
import type { AuthSession } from "../types/platform";

export function GovernancePages({ mode, session, onNotice }: { mode: "audit" | "team" | "roles" | "org"; session: AuthSession; onNotice: (m: string) => void }) {
  const [audit, setAudit] = useState<any[]>([]);
  const [chain, setChain] = useState<any | null>(null);
  const [members, setMembers] = useState<any[]>([]);
  const [roles, setRoles] = useState<any[]>([]);
  const [org, setOrg] = useState<any | null>(null);
  const [invEmail, setInvEmail] = useState("");
  const [invName, setInvName] = useState("");
  const [invRole, setInvRole] = useState("security_analyst");
  const [tempPw, setTempPw] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    const oid = session.organization.id;
    if (mode === "audit") {
      apiRequest<{ items: any[] }>("/api/v1/audit").then((r) => setAudit(r.items)).catch((e) => setError(e.message));
      apiRequest("/api/v1/audit/verify").then(setChain).catch(() => {});
    } else if (mode === "team") {
      apiRequest<{ items: any[] }>(`/api/v1/organizations/${oid}/members`).then((r) => setMembers(r.items)).catch((e) => setError(e.message));
      apiRequest<{ items: any[] }>(`/api/v1/organizations/${oid}/roles`).then((r) => setRoles(r.items)).catch(() => {});
    } else if (mode === "roles") {
      apiRequest<{ items: any[] }>(`/api/v1/organizations/${oid}/roles`).then((r) => setRoles(r.items)).catch((e) => setError(e.message));
    } else {
      apiRequest(`/api/v1/organizations/${oid}`).then(setOrg).catch((e) => setError(e.message));
    }
  }, [mode, session.organization.id]);

  useEffect(() => { load(); }, [load]);

  async function invite(e: FormEvent) {
    e.preventDefault();
    try {
      const res = await apiRequest(`/api/v1/organizations/${session.organization.id}/members`, {
        method: "POST",
        body: JSON.stringify({ email: invEmail, full_name: invName, role_id: invRole }),
      });
      setTempPw(res.temporary_password);
      setInvEmail(""); setInvName("");
      onNotice("Team member added.");
      load();
    } catch (err: any) { setError(err.message); }
  }

  if (mode === "audit") {
    return (
      <>
        {error && <InlineError message={error} />}
        <Panel title="Hash-Chained Audit Logs" subtitle="Append-oriented tamper-evident audit trail" action={chain && <StatusBadge value={chain.valid ? `Chain Verified (${chain.checked})` : "Chain Broken"} />}>
          {audit.length === 0 ? <EmptyState text="No audit records yet." /> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Action</th><th>Actor</th><th>Target</th><th>Result</th><th>Detail</th><th>Hash</th><th>Time</th></tr></thead>
                <tbody>
                  {audit.map((r) => (
                    <tr key={r.id}>
                      <td><code>{r.action}</code></td>
                      <td>{r.actor_label}</td>
                      <td className="muted">{r.target_type}:{r.target_id}</td>
                      <td><StatusBadge value={r.result} /></td>
                      <td className="muted">{r.detail}</td>
                      <td><code>{r.event_hash?.slice(0, 10)}</code></td>
                      <td className="muted">{formatTime(r.created_at)}</td>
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

  if (mode === "team") {
    return (
      <>
        {error && <InlineError message={error} />}
        {tempPw && <div className="notice-banner">Temporary password (shown once): <code>{tempPw}</code></div>}
        <Panel title="Add Team Member">
          <form className="toolbar" onSubmit={invite}>
            <input required value={invName} onChange={(e) => setInvName(e.target.value)} placeholder="Full name" />
            <input required type="email" value={invEmail} onChange={(e) => setInvEmail(e.target.value)} placeholder="Email address" />
            <select value={invRole} onChange={(e) => setInvRole(e.target.value)}>
              {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
            </select>
            <button className="btn btn-primary" type="submit">Add Member</button>
          </form>
        </Panel>
        <Panel title="Organization Members">
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>MFA</th><th>Last Login</th></tr></thead>
              <tbody>
                {members.map((m) => (
                  <tr key={m.id}><td><strong>{m.full_name}</strong></td><td>{m.email}</td><td><StatusBadge value={m.role_name} /></td><td><StatusBadge value={m.mfa_enabled ? "Enabled" : "Off"} /></td><td className="muted">{formatTime(m.last_login_at)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </>
    );
  }

  if (mode === "roles") {
    return (
      <Panel title="Enterprise RBAC Roles" subtitle="All permissions strictly enforced in FastAPI backend">
        <div className="card-grid">
          {roles.map((r) => (
            <div className="info-card" key={r.id}>
              <strong>{r.name}</strong>
              <span className="muted">{r.description}</span>
              <div className="muted"><code>{(r.permissions || []).join(", ")}</code></div>
            </div>
          ))}
        </div>
      </Panel>
    );
  }

  return (
    <Panel title="Organization Settings">
      {!org ? <EmptyState text="Loading…" /> : (
        <KeyValues rows={[
          ["Organization Name", org.name],
          ["Organization ID", org.id],
          ["Server Limit", String(org.server_limit)],
          ["Daily Event Limit", String(org.daily_event_limit)],
          ["Heartbeat Interval", `${org.heartbeat_interval_seconds}s`],
          ["Heartbeat Timeout", `${org.heartbeat_timeout_seconds}s`],
          ["Dual Approval Required", org.require_dual_approval ? "Yes (self-approval blocked)" : "No"],
          ["Default Operator Access", org.operator_data_access_allowed ? "Allowed" : "Blocked (zero-trust default)"],
        ]} />
      )}
    </Panel>
  );
}
