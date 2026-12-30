import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiRequest } from "../api/client";
import { EmptyState, formatTime, InlineError, Panel, StatusBadge } from "../components/ui";
import type { ApprovalItem } from "../types/platform";

export function ApprovalsPage({ liveTick, onNotice }: { liveTick: number; onNotice: (m: string) => void }) {
  const [items, setItems] = useState<ApprovalItem[]>([]);
  const [actionType, setActionType] = useState("send_security_notification");
  const [target, setTarget] = useState("");
  const [reason, setReason] = useState("");
  const [risk, setRisk] = useState("medium");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    apiRequest<{ items: ApprovalItem[] }>("/api/v1/approvals").then((r) => { setItems(r.items); setError(null); }).catch((e) => setError(e.message));
  }, []);
  useEffect(() => { load(); }, [load, liveTick]);

  async function requestApproval(e: FormEvent) {
    e.preventDefault();
    try {
      await apiRequest("/api/v1/approvals", { method: "POST", body: JSON.stringify({ action_type: actionType, target, reason, risk_level: risk }) });
      setTarget(""); setReason("");
      onNotice("Approval request submitted for human review.");
      load();
    } catch (err: any) { setError(err.message); }
  }

  async function decide(id: string, decision: "approve" | "reject" | "revoke") {
    setError(null);
    try {
      await apiRequest(`/api/v1/approvals/${id}/decide`, { method: "POST", body: JSON.stringify({ decision }) });
      onNotice(`Approval marked ${decision}.`);
      load();
    } catch (err: any) { setError(err.message); }
  }

  async function execute(id: string) {
    setError(null);
    try {
      const res = await apiRequest("/api/v1/response/execute", { method: "POST", body: JSON.stringify({ approval_id: id }) });
      onNotice(`Response status: ${res.status} (${res.provider}).`);
      load();
    } catch (err: any) { setError(err.message); }
  }

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel title="Request Approval for Defensive Action" subtitle="AI cannot execute disruptive actions — dual-approval enforced by backend policy">
        <form className="form-grid" onSubmit={requestApproval}>
          <label>Action Type
            <select value={actionType} onChange={(e) => setActionType(e.target.value)}>
              <option value="send_security_notification">Send Security Notification</option>
              <option value="add_blocklist_indicator">Add Blocklist Indicator</option>
              <option value="request_endpoint_isolation">Request Endpoint Isolation</option>
              <option value="request_account_restriction">Request Account Restriction</option>
              <option value="request_token_revocation">Request Token Revocation</option>
              <option value="apply_policy_change">Apply Policy Change</option>
            </select>
          </label>
          <label>Target<input required value={target} onChange={(e) => setTarget(e.target.value)} placeholder="host-01 or 203.0.113.4" /></label>
          <label>Risk Level
            <select value={risk} onChange={(e) => setRisk(e.target.value)}><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option></select>
          </label>
          <label>Reason<input required value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Justification & evidence reference" /></label>
          <div style={{ display: "flex", alignItems: "end" }}><button className="btn btn-primary" type="submit">Submit Request</button></div>
        </form>
      </Panel>

      <Panel title="Approval Center">
        {items.length === 0 ? <EmptyState text="No approval requests yet." /> : (
          <div className="form-stack">
            {items.map((ap) => (
              <div className="info-card" key={ap.id}>
                <div className="info-card-head">
                  <div><strong>{ap.action_type}</strong> → <code>{ap.target}</code><div className="muted">{ap.reason}</div></div>
                  <div className="btn-row"><StatusBadge value={ap.risk_level} /><StatusBadge value={ap.status} /></div>
                </div>
                <div className="muted">Requested by: {ap.requested_by_label} · Expires: {formatTime(ap.expires_at)}</div>
                <div className="btn-row">
                  {ap.status === "pending" && <>
                    <button className="btn btn-sm btn-success" onClick={() => decide(ap.id, "approve")}>Approve</button>
                    <button className="btn btn-sm btn-danger" onClick={() => decide(ap.id, "reject")}>Reject</button>
                  </>}
                  {ap.status === "approved" && <button className="btn btn-sm btn-primary" onClick={() => execute(ap.id)}>Execute Approved Action</button>}
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </>
  );
}

export function ResponseCenterPage() {
  const [items, setItems] = useState<any[]>([]);
  useEffect(() => { apiRequest<{ items: any[] }>("/api/v1/response").then((r) => setItems(r.items)); }, []);
  return (
    <Panel title="Response Execution History" subtitle="Every execution requires a prior human approval record and provider confirmation">
      {items.length === 0 ? <EmptyState text="No defensive response actions executed yet." /> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Action</th><th>Target</th><th>Provider</th><th>Status</th><th>Result</th><th>Time</th></tr></thead>
            <tbody>
              {items.map((r) => <tr key={r.id}><td>{r.action_type}</td><td><code>{r.target}</code></td><td>{r.provider}</td><td><StatusBadge value={r.status} /></td><td className="muted">{r.result_message}</td><td className="muted">{formatTime(r.created_at)}</td></tr>)}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export function PolicyManagementPage({ onNotice }: { onNotice: (m: string) => void }) {
  const [baselines, setBaselines] = useState<any[]>([]);
  const [name, setName] = useState("");
  const [key, setKey] = useState("ssh_password_auth");
  const [val, setVal] = useState("false");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    apiRequest<{ items: any[] }>("/api/v1/baselines").then((r) => setBaselines(r.items)).catch((e) => setError(e.message));
  }, []);
  useEffect(() => { load(); }, [load]);

  async function addBaseline(e: FormEvent) {
    e.preventDefault();
    try {
      await apiRequest("/api/v1/baselines", { method: "POST", body: JSON.stringify({ name, expected_settings: { [key]: val } }) });
      setName("");
      onNotice("Security configuration baseline created.");
      load();
    } catch (err: any) { setError(err.message); }
  }

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel title="Security Configuration Baselines" subtitle="Define approved configuration baselines to detect drift">
        <form className="toolbar" onSubmit={addBaseline}>
          <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="Baseline name" />
          <input required value={key} onChange={(e) => setKey(e.target.value)} placeholder="Setting key" />
          <input required value={val} onChange={(e) => setVal(e.target.value)} placeholder="Expected value" />
          <button className="btn btn-primary" type="submit">Add Baseline</button>
        </form>
        {baselines.length === 0 ? <EmptyState text="No baselines defined yet." /> : (
          <div className="card-grid">
            {baselines.map((b) => (
              <div className="info-card" key={b.id}>
                <strong>{b.name}</strong>
                <pre className="code-block">{JSON.stringify(b.expected_settings, null, 2)}</pre>
                <span className="muted">Drifts detected: {b.drift_findings?.length || 0}</span>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </>
  );
}
