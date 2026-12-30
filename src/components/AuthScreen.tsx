import { useEffect, useState, type FormEvent } from "react";
import { apiRequest, setTokens } from "../api/client";

export function AuthScreen({ onAuthenticated }: { onAuthenticated: () => void }) {
  const [needsSetup, setNeedsSetup] = useState<boolean | null>(null);
  const [orgName, setOrgName] = useState("");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [showMfa, setShowMfa] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    apiRequest<{ needs_setup: boolean }>("/api/v1/auth/bootstrap-status")
      .then((res) => setNeedsSetup(res.needs_setup))
      .catch(() => setError("Cannot reach FROGÉ backend API (/api/v1). Make sure the server is running."));
  }, []);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (needsSetup) {
        const res = await apiRequest("/api/v1/auth/bootstrap", {
          method: "POST",
          body: JSON.stringify({
            organization_name: orgName,
            full_name: fullName,
            email,
            password,
          }),
        });
        setTokens(res.access_token, res.refresh_token);
        onAuthenticated();
      } else {
        const res = await apiRequest("/api/v1/auth/login", {
          method: "POST",
          body: JSON.stringify({
            email,
            password,
            totp_code: totpCode || undefined,
          }),
        });
        setTokens(res.access_token, res.refresh_token);
        onAuthenticated();
      }
    } catch (err: any) {
      const msg = err?.message || "Authentication failed.";
      if (msg.toLowerCase().includes("totp") || msg.toLowerCase().includes("mfa")) {
        setShowMfa(true);
      }
      setError(msg);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="auth-brand">
          <div className="brand-mark">F</div>
          <div>
            <div className="brand-name">FROGÉ CYBER</div>
            <div className="brand-subtitle">ENTERPRISE AI SECURITY OPERATIONS</div>
          </div>
        </div>

        <h1>{needsSetup ? "Initialize Enterprise Platform" : "Sign in to Console"}</h1>
        <p className="muted">
          {needsSetup
            ? "First-time terminal bootstrap: create your organization and Owner account."
            : "Authenticate to access your organization's security operations center."}
        </p>

        {error && <div className="inline-error">{error}</div>}

        <form className="form-stack" onSubmit={handleSubmit}>
          {needsSetup && (
            <>
              <label>
                Organization name
                <input required value={orgName} onChange={(e) => setOrgName(e.target.value)} placeholder="Acme Security Corp" />
              </label>
              <label>
                Owner full name
                <input required value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Alex Morgan" />
              </label>
            </>
          )}
          <label>
            Work email
            <input required type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="admin@organization.com" />
          </label>
          <label>
            Password {needsSetup && <span className="muted">(min. 10 characters)</span>}
            <input
              required
              type="password"
              minLength={needsSetup ? 10 : 1}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••••"
            />
          </label>
          {showMfa && !needsSetup && (
            <label>
              MFA TOTP Code
              <input value={totpCode} onChange={(e) => setTotpCode(e.target.value)} placeholder="123456" maxLength={6} />
            </label>
          )}
          <button className="btn btn-primary" type="submit" disabled={submitting || needsSetup === null}>
            {submitting ? "Authenticating…" : needsSetup ? "Create Organization & Sign In" : "Sign In"}
          </button>
        </form>

        <div className="auth-footer">
          Human-controlled AI cybersecurity · Zero remote shell · Multi-tenant RBAC
        </div>
      </div>
    </div>
  );
}
