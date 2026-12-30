import type { ReactNode } from "react";

export function Panel({
  title,
  subtitle,
  action,
  children,
}: {
  title: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <h2>{title}</h2>
          {subtitle && <p>{subtitle}</p>}
        </div>
        {action && <div className="panel-action">{action}</div>}
      </div>
      <div className="panel-body">{children}</div>
    </section>
  );
}

export function Metric({
  label,
  value,
  foot,
  tone = "default",
}: {
  label: string;
  value: string | number;
  foot: string;
  tone?: "default" | "cyan" | "green" | "amber" | "red";
}) {
  return (
    <article className={`metric-card tone-${tone}`}>
      <div className="metric-label">{label}</div>
      <div className="metric-value">{value}</div>
      <div className="metric-foot">{foot}</div>
    </article>
  );
}

export function StatusBadge({ value }: { value: string }) {
  const low = (value || "").toLowerCase();
  let cls = "badge-muted";
  if (["connected", "healthy", "ok", "approved", "confirmed", "verified", "completed", "resolved", "active", "done"].includes(low)) {
    cls = "badge-green";
  } else if (["critical", "error", "revoked", "disconnected", "rejected", "failed", "corrupted", "dead_letter", "auth error"].includes(low)) {
    cls = "badge-red";
  } else if (["warning", "degraded", "high", "pending", "connecting", "awaiting enrollment", "escalated", "investigating", "medium", "open"].includes(low)) {
    cls = "badge-amber";
  } else if (["info", "configured", "low"].includes(low)) {
    cls = "badge-cyan";
  }
  return <span className={`badge ${cls}`}>{value}</span>;
}

export function KeyValues({ rows }: { rows: [string, string][] }) {
  return (
    <div className="kv-grid">
      {rows.map(([k, v]) => (
        <div className="kv-row" key={k}>
          <span>{k}</span>
          <strong>{v}</strong>
        </div>
      ))}
    </div>
  );
}

export function EmptyState({ text }: { text: string }) {
  return <div className="empty-state">{text}</div>;
}

export function InlineError({ message }: { message: string }) {
  return <div className="inline-error">{message}</div>;
}

export function formatTime(iso?: string | null): string {
  if (!iso) return "Never";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function formatBytes(bytes: number): string {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let val = bytes;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i += 1;
  }
  return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}
