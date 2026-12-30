const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") || "";
const TOKEN_KEY = "froge_access_token";
const REFRESH_KEY = "froge_refresh_token";

export function getAccessToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function setTokens(access: string, refresh?: string): void {
  sessionStorage.setItem(TOKEN_KEY, access);
  if (refresh) sessionStorage.setItem(REFRESH_KEY, refresh);
}

export function clearTokens(): void {
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(REFRESH_KEY);
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function tryRefresh(): Promise<boolean> {
  const refresh = sessionStorage.getItem(REFRESH_KEY);
  if (!refresh) return false;
  try {
    const resp = await fetch(`${API_BASE}/api/v1/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({ refresh_token: refresh }),
    });
    if (!resp.ok) return false;
    const data = await resp.json();
    if (data.access_token) {
      setTokens(data.access_token, data.refresh_token);
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export async function apiRequest<T = any>(
  path: string,
  options: RequestInit = {},
  retry = true,
): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  const token = getAccessToken();
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const resp = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: "include",
  });

  if (resp.status === 401 && retry && !path.includes("/auth/login") && !path.includes("/auth/refresh")) {
    const refreshed = await tryRefresh();
    if (refreshed) {
      return apiRequest<T>(path, options, false);
    }
  }

  if (!resp.ok) {
    let msg = `Request failed (${resp.status})`;
    try {
      const body = await resp.json();
      msg = body.detail || body.message || msg;
    } catch {
      // keep default
    }
    throw new ApiError(resp.status, msg);
  }

  if (resp.status === 204) return undefined as T;
  return resp.json() as Promise<T>;
}

export function openLiveSocket(onEvent: (evt: { type: string; data: Record<string, unknown> }) => void): () => void {
  const token = getAccessToken();
  if (!token) return () => {};
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const baseHost = API_BASE ? API_BASE.replace(/^https?:/, proto) : `${proto}//${window.location.host}`;
  const ws = new WebSocket(`${baseHost}/api/v1/ws?token=${encodeURIComponent(token)}`);
  const pingTimer = window.setInterval(() => {
    if (ws.readyState === WebSocket.OPEN) ws.send("ping");
  }, 25_000);

  ws.onmessage = (msg) => {
    try {
      const parsed = JSON.parse(msg.data);
      if (parsed.type && parsed.type !== "pong") onEvent(parsed);
    } catch {
      // ignore malformed
    }
  };

  return () => {
    window.clearInterval(pingTimer);
    ws.close();
  };
}
