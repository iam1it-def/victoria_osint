/**
 * Typed API client.
 *
 * Token handling notes (OPSEC): the access token lives in memory only, never in
 * localStorage, so an XSS payload cannot read it out of storage. The refresh token is
 * persisted because a desktop analyst should not have to log in on every app launch —
 * Phase 2 moves it to an httpOnly cookie for the web build and the OS keychain for the
 * Tauri build, which is where it actually belongs.
 */

import type {
  Case,
  CaseStats,
  CaseStatus,
  Connector,
  Credential,
  EntityDetail,
  Graph,
  GraphEdge,
  GraphNode,
  MfaEnrollment,
  Monitor,
  MonitorRun,
  Note,
  Run,
  RunTask,
  Tag,
  TokenPair,
  User,
  Verdict,
} from "./types";

const API_BASE = "/api/v1";
const REFRESH_STORAGE_KEY = "victoria.refresh";

let accessToken: string | null = null;

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export function setAccessToken(token: string | null): void {
  accessToken = token;
}

export function getAccessToken(): string | null {
  return accessToken;
}

/**
 * Build the live-progress socket URL for a case. Same-origin `/api` path as every other
 * call (see the vite proxy note), just with the scheme flipped to ws(s) — the token is
 * passed as a query param because a WebSocket handshake carries no custom headers.
 */
export function caseEventsUrl(caseId: string): string {
  const scheme = window.location.protocol === "https:" ? "wss" : "ws";
  const token = accessToken ? `?token=${encodeURIComponent(accessToken)}` : "";
  return `${scheme}://${window.location.host}${API_BASE}/ws/cases/${caseId}${token}`;
}

export function getRefreshToken(): string | null {
  return localStorage.getItem(REFRESH_STORAGE_KEY);
}

function storeTokens(tokens: TokenPair): TokenPair {
  accessToken = tokens.access_token;
  localStorage.setItem(REFRESH_STORAGE_KEY, tokens.refresh_token);
  return tokens;
}

export function clearTokens(): void {
  accessToken = null;
  localStorage.removeItem(REFRESH_STORAGE_KEY);
}

async function request<T>(path: string, init: RequestInit = {}, retry = true): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("Content-Type", "application/json");
  if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);

  const response = await fetch(`${API_BASE}${path}`, { ...init, headers });

  // A single transparent refresh attempt on 401. `retry` stops this recursing when the
  // refresh call itself fails.
  if (response.status === 401 && retry) {
    const refreshed = await tryRefresh();
    if (refreshed) return request<T>(path, init, false);
  }

  if (!response.ok) {
    const detail = await response
      .json()
      .then((body: { detail?: string }) => body.detail)
      .catch(() => undefined);
    throw new ApiError(response.status, detail ?? `${response.status} ${response.statusText}`);
  }

  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

async function tryRefresh(): Promise<boolean> {
  const refreshToken = getRefreshToken();
  if (!refreshToken) return false;
  try {
    const tokens = await request<TokenPair>(
      "/auth/refresh",
      { method: "POST", body: JSON.stringify({ refresh_token: refreshToken }) },
      false,
    );
    storeTokens(tokens);
    return true;
  } catch {
    // Refresh failure means the session is gone (expired, or revoked after token reuse
    // was detected server-side). Drop the credentials and let the UI route to login.
    clearTokens();
    return false;
  }
}

export const api = {
  auth: {
    async register(email: string, password: string, displayName: string): Promise<User> {
      return request<User>("/auth/register", {
        method: "POST",
        body: JSON.stringify({ email, password, display_name: displayName }),
      });
    },
    async login(email: string, password: string, mfaCode?: string): Promise<TokenPair> {
      const tokens = await request<TokenPair>(
        "/auth/login",
        {
          method: "POST",
          body: JSON.stringify({ email, password, mfa_code: mfaCode || undefined }),
        },
        false,
      );
      return storeTokens(tokens);
    },
    async logout(): Promise<void> {
      const refreshToken = getRefreshToken();
      if (refreshToken) {
        await request<void>("/auth/logout", {
          method: "POST",
          body: JSON.stringify({ refresh_token: refreshToken }),
        }).catch(() => undefined);
      }
      clearTokens();
    },
    me: () => request<User>("/auth/me"),
    restoreSession: tryRefresh,
    mfa: {
      enroll: () => request<MfaEnrollment>("/auth/mfa/enroll", { method: "POST" }),
      confirm: (code: string) =>
        request<User>("/auth/mfa/confirm", { method: "POST", body: JSON.stringify({ code }) }),
      disable: (code: string) =>
        request<User>("/auth/mfa/disable", { method: "POST", body: JSON.stringify({ code }) }),
    },
  },

  cases: {
    list: () => request<Case[]>("/cases"),
    get: (id: string) => request<Case>(`/cases/${id}`),
    stats: (id: string) => request<CaseStats>(`/cases/${id}/stats`),
    create: (title: string, description = "") =>
      request<Case>("/cases", { method: "POST", body: JSON.stringify({ title, description }) }),
    setStatus: (id: string, status: CaseStatus) =>
      request<Case>(`/cases/${id}`, { method: "PATCH", body: JSON.stringify({ status }) }),
    graph: (id: string, minConfidence = 0) =>
      request<Graph>(`/cases/${id}/graph?min_confidence=${minConfidence}`),
    addEntity: (caseId: string, value: string) =>
      request<GraphNode>(`/cases/${caseId}/entities`, {
        method: "POST",
        body: JSON.stringify({ value }),
      }),
    entityDetail: (caseId: string, entityId: string) =>
      request<EntityDetail>(`/cases/${caseId}/entities/${entityId}`),
    /** Permanently delete a case and everything in it. There is no undo. */
    remove: (id: string) => request<void>(`/cases/${id}?hard=true`, { method: "DELETE" }),
    /**
     * Remove an entity from the graph. `cascade: false` (default) removes only this node
     * and its own edges, leaving every other entity in place, now possibly standing alone.
     * `cascade: true` also removes any entity that would be left with no remaining path
     * back to another node — a branch that only existed because of this one.
     */
    deleteEntity: (caseId: string, entityId: string, cascade: boolean) =>
      request<void>(`/cases/${caseId}/entities/${entityId}?cascade=${cascade}`, {
        method: "DELETE",
      }),
    createRelationship: (
      caseId: string,
      body: { sourceEntityId: string; targetEntityId: string; type: string; confidence?: number },
    ) =>
      request<GraphEdge>(`/cases/${caseId}/relationships`, {
        method: "POST",
        body: JSON.stringify({
          source_entity_id: body.sourceEntityId,
          target_entity_id: body.targetEntityId,
          type: body.type,
          confidence: body.confidence,
        }),
      }),
  },

  connectors: {
    list: () => request<Connector[]>("/connectors"),
  },

  runs: {
    investigate: (caseId: string, selector: string, connectors?: string[]) =>
      request<Run>(`/cases/${caseId}/investigate`, {
        method: "POST",
        body: JSON.stringify({ selector, connectors }),
      }),
    get: (runId: string) => request<Run>(`/runs/${runId}`),
    tasks: (runId: string) => request<RunTask[]>(`/runs/${runId}/tasks`),
    cancel: (runId: string) => request<Run>(`/runs/${runId}/cancel`, { method: "POST" }),
  },

  notes: {
    list: (caseId: string, params: { entityId?: string; relationshipId?: string } = {}) => {
      const query = new URLSearchParams();
      if (params.entityId) query.set("entity_id", params.entityId);
      if (params.relationshipId) query.set("relationship_id", params.relationshipId);
      const qs = query.toString();
      return request<Note[]>(`/cases/${caseId}/notes${qs ? `?${qs}` : ""}`);
    },
    create: (
      caseId: string,
      body: string,
      target: { entityId?: string; relationshipId?: string } = {},
    ) =>
      request<Note>(`/cases/${caseId}/notes`, {
        method: "POST",
        body: JSON.stringify({
          body,
          entity_id: target.entityId,
          relationship_id: target.relationshipId,
        }),
      }),
    update: (noteId: string, body: string) =>
      request<Note>(`/notes/${noteId}`, { method: "PATCH", body: JSON.stringify({ body }) }),
    remove: (noteId: string) => request<void>(`/notes/${noteId}`, { method: "DELETE" }),
  },

  tags: {
    list: (caseId: string) => request<Tag[]>(`/cases/${caseId}/tags`),
    create: (caseId: string, name: string, color?: string) =>
      request<Tag>(`/cases/${caseId}/tags`, {
        method: "POST",
        body: JSON.stringify({ name, color }),
      }),
    remove: (tagId: string) => request<void>(`/tags/${tagId}`, { method: "DELETE" }),
    attach: (entityId: string, tagId: string) =>
      request<void>(`/entities/${entityId}/tags/${tagId}`, { method: "POST" }),
    detach: (entityId: string, tagId: string) =>
      request<void>(`/entities/${entityId}/tags/${tagId}`, { method: "DELETE" }),
  },

  verdicts: {
    set: (relationshipId: string, verdict: Verdict) =>
      request<GraphEdge>(`/relationships/${relationshipId}/verdict`, {
        method: "POST",
        body: JSON.stringify({ verdict }),
      }),
  },

  relationships: {
    /** Cut a single edge without touching either entity it connects. */
    remove: (relationshipId: string) =>
      request<void>(`/relationships/${relationshipId}`, { method: "DELETE" }),
  },

  monitors: {
    list: (caseId: string) => request<Monitor[]>(`/cases/${caseId}/monitors`),
    create: (
      caseId: string,
      body: {
        entityId: string;
        intervalSeconds?: number;
        depth?: number;
        connectors?: string[] | null;
      },
    ) =>
      request<Monitor>(`/cases/${caseId}/monitors`, {
        method: "POST",
        body: JSON.stringify({
          entity_id: body.entityId,
          interval_seconds: body.intervalSeconds,
          depth: body.depth,
          connectors: body.connectors,
        }),
      }),
    update: (monitorId: string, patch: { enabled?: boolean; intervalSeconds?: number }) =>
      request<Monitor>(`/monitors/${monitorId}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: patch.enabled, interval_seconds: patch.intervalSeconds }),
      }),
    remove: (monitorId: string) => request<void>(`/monitors/${monitorId}`, { method: "DELETE" }),
    runs: (monitorId: string) => request<MonitorRun[]>(`/monitors/${monitorId}/runs`),
  },

  credentials: {
    list: (workspaceId: string) => request<Credential[]>(`/workspaces/${workspaceId}/credentials`),
    set: (workspaceId: string, sourceId: string, apiKey: string) =>
      request<Credential>(`/workspaces/${workspaceId}/credentials`, {
        method: "POST",
        body: JSON.stringify({ source_id: sourceId, api_key: apiKey }),
      }),
    remove: (workspaceId: string, sourceId: string) =>
      request<void>(`/workspaces/${workspaceId}/credentials/${sourceId}`, { method: "DELETE" }),
  },

  system: {
    /** Auth kill switch — see PLAN.md / deps.get_current_user. Testing use only. */
    authPolicy: () => request<{ auth_enabled: boolean }>("/system/auth"),
    setAuthPolicy: (enabled: boolean) =>
      request<{ auth_enabled: boolean }>("/system/auth", {
        method: "PUT",
        body: JSON.stringify({ enabled }),
      }),
  },

  exports: {
    /**
     * Export endpoints return file downloads (Content-Disposition: attachment), not JSON,
     * so they bypass the `request<T>()` helper and trigger a browser save directly via a
     * Blob + temporary anchor click.
     */
    async download(
      caseId: string,
      format: "json" | "graphml" | "csv" | "maltego" | "report-html" | "report-pdf",
    ): Promise<void> {
      const pathByFormat: Record<typeof format, string> = {
        json: `/cases/${caseId}/export/json`,
        graphml: `/cases/${caseId}/export/graphml`,
        csv: `/cases/${caseId}/export/csv`,
        maltego: `/cases/${caseId}/export/maltego`,
        "report-html": `/cases/${caseId}/export/report?format=html`,
        "report-pdf": `/cases/${caseId}/export/report?format=pdf`,
      };
      const fallbackNameByFormat: Record<typeof format, string> = {
        json: "case-export.json",
        graphml: "case-export.graphml",
        csv: "case-export.zip",
        maltego: "case-export-maltego.csv",
        "report-html": "case-report.html",
        "report-pdf": "case-report.pdf",
      };

      const headers = new Headers();
      if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);

      const response = await fetch(`${API_BASE}${pathByFormat[format]}`, { headers });

      if (!response.ok) {
        const detail = await response
          .json()
          .then((body: { detail?: string }) => body.detail)
          .catch(() => undefined);
        throw new ApiError(response.status, detail ?? `${response.status} ${response.statusText}`);
      }

      const disposition = response.headers.get("Content-Disposition");
      const filenameMatch = disposition?.match(/filename="?([^";]+)"?/);
      const filename = filenameMatch?.[1] ?? fallbackNameByFormat[format];

      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    },
  },
};
