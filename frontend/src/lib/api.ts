import type {
  AggregateResponse,
  AgentInfo,
  Audit,
  AuditComparison,
  AuditMemory,
  BrowseResponse,
  CacheCheckResponse,
  CreateAuditRequest,
  CreatePipelineRequest,
  CreateSourceRequest,
  MaskedValues,
  DashboardStats,
  DiscoverResult,
  FindingLineage,
  LLMHealth,
  LineageEvent,
  MemoryEdge,
  MemoryWithEdges,
  Pipeline,
  ProveResult,
  Source,
  TargetScan,
  TargetSummary,
} from "./types.ts";
import type { User } from "./auth.tsx";
import type { CbomFormat } from "./cbom.ts";
import { normalizeLineageDetail } from "./lineage.ts";
import { CSRF_HEADER } from "./constants.ts";

const API_BASE = import.meta.env.VITE_API_URL ?? "";

class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const inFlightRequests = new Map<string, Promise<unknown>>();

// The session is an HttpOnly cookie the browser attaches on its own: fetch's
// default credentials ("same-origin") send it, and no script ever sees it.
// Every request names the CSRF header the backend checks (feature 0102).
async function send(path: string, options?: RequestInit): Promise<Response> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      [CSRF_HEADER]: "1",
      ...options?.headers,
    },
  });
  if (!response.ok) {
    const text = await response.text().catch(() => "Unknown error");
    throw new ApiError(response.status, text);
  }
  return response;
}

async function doRequest<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await send(path, options);
  return response.json() as Promise<T>;
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const method = options?.method ?? "GET";
  // Only deduplicate GETs that pass no headers: the in-flight map is keyed by
  // path alone, so a caller with its own headers (maskedValues passes an empty
  // object to opt out) must not be handed another call's response.
  if (method !== "GET" || options?.headers) return doRequest<T>(path, options);
  const existing = inFlightRequests.get(path);
  if (existing) return existing as Promise<T>;
  const promise = doRequest<T>(path, options).finally(() => inFlightRequests.delete(path));
  inFlightRequests.set(path, promise);
  return promise;
}

interface AuthResponse {
  // Absent on a cookie sign-in; the SPA never reads it.
  token?: string;
  user: User;
}

interface LoginRequest {
  email: string;
  password: string;
}

interface RegisterRequest {
  email: string;
  password: string;
  name: string;
  team_name?: string;
}

export const api = {
  // Auth
  localSession(): Promise<AuthResponse> {
    return request<AuthResponse>("/api/auth/local-session");
  },

  login(data: LoginRequest): Promise<AuthResponse> {
    return request<AuthResponse>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify(data),
    });
  },

  register(data: RegisterRequest): Promise<AuthResponse> {
    return request<AuthResponse>("/api/auth/register", {
      method: "POST",
      body: JSON.stringify(data),
    });
  },

  me(): Promise<User> {
    return request<User>("/api/auth/me");
  },

  // Only a 204 confirms the sign-out: the SPA cannot delete the HttpOnly
  // cookie itself, so any other answer must not look like success.
  async logout(signal?: AbortSignal): Promise<void> {
    const response = await send("/api/auth/logout", { method: "POST", signal });
    if (response.status !== 204) throw new ApiError(response.status, "sign-out not confirmed");
  },

  // Sources
  createSource(data: CreateSourceRequest): Promise<Source> {
    return request<Source>("/api/sources", {
      method: "POST",
      body: JSON.stringify(data),
    });
  },

  getSource(id: string): Promise<Source> {
    return request<Source>(`/api/sources/${id}`);
  },

  // Audits
  createAudit(data: CreateAuditRequest): Promise<Audit> {
    return request<Audit>("/api/audits", {
      method: "POST",
      body: JSON.stringify(data),
    });
  },

  getAudit(id: string): Promise<Audit> {
    return request<Audit>(`/api/audits/${id}`);
  },

  listAudits(limit = 20, offset = 0): Promise<Audit[]> {
    return request<Audit[]>(`/api/audits?limit=${limit}&offset=${offset}`);
  },

  getStats(): Promise<DashboardStats> {
    return request<DashboardStats>("/api/stats");
  },

  // Agents
  getAgents(): Promise<AgentInfo[]> {
    return request<AgentInfo[]>("/api/agents");
  },

  /** Feature 0039: live LLM provider health (/api/llm/health). */
  getLLMHealth(): Promise<LLMHealth> {
    return request<LLMHealth>("/api/llm/health");
  },

  checkCache(sourceId: string, types: string[]): Promise<CacheCheckResponse> {
    return request<CacheCheckResponse>(
      `/api/audits/cache?source_id=${sourceId}&types=${types.join(",")}`,
    );
  },

  // Memories
  searchMemories(query: string, limit = 20): Promise<AuditMemory[]> {
    return request<AuditMemory[]>(
      `/api/memories/search?q=${encodeURIComponent(query)}&limit=${limit}`,
    );
  },

  listMemories(auditId: string): Promise<AuditMemory[]> {
    return request<AuditMemory[]>(
      `/api/memories?audit_id=${auditId}`,
    );
  },

  getMemoryWithEdges(id: string): Promise<MemoryWithEdges> {
    return request<MemoryWithEdges>(`/api/memories/${id}`);
  },

  getMemoryEdges(id: string): Promise<MemoryEdge[]> {
    return request<MemoryEdge[]>(`/api/memories/${id}/edges`);
  },

  updateRemediation(id: string, status: string, notes: string): Promise<{ status: string }> {
    return request<{ status: string }>(`/api/memories/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status, notes }),
    });
  },

  // Lineage
  /**
   * One lineage row with everything the detail view needs. The endpoint
   * answers `{ lineage, events, evidence, seen_in }`; `normalizeLineageDetail`
   * merges that into the single row shape the UI reads (and passes a flat
   * payload through untouched).
   */
  async getLineage(id: string): Promise<FindingLineage> {
    return normalizeLineageDetail(await request<unknown>(`/api/lineage/${id}`));
  },

  listLineage(sourcePath: string, status?: string, limit = 50, offset = 0): Promise<FindingLineage[]> {
    let url = `/api/lineage?source_path=${encodeURIComponent(sourcePath)}&limit=${limit}&offset=${offset}`;
    if (status) url += `&status=${encodeURIComponent(status)}`;
    return request<FindingLineage[]>(url);
  },

  getLineageTimeline(id: string): Promise<LineageEvent[]> {
    return request<LineageEvent[]>(`/api/lineage/${id}/timeline`);
  },

  updateLineageStatus(id: string, status: string, notes?: string, ticketUrl?: string): Promise<FindingLineage> {
    return request<FindingLineage>(`/api/lineage/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status, notes, ticket_url: ticketUrl }),
    });
  },

  getAuditLineage(auditId: string): Promise<FindingLineage[]> {
    return request<FindingLineage[]>(`/api/audits/${auditId}/lineage`);
  },

  getProveResultsByFingerprint(fingerprint: string): Promise<ProveResult[]> {
    return request<ProveResult[]>(`/api/prove-results?fingerprint=${encodeURIComponent(fingerprint)}`);
  },

  // Targets and the aggregate report (feature 0091)
  listTargets(): Promise<TargetSummary[]> {
    return request<TargetSummary[]>("/api/targets");
  },

  listTargetScans(targetKey: string): Promise<TargetScan[]> {
    return request<TargetScan[]>(`/api/targets/${encodeURIComponent(targetKey)}/scans`);
  },

  /**
   * The aggregate is paged and filtered SERVER-side: `query` is the already
   * serialised search string (see `buildAggregateQuery`), so the wire format
   * has exactly one definition and a filter change is one request for one page.
   */
  getAggregate(targetKey: string, query = ""): Promise<AggregateResponse> {
    return request<AggregateResponse>(
      `/api/targets/${encodeURIComponent(targetKey)}/aggregate${query}`,
    );
  },

  // 0074 item 1b. Never deduplicated or cached: an explicit (empty) headers
  // object bypasses the in-flight map, and fetch skips the HTTP cache. It adds
  // no header of its own; send() still sets Content-Type and the CSRF header,
  // as on every request.
  maskedValues(auditId: string, findingId: string): Promise<MaskedValues> {
    return request<MaskedValues>(
      `/api/audits/${encodeURIComponent(auditId)}/findings/${encodeURIComponent(findingId)}/masked`,
      { cache: "no-store", headers: {} },
    );
  },

  // Feature 0110: the CBOM agent's stored CycloneDX document, or its CSV view.
  // The Blob keeps the server's media type. Never deduplicated or cached; a
  // 404 throws an ApiError whose message is the {error, reason} body.
  async getCbomDocument(auditId: string, format: CbomFormat): Promise<Blob> {
    const query = format === "csv" ? "?format=csv" : "";
    const response = await send(`/api/audits/${encodeURIComponent(auditId)}/cbom${query}`, { cache: "no-store" });
    return response.blob();
  },

  getAuditComparison(auditId: string): Promise<AuditComparison> {
    return request<AuditComparison>(`/api/audits/${auditId}/comparison`);
  },

  listAuditsBySource(sourcePath: string, limit = 20): Promise<Audit[]> {
    return request<Audit[]>(
      `/api/audits?source_path=${encodeURIComponent(sourcePath)}&limit=${limit}`,
    );
  },

  async getStreamToken(auditId: string): Promise<string> {
    const resp = await request<{ stream_token: string }>(
      `/api/audits/${auditId}/stream-token`,
      { method: "POST" },
    );
    return resp.stream_token;
  },

  getStreamUrl(auditId: string, streamToken: string): string {
    const base = `${API_BASE}/api/audits/${auditId}/stream`;
    return `${base}?stream_token=${encodeURIComponent(streamToken)}`;
  },

  // Filesystem browsing
  browseFilesystem(path: string): Promise<BrowseResponse> {
    return request<BrowseResponse>(
      `/api/filesystem/browse?path=${encodeURIComponent(path)}`,
    );
  },

  // Pipelines
  createPipeline(data: CreatePipelineRequest): Promise<Pipeline> {
    return request<Pipeline>("/api/pipelines", {
      method: "POST",
      body: JSON.stringify(data),
    });
  },

  listPipelines(limit = 20): Promise<Pipeline[]> {
    return request<Pipeline[]>(`/api/pipelines?limit=${limit}`);
  },

  getPipeline(id: string): Promise<Pipeline> {
    return request<Pipeline>(`/api/pipelines/${id}`);
  },

  // Discover
  getDiscoverResult(auditId: string): Promise<DiscoverResult> {
    return request<DiscoverResult>(`/api/audits/${auditId}/discover-result`);
  },

  getDiscoverResultsByTarget(targetUrl: string): Promise<DiscoverResult[]> {
    return request<DiscoverResult[]>(
      `/api/discover-results?target_url=${encodeURIComponent(targetUrl)}`,
    );
  },

  healthCheck(): Promise<{ status: string }> {
    return request<{ status: string }>("/health");
  },
};

export { ApiError };
