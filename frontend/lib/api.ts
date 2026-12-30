import type {
  AuthUser,
  DashboardActivity,
  DashboardStats,
  Finding,
  FindingListResponse,
  FindingStatus,
  GitHubRepoInfo,
  HealthResponse,
  ScanDetail,
  ScanLanguage,
  ScanListResponse,
} from "@/types";

export const API_BASE = (
  (typeof process !== "undefined" && process.env.NEXT_PUBLIC_API_URL) ||
  "http://localhost:8000"
).replace(/\/+$/, "");

// Access token lives ONLY in JS module memory (never localStorage / sessionStorage).
// Page reloads restore it via the first-party HttpOnly `cg_session` cookie through `/api/auth/session`.
let memoryAccessToken: string | null = null;
let unauthorizedListener: (() => void) | null = null;
let sessionBootstrapPromise: Promise<unknown> | null = null;
let refreshInFlight: Promise<string | null> | null = null;

export function setAccessToken(token: string | null) {
  memoryAccessToken = token;
}

export function setSessionBootstrap(promise: Promise<unknown> | null) {
  sessionBootstrapPromise = promise;
}

export function onUnauthorized(fn: (() => void) | null) {
  unauthorizedListener = fn;
}

function authHeaders(): Record<string, string> {
  return memoryAccessToken ? { Authorization: `Bearer ${memoryAccessToken}` } : {};
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function refreshSessionToken(): Promise<string | null> {
  if (!refreshInFlight) {
    refreshInFlight = localAuthRequest<{
      authenticated: boolean;
      user: AuthUser | null;
      access_token: string | null;
    }>("/api/auth/session")
      .then((res) => {
        if (res.authenticated && res.access_token) {
          memoryAccessToken = res.access_token;
          return res.access_token;
        }
        return null;
      })
      .catch(() => null)
      .finally(() => {
        refreshInFlight = null;
      });
  }
  return refreshInFlight;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function parseError(res: Response): Promise<string> {
  let detail = `Request failed (${res.status})`;
  try {
    const data = await res.json();
    if (typeof data?.detail === "string") detail = data.detail;
    else if (Array.isArray(data?.detail)) {
      detail = data.detail.map((d: { msg?: string }) => d.msg).filter(Boolean).join("; ") || detail;
    }
  } catch {
    // ignore non-JSON error body
  }
  return detail;
}

function isGatewayError(res: Response): boolean {
  if (res.status !== 502 && res.status !== 503 && res.status !== 504) return false;
  const contentType = res.headers.get("content-type") || "";
  return !contentType.toLowerCase().includes("application/json");
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  if (path !== "/api/health" && sessionBootstrapPromise) {
    await sessionBootstrapPromise;
  }

  const method = (init?.method || "GET").toUpperCase();
  const canRetryTransient = method === "GET" || path === "/api/scans/github/inspect";

  const doFetch = () =>
    fetch(`${API_BASE}${path}`, {
      ...init,
      cache: "no-store",
      headers: {
        ...(init?.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
        ...authHeaders(),
        ...(init?.headers || {}),
      },
    });

  let res: Response;
  try {
    res = await doFetch();
  } catch (err) {
    if (!canRetryTransient) throw err;
    await delay(1200);
    res = await doFetch();
  }

  if (canRetryTransient && isGatewayError(res)) {
    await delay(1200);
    res = await doFetch();
  }

  if (res.status === 401 && path !== "/api/health") {
    const refreshedToken = await refreshSessionToken();
    if (refreshedToken) {
      res = await doFetch();
    }
    if (res.status === 401) {
      unauthorizedListener?.();
    }
  }

  if (!res.ok) {
    throw new ApiError(await parseError(res), res.status);
  }
  return res.json() as Promise<T>;
}

async function localAuthRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    cache: "no-store",
    credentials: "same-origin",
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers || {}),
    },
  });
  if (!res.ok) {
    throw new ApiError(await parseError(res), res.status);
  }
  return res.json() as Promise<T>;
}

export const api = {
  // Same-origin Next.js BFF auth routes (HttpOnly cookie session)
  authSession: () =>
    localAuthRequest<{ authenticated: boolean; user: AuthUser | null; access_token: string | null }>(
      "/api/auth/session"
    ),

  authLogin: (email: string, password: string) =>
    localAuthRequest<{ user: AuthUser; access_token: string }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),

  authRegister: (email: string, password: string) =>
    localAuthRequest<{ user: AuthUser; access_token: string }>("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),

  authLogout: () =>
    localAuthRequest<{ logged_out: boolean }>("/api/auth/logout", {
      method: "POST",
    }),

  health: () => request<HealthResponse>("/api/health"),

  dashboardStats: () => request<DashboardStats>("/api/dashboard/stats"),

  dashboardActivity: (days = 14) =>
    request<DashboardActivity>(`/api/dashboard/activity?days=${days}`),

  listScans: (params?: { search?: string; status?: string; scan_type?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.status && params.status !== "ALL") qs.set("status", params.status);
    if (params?.scan_type && params.scan_type !== "all") qs.set("scan_type", params.scan_type);
    if (params?.limit) qs.set("limit", String(params.limit));
    if (params?.offset) qs.set("offset", String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<ScanListResponse>(`/api/scans${suffix}`);
  },

  getScan: (scanId: string) => request<ScanDetail>(`/api/scans/${encodeURIComponent(scanId)}`),

  deleteScan: (scanId: string) =>
    request<{ deleted: boolean; id: string }>(`/api/scans/${encodeURIComponent(scanId)}`, {
      method: "DELETE",
    }),

  listFindings: (
    scanId: string,
    params?: {
      severity?: string;
      category?: string;
      file?: string;
      scanner?: string;
      status?: string;
      search?: string;
      sort_by?: string;
      order?: string;
    }
  ) => {
    const qs = new URLSearchParams();
    Object.entries(params || {}).forEach(([k, v]) => {
      if (v && v !== "ALL" && v !== "all") qs.set(k, v);
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<FindingListResponse>(`/api/scans/${encodeURIComponent(scanId)}/findings${suffix}`);
  },

  getFinding: (findingId: string) => request<Finding>(`/api/findings/${encodeURIComponent(findingId)}`),

  updateFindingStatus: (findingId: string, status: FindingStatus) =>
    request<Finding>(`/api/findings/${encodeURIComponent(findingId)}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),

  analyzeFinding: (findingId: string, force = false) =>
    request<Finding>(`/api/findings/${encodeURIComponent(findingId)}/analyze`, {
      method: "POST",
      body: JSON.stringify({ force }),
    }),

  suggestFix: (findingId: string, force = false) =>
    request<Finding>(`/api/findings/${encodeURIComponent(findingId)}/suggest-fix`, {
      method: "POST",
      body: JSON.stringify({ force }),
    }),

  inspectGithub: (repository_url: string) =>
    request<GitHubRepoInfo>("/api/scans/github/inspect", {
      method: "POST",
      body: JSON.stringify({ repository_url }),
    }),

  scanGithub: (payload: { repository_url: string; branch?: string; auto_analyze: boolean }) =>
    request<ScanDetail>("/api/scans/github", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  scanCode: (payload: { code: string; language: ScanLanguage; project_name: string; auto_analyze: boolean }) =>
    request<ScanDetail>("/api/scans/code", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  /** Upload source files / ZIP with real progress tracking via XMLHttpRequest. */
  uploadScan: (
    files: File[],
    projectName: string,
    autoAnalyze: boolean,
    onProgress?: (percent: number) => void
  ): Promise<ScanDetail> => {
    return new Promise((resolve, reject) => {
      const form = new FormData();
      files.forEach((f) => form.append("files", f));
      if (projectName.trim()) form.append("project_name", projectName.trim());
      form.append("auto_analyze", String(autoAnalyze));

      const xhr = new XMLHttpRequest();
      xhr.open("POST", `${API_BASE}/api/scans/upload`);
      if (memoryAccessToken) {
        xhr.setRequestHeader("Authorization", `Bearer ${memoryAccessToken}`);
      }
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable && onProgress) {
          onProgress(Math.round((ev.loaded / ev.total) * 100));
        }
      };
      xhr.onload = () => {
        if (xhr.status === 401) {
          unauthorizedListener?.();
        }
        let parsed: unknown = null;
        try {
          parsed = JSON.parse(xhr.responseText || "{}");
        } catch {
          // ignore
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(parsed as ScanDetail);
        } else {
          const detail =
            (parsed as { detail?: string })?.detail || `Upload failed (${xhr.status})`;
          reject(new ApiError(detail, xhr.status));
        }
      };
      xhr.onerror = () => reject(new ApiError("Network error while uploading files. Is the backend running?", 0));
      xhr.send(form);
    });
  },

  reportUrl: (scanId: string) => `${API_BASE}/api/scans/${encodeURIComponent(scanId)}/report`,

  downloadReport: async (scanId: string, projectName: string) => {
    const res = await fetch(`${API_BASE}/api/scans/${encodeURIComponent(scanId)}/report`, {
      cache: "no-store",
      headers: { ...authHeaders() },
    });
    if (res.status === 401) {
      unauthorizedListener?.();
    }
    if (!res.ok) {
      throw new ApiError(await parseError(res), res.status);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const safe = projectName.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 50) || "scan";
    a.href = url;
    a.download = `CodeGuardian_Report_${safe}_${scanId.slice(0, 8)}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};
