import type {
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

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    cache: "no-store",
    headers: {
      ...(init?.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      ...(init?.headers || {}),
    },
  });

  if (!res.ok) {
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
    throw new ApiError(detail, res.status);
  }
  return res.json() as Promise<T>;
}

export const api = {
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
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable && onProgress) {
          onProgress(Math.round((ev.loaded / ev.total) * 100));
        }
      };
      xhr.onload = () => {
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
    });
    if (!res.ok) {
      let msg = `Failed to generate report (${res.status})`;
      try {
        const d = await res.json();
        if (d?.detail) msg = d.detail;
      } catch {
        // ignore
      }
      throw new ApiError(msg, res.status);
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
