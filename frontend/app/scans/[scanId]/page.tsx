"use client";

import clsx from "clsx";
import {
  ArrowLeft,
  Clock,
  Download,
  FileCode2,
  Loader2,
  Search,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import { AppShell } from "@/components/AppShell";
import { EmptyState } from "@/components/EmptyState";
import { FindingDetailDrawer } from "@/components/FindingDetailDrawer";
import { ScanProgressCard } from "@/components/ScanProgressCard";
import { ScoreGauge } from "@/components/ScoreGauge";
import { SeverityBadge } from "@/components/SeverityBadge";
import { CardSkeleton, TableSkeleton } from "@/components/Skeletons";
import { StatusBadge } from "@/components/StatusBadge";
import { api, ApiError } from "@/lib/api";
import { formatDate, formatDuration } from "@/lib/format";
import type { Finding, FindingListResponse, ScanDetail } from "@/types";

export default function ScanResultsPage() {
  const params = useParams<{ scanId: string }>();
  const scanId = params?.scanId;

  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [findingsData, setFindingsData] = useState<FindingListResponse | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Filters & sorting
  const [severity, setSeverity] = useState("ALL");
  const [category, setCategory] = useState("ALL");
  const [fileFilter, setFileFilter] = useState("ALL");
  const [scannerFilter, setScannerFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState("severity");
  const [sortOrder, setSortOrder] = useState("asc");

  const loadScan = useCallback(async () => {
    if (!scanId) return null;
    const s = await api.getScan(scanId);
    setScan(s);
    return s;
  }, [scanId]);

  const loadFindings = useCallback(async () => {
    if (!scanId) return;
    const f = await api.listFindings(scanId, {
      severity,
      category,
      file: fileFilter,
      scanner: scannerFilter,
      status: statusFilter,
      search,
      sort_by: sortBy,
      order: sortOrder,
    });
    setFindingsData(f);
  }, [scanId, severity, category, fileFilter, scannerFilter, statusFilter, search, sortBy, sortOrder]);

  useEffect(() => {
    let active = true;
    loadScan()
      .then((s) => {
        if (active && s && s.status === "COMPLETED") {
          return loadFindings();
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof ApiError ? err.message : "Failed to load scan");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [loadScan, loadFindings]);

  // Poll while scan is in progress
  useEffect(() => {
    if (!scan || scan.status === "COMPLETED" || scan.status === "FAILED") return;
    const timer = setInterval(async () => {
      try {
        const updated = await loadScan();
        if (updated?.status === "COMPLETED") {
          await loadFindings();
        }
      } catch {
        // retry next tick
      }
    }, 1500);
    return () => clearInterval(timer);
  }, [scan, loadScan, loadFindings]);

  const handleFindingUpdated = (updated: Finding) => {
    setSelected(updated);
    setFindingsData((prev) =>
      prev
        ? {
            ...prev,
            items: prev.items.map((f) => (f.id === updated.id ? updated : f)),
          }
        : prev
    );
  };

  const handleDownloadPdf = async () => {
    if (!scan) return;
    setDownloading(true);
    try {
      await api.downloadReport(scan.id, scan.project_name);
      toast.success("PDF security report downloaded");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Could not generate report");
    } finally {
      setDownloading(false);
    }
  };

  const clearFilters = () => {
    setSeverity("ALL");
    setCategory("ALL");
    setFileFilter("ALL");
    setScannerFilter("all");
    setStatusFilter("ALL");
    setSearch("");
  };

  const facets = findingsData?.facets || { files: [], scanners: [], categories: [], statuses: [], severities: [] };
  const items = findingsData?.items || [];

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <Link
              href="/history"
              className="inline-flex items-center gap-1.5 text-xs text-[#9AA4B2] hover:text-[#EEF2F6]"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Back to Scan History
            </Link>
            <h1 className="text-2xl font-semibold tracking-tight text-[#EEF2F6]">
              {scan?.project_name || "Scan Results"}
            </h1>
            {scan && (
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[#9AA4B2]">
                <span className="font-mono">ID: {scan.id.slice(0, 12)}</span>
                <span>{formatDate(scan.started_at)}</span>
                <span className="inline-flex items-center gap-1">
                  <Clock className="h-3 w-3" />
                  {formatDuration(scan.duration_seconds)}
                </span>
                {scan.languages && scan.languages.length > 0 && (
                  <span>Languages: {scan.languages.join(", ")}</span>
                )}
              </div>
            )}
          </div>
          {scan && (scan.status === "COMPLETED" || scan.status === "FAILED") && (
            <button
              type="button"
              disabled={downloading}
              onClick={handleDownloadPdf}
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-[#06120D] hover:bg-emerald-400 disabled:opacity-50 transition-colors"
            >
              {downloading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Download className="h-4 w-4" />}
              Download PDF Report
            </button>
          )}
        </div>

        {loading && (
          <div className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-3">
              <CardSkeleton />
              <CardSkeleton />
              <CardSkeleton />
            </div>
            <div className="rounded-xl border border-[#1F2733] bg-[#10141A]">
              <TableSkeleton rows={6} />
            </div>
          </div>
        )}

        {!loading && error && (
          <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-5 text-sm text-red-300">
            {error}
          </div>
        )}

        {!loading && scan && (scan.status === "QUEUED" || scan.status === "RUNNING") && (
          <ScanProgressCard scan={scan} />
        )}

        {!loading && scan && scan.status === "FAILED" && (
          <ScanProgressCard scan={scan} />
        )}

        {!loading && scan && scan.status === "COMPLETED" && (
          <>
            {/* Overview grid */}
            <div className="grid gap-5 lg:grid-cols-12">
              <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-5 lg:col-span-3 flex flex-col items-center justify-center text-center">
                <ScoreGauge score={scan.security_score} status={scan.score_status} size={120} />
                <p className="mt-3 text-[11px] leading-relaxed text-[#6B7686]">
                  Simplified heuristic score (not a certification).
                </p>
              </div>

              <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-5 lg:col-span-9 space-y-5">
                {/* Clickable severity strip */}
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                  {([
                    { key: "CRITICAL", label: "Critical", count: scan.critical_count, color: "text-red-400", border: "border-red-500/30" },
                    { key: "HIGH", label: "High", count: scan.high_count, color: "text-orange-400", border: "border-orange-500/30" },
                    { key: "MEDIUM", label: "Medium", count: scan.medium_count, color: "text-yellow-400", border: "border-yellow-500/30" },
                    { key: "LOW", label: "Low", count: scan.low_count, color: "text-blue-400", border: "border-blue-500/30" },
                    { key: "INFO", label: "Info", count: scan.info_count, color: "text-slate-400", border: "border-slate-500/30" },
                  ] as const).map((s) => (
                    <button
                      key={s.key}
                      type="button"
                      onClick={() => setSeverity((cur) => (cur === s.key ? "ALL" : s.key))}
                      className={clsx(
                        "rounded-lg border bg-[#0B0E12] p-3 text-left transition-colors",
                        severity === s.key ? `${s.border} bg-[#161B22]` : "border-[#1F2733] hover:border-[#2C3748]"
                      )}
                    >
                      <div className="text-[11px] font-medium uppercase tracking-wide text-[#9AA4B2]">
                        {s.label}
                      </div>
                      <div className={`mt-1 text-2xl font-semibold tabular-nums ${s.color}`}>
                        {s.count}
                      </div>
                    </button>
                  ))}
                </div>

                {/* Scanner execution summary */}
                {scan.scanner_summary && (
                  <div className="space-y-2">
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-[#6B7686]">
                      Scanner Execution Summary
                    </div>
                    <div className="grid gap-2 sm:grid-cols-2">
                      {Object.entries(scan.scanner_summary).map(([name, info]) => (
                        <div
                          key={name}
                          className="flex items-start justify-between gap-3 rounded-lg border border-[#1F2733] bg-[#0B0E12] px-3 py-2 text-xs"
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="font-mono font-semibold text-[#EEF2F6]">{name}</span>
                              <StatusBadge status={info.status} />
                            </div>
                            {info.message && (
                              <p className="mt-1 text-[11px] text-[#6B7686] line-clamp-2">
                                {info.message}
                              </p>
                            )}
                          </div>
                          <span className="shrink-0 font-mono text-[11px] text-[#9AA4B2]">
                            {info.findings} raw
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>

            {/* Hotspots & categories */}
            {(scan.most_vulnerable_files.length > 0 || scan.top_categories.length > 0) && (
              <div className="grid gap-5 md:grid-cols-2">
                <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-5">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
                    Most Affected Files
                  </h2>
                  <div className="mt-3 space-y-2">
                    {scan.most_vulnerable_files.slice(0, 5).map((fp) => (
                      <button
                        key={fp.file_path}
                        type="button"
                        onClick={() => setFileFilter((cur) => (cur === fp.file_path ? "ALL" : fp.file_path))}
                        className="flex w-full items-center justify-between rounded-lg border border-[#1F2733] bg-[#0B0E12] px-3 py-2 text-xs hover:border-emerald-500/30 transition-colors"
                      >
                        <span className="inline-flex items-center gap-2 font-mono text-[#CBD5E1] truncate">
                          <FileCode2 className="h-3.5 w-3.5 shrink-0 text-[#6B7686]" />
                          {fp.file_path}
                        </span>
                        <span className="shrink-0 font-mono text-[#9AA4B2]">
                          {fp.count} finding{fp.count === 1 ? "" : "s"}
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
                <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-5">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
                    Vulnerability Categories
                  </h2>
                  <div className="mt-3 flex flex-wrap gap-2">
                    {scan.top_categories.map((cat) => (
                      <button
                        key={cat.category}
                        type="button"
                        onClick={() => setCategory((cur) => (cur === cat.category ? "ALL" : cat.category))}
                        className={clsx(
                          "rounded-lg border px-3 py-1.5 text-xs transition-colors",
                          category === cat.category
                            ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                            : "border-[#1F2733] bg-[#0B0E12] text-[#CBD5E1] hover:border-[#2C3748]"
                        )}
                      >
                        {cat.category} <span className="ml-1 font-mono text-[#6B7686]">{cat.count}</span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* Findings filter toolbar + list */}
            <div className="rounded-xl border border-[#1F2733] bg-[#10141A] overflow-hidden">
              <div className="flex flex-wrap items-center gap-3 border-b border-[#1F2733] bg-[#0B0E12] p-4">
                <div className="relative flex-1 min-w-[200px]">
                  <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[#6B7686]" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Search title, CWE, file, rule…"
                    className="w-full rounded-lg border border-[#273140] bg-[#10141A] pl-8 pr-3 py-1.5 text-xs text-[#EEF2F6] placeholder-[#6B7686] focus:border-emerald-500 focus:outline-none"
                  />
                </div>
                <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Filter by severity"
                  className="rounded-lg border border-[#273140] bg-[#10141A] px-2.5 py-1.5 text-xs text-[#EEF2F6]">
                  <option value="ALL">All Severities</option>
                  {["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
                <select value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Filter by category"
                  className="rounded-lg border border-[#273140] bg-[#10141A] px-2.5 py-1.5 text-xs text-[#EEF2F6]">
                  <option value="ALL">All Categories</option>
                  {facets.categories.map((c) => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
                <select value={fileFilter} onChange={(e) => setFileFilter(e.target.value)} aria-label="Filter by file"
                  className="rounded-lg border border-[#273140] bg-[#10141A] px-2.5 py-1.5 text-xs text-[#EEF2F6] max-w-[180px]">
                  <option value="ALL">All Files</option>
                  {facets.files.map((fp) => (
                    <option key={fp} value={fp}>{fp}</option>
                  ))}
                </select>
                <select value={scannerFilter} onChange={(e) => setScannerFilter(e.target.value)} aria-label="Filter by scanner"
                  className="rounded-lg border border-[#273140] bg-[#10141A] px-2.5 py-1.5 text-xs text-[#EEF2F6]">
                  <option value="all">All Scanners</option>
                  {facets.scanners.map((sc) => (
                    <option key={sc} value={sc}>{sc}</option>
                  ))}
                </select>
                <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} aria-label="Filter by status"
                  className="rounded-lg border border-[#273140] bg-[#10141A] px-2.5 py-1.5 text-xs text-[#EEF2F6]">
                  <option value="ALL">All Statuses</option>
                  {["OPEN", "REVIEWED", "RESOLVED", "FALSE_POSITIVE"].map((st) => (
                    <option key={st} value={st}>{st.replace(/_/g, " ")}</option>
                  ))}
                </select>
                <select
                  value={`${sortBy}:${sortOrder}`}
                  onChange={(e) => {
                    const [sb, so] = e.target.value.split(":");
                    setSortBy(sb);
                    setSortOrder(so);
                  }}
                  aria-label="Sort findings"
                  className="rounded-lg border border-[#273140] bg-[#10141A] px-2.5 py-1.5 text-xs text-[#EEF2F6]"
                >
                  <option value="severity:asc">Severity (High → Low)</option>
                  <option value="severity:desc">Severity (Low → High)</option>
                  <option value="file:asc">File (A → Z)</option>
                  <option value="scanner:asc">Scanner (A → Z)</option>
                </select>
              </div>

              {scan.total_findings === 0 ? (
                <div className="p-8">
                  <EmptyState
                    icon={ShieldCheck}
                    title="No vulnerabilities detected"
                    description="The configured scanners completed without reporting findings. Note that static analysis cannot guarantee the absence of all defects."
                  />
                </div>
              ) : items.length === 0 ? (
                <div className="p-10 text-center space-y-3">
                  <p className="text-sm text-[#9AA4B2]">No findings match the current filters.</p>
                  <button
                    type="button"
                    onClick={clearFilters}
                    className="rounded-lg border border-[#273140] px-3 py-1.5 text-xs text-[#EEF2F6] hover:border-emerald-500/40"
                  >
                    Clear Filters
                  </button>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-[#1F2733] bg-[#0B0E12]/60 text-[#6B7686]">
                      <tr>
                        <th className="px-4 py-3 font-medium">Severity</th>
                        <th className="px-4 py-3 font-medium">Vulnerability</th>
                        <th className="px-4 py-3 font-medium">Location</th>
                        <th className="px-4 py-3 font-medium">Scanner</th>
                        <th className="px-4 py-3 font-medium">AI</th>
                        <th className="px-4 py-3 font-medium">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1F2733]">
                      {items.map((f) => (
                        <tr
                          key={f.id}
                          onClick={() => setSelected(f)}
                          className="cursor-pointer hover:bg-[#161B22] transition-colors"
                        >
                          <td className="px-4 py-3.5 align-top">
                            <SeverityBadge severity={f.severity} size="xs" />
                          </td>
                          <td className="px-4 py-3.5 align-top max-w-md">
                            <div className="font-medium text-[#EEF2F6]">{f.title}</div>
                            <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-[#6B7686]">
                              <span>{f.category}</span>
                              {f.cwe && <span className="font-mono text-[#9AA4B2]">{f.cwe}</span>}
                              {f.owasp && <span className="truncate max-w-[180px]">{f.owasp.split(" - ")[0]}</span>}
                            </div>
                          </td>
                          <td className="px-4 py-3.5 align-top font-mono text-[11px] text-[#CBD5E1] whitespace-nowrap">
                            {f.file_path}
                            {f.line_start ? `:${f.line_start}` : ""}
                          </td>
                          <td className="px-4 py-3.5 align-top">
                            <span className="rounded border border-[#273140] bg-[#0B0E12] px-2 py-0.5 font-mono text-[10px] text-[#9AA4B2]">
                              {f.scanner}
                            </span>
                          </td>
                          <td className="px-4 py-3.5 align-top">
                            {f.ai_status === "COMPLETED" ? (
                              <span className="inline-flex items-center gap-1 rounded border border-blue-500/30 bg-blue-500/12 px-2 py-0.5 text-[10px] font-medium text-blue-300">
                                <Sparkles className="h-3 w-3" />
                                Ready
                              </span>
                            ) : (
                              <span className="text-[11px] text-[#6B7686]">—</span>
                            )}
                          </td>
                          <td className="px-4 py-3.5 align-top">
                            <StatusBadge status={f.status} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <div className="border-t border-[#1F2733] bg-[#0B0E12] px-4 py-2.5 text-[11px] text-[#6B7686]">
                    Showing {items.length} of {scan.total_findings} finding(s). Click any row to inspect details, AI explanation, and suggested fix.
                  </div>
                </div>
              )}
            </div>
          </>
        )}
      </div>

      <FindingDetailDrawer
        finding={selected}
        aiEnabled={Boolean(scan?.ai_enabled)}
        onClose={() => setSelected(null)}
        onUpdated={handleFindingUpdated}
      />
    </AppShell>
  );
}
