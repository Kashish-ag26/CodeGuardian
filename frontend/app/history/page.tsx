"use client";

import { Download, ExternalLink, History, Search, Trash2 } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import { AppShell } from "@/components/AppShell";
import { EmptyState } from "@/components/EmptyState";
import { TableSkeleton } from "@/components/Skeletons";
import { StatusBadge } from "@/components/StatusBadge";
import { api, ApiError } from "@/lib/api";
import { formatDate, scoreColor } from "@/lib/format";
import type { ScanSummary } from "@/types";

export default function HistoryPage() {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("ALL");
  const [scanType, setScanType] = useState("all");
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.listScans({ search, status, scan_type: scanType, limit: 100 });
      setScans(res.items);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Failed to load scan history");
    } finally {
      setLoading(false);
    }
  }, [search, status, scanType]);

  useEffect(() => {
    const t = setTimeout(load, 180);
    return () => clearTimeout(t);
  }, [load]);

  const handleDelete = async (scan: ScanSummary) => {
    if (!window.confirm(`Delete scan "${scan.project_name}" and all of its findings?`)) return;
    setDeletingId(scan.id);
    try {
      await api.deleteScan(scan.id);
      setScans((prev) => prev.filter((s) => s.id !== scan.id));
      toast.success("Scan deleted");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Could not delete scan");
    } finally {
      setDeletingId(null);
    }
  };

  const handleDownload = async (scan: ScanSummary) => {
    try {
      await api.downloadReport(scan.id, scan.project_name);
      toast.success("PDF report downloaded");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Failed to download report");
    }
  };

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-[#EEF2F6]">Scan History</h1>
            <p className="mt-1 text-sm text-[#9AA4B2]">
              Browse, reopen, export, or remove previous security scans persisted in SQLite.
            </p>
          </div>
          <Link
            href="/scan"
            className="rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-[#06120D] hover:bg-emerald-400 transition-colors"
          >
            New Scan
          </Link>
        </div>

        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-[#1F2733] bg-[#10141A] p-4">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[#6B7686]" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search project name or repository URL…"
              className="w-full rounded-lg border border-[#273140] bg-[#0B0E12] pl-8 pr-3 py-1.5 text-xs text-[#EEF2F6] placeholder-[#6B7686] focus:border-emerald-500 focus:outline-none"
            />
          </div>
          <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status"
            className="rounded-lg border border-[#273140] bg-[#0B0E12] px-3 py-1.5 text-xs text-[#EEF2F6]">
            <option value="ALL">All Statuses</option>
            <option value="COMPLETED">Completed</option>
            <option value="RUNNING">Running</option>
            <option value="QUEUED">Queued</option>
            <option value="FAILED">Failed</option>
          </select>
          <select value={scanType} onChange={(e) => setScanType(e.target.value)} aria-label="Filter by scan type"
            className="rounded-lg border border-[#273140] bg-[#0B0E12] px-3 py-1.5 text-xs text-[#EEF2F6]">
            <option value="all">All Sources</option>
            <option value="upload">Upload</option>
            <option value="github">GitHub</option>
            <option value="code">Paste Code</option>
          </select>
        </div>

        {loading ? (
          <div className="rounded-xl border border-[#1F2733] bg-[#10141A]">
            <TableSkeleton rows={5} />
          </div>
        ) : scans.length === 0 ? (
          <EmptyState
            icon={History}
            title="No scans found"
            description="Run your first scan or adjust the search and filter criteria."
            actionLabel="Start New Scan"
            actionHref="/scan"
          />
        ) : (
          <div className="rounded-xl border border-[#1F2733] bg-[#10141A] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#1F2733] bg-[#0B0E12] text-[#6B7686]">
                  <tr>
                    <th className="px-5 py-3 font-medium">Project / Repository</th>
                    <th className="px-4 py-3 font-medium">Source</th>
                    <th className="px-4 py-3 font-medium">Findings</th>
                    <th className="px-4 py-3 font-medium">Critical</th>
                    <th className="px-4 py-3 font-medium">Score</th>
                    <th className="px-4 py-3 font-medium">Status</th>
                    <th className="px-4 py-3 font-medium">Scan Date</th>
                    <th className="px-5 py-3 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2733]">
                  {scans.map((s) => (
                    <tr key={s.id} className="hover:bg-[#161B22]/70 transition-colors">
                      <td className="px-5 py-3.5">
                        <Link
                          href={`/scans/${s.id}`}
                          className="font-medium text-[#EEF2F6] hover:text-emerald-400 transition-colors"
                        >
                          {s.project_name}
                        </Link>
                        {s.repository_url && (
                          <div className="mt-0.5 text-[11px] text-[#6B7686] truncate max-w-[260px]">
                            {s.repository_url}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3.5 uppercase text-[10px] tracking-wider text-[#9AA4B2]">
                        {s.scan_type}
                      </td>
                      <td className="px-4 py-3.5 font-mono text-[#CBD5E1]">{s.total_findings}</td>
                      <td className="px-4 py-3.5 font-mono text-red-400">{s.critical_count}</td>
                      <td className="px-4 py-3.5 font-mono font-semibold" style={{ color: scoreColor(s.security_score) }}>
                        {s.security_score !== null ? `${s.security_score}/100` : "—"}
                      </td>
                      <td className="px-4 py-3.5">
                        <StatusBadge status={s.status} />
                      </td>
                      <td className="px-4 py-3.5 text-[#9AA4B2] whitespace-nowrap">
                        {formatDate(s.started_at)}
                      </td>
                      <td className="px-5 py-3.5">
                        <div className="flex items-center justify-end gap-2">
                          <Link
                            href={`/scans/${s.id}`}
                            className="rounded-md border border-[#273140] p-1.5 text-[#9AA4B2] hover:border-emerald-500/40 hover:text-emerald-300"
                            title="Open results"
                          >
                            <ExternalLink className="h-3.5 w-3.5" />
                          </Link>
                          {s.status === "COMPLETED" && (
                            <button
                              type="button"
                              onClick={() => handleDownload(s)}
                              className="rounded-md border border-[#273140] p-1.5 text-[#9AA4B2] hover:border-blue-500/40 hover:text-blue-300"
                              title="Download PDF report"
                            >
                              <Download className="h-3.5 w-3.5" />
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={deletingId === s.id}
                            onClick={() => handleDelete(s)}
                            className="rounded-md border border-[#273140] p-1.5 text-[#9AA4B2] hover:border-red-500/40 hover:text-red-400 disabled:opacity-40"
                            title="Delete scan"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </AppShell>
  );
}
