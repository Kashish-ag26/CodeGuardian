"use client";

import { ArrowRight, Download, FileText, Loader2 } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { AppShell } from "@/components/AppShell";
import { EmptyState } from "@/components/EmptyState";
import { TableSkeleton } from "@/components/Skeletons";
import { api, ApiError } from "@/lib/api";
import { formatDate, scoreColor } from "@/lib/format";
import type { ScanSummary } from "@/types";

const REPORT_SECTIONS = [
  "Project & Source Information",
  "Scan Metadata & Engine Status",
  "Heuristic Security Score",
  "Executive Summary",
  "Severity Distribution",
  "Detailed Vulnerability Findings",
  "Redacted Code Snippets",
  "Gemini AI Security Explanations",
  "Recommended Secure Fixes",
  "Prioritized Recommendations",
];

export default function ReportsPage() {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api
      .listScans({ status: "COMPLETED", limit: 100 })
      .then((res) => {
        if (active) setScans(res.items);
      })
      .catch((err) => {
        if (active) toast.error(err instanceof ApiError ? err.message : "Failed to load reports");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleDownload = async (scan: ScanSummary) => {
    setDownloadingId(scan.id);
    try {
      await api.downloadReport(scan.id, scan.project_name);
      toast.success(`Downloaded PDF for ${scan.project_name}`);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Report generation failed");
    } finally {
      setDownloadingId(null);
    }
  };

  return (
    <AppShell>
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#EEF2F6]">Security Reports</h1>
          <p className="mt-1 text-sm text-[#9AA4B2]">
            Generate real, downloadable PDF security reports backed by ReportLab and persisted scan findings.
          </p>
        </div>

        <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-5">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
            Every Generated PDF Includes
          </h2>
          <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
            {REPORT_SECTIONS.map((item, idx) => (
              <div
                key={item}
                className="flex items-center gap-2 rounded-lg border border-[#1F2733] bg-[#0B0E12] px-3 py-2 text-xs text-[#CBD5E1]"
              >
                <span className="font-mono text-[10px] text-emerald-400">{String(idx + 1).padStart(2, "0")}</span>
                <span className="truncate">{item}</span>
              </div>
            ))}
          </div>
        </div>

        {loading ? (
          <div className="rounded-xl border border-[#1F2733] bg-[#10141A]">
            <TableSkeleton rows={4} />
          </div>
        ) : scans.length === 0 ? (
          <EmptyState
            icon={FileText}
            title="No completed scans to export"
            description="Complete a security scan first to generate downloadable PDF reports."
            actionLabel="Start a Security Scan"
            actionHref="/scan"
          />
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {scans.map((s) => (
              <div
                key={s.id}
                className="flex flex-col justify-between rounded-xl border border-[#1F2733] bg-[#10141A] p-5 hover:border-[#2C3748] transition-colors"
              >
                <div className="flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <h3 className="truncate text-base font-semibold text-[#EEF2F6]">
                      {s.project_name}
                    </h3>
                    <p className="mt-0.5 text-xs text-[#6B7686]">
                      {formatDate(s.completed_at || s.started_at)} · {s.scan_type.toUpperCase()}
                    </p>
                  </div>
                  <div className="text-right shrink-0">
                    <div
                      className="text-xl font-semibold tabular-nums"
                      style={{ color: scoreColor(s.security_score) }}
                    >
                      {s.security_score ?? "—"}
                    </div>
                    <div className="text-[10px] uppercase tracking-wider text-[#6B7686]">Score</div>
                  </div>
                </div>

                <div className="mt-4 flex flex-wrap gap-3 text-xs">
                  <span className="text-[#CBD5E1]">
                    Total: <strong className="font-mono">{s.total_findings}</strong>
                  </span>
                  <span className="text-red-400">
                    Crit: <strong className="font-mono">{s.critical_count}</strong>
                  </span>
                  <span className="text-orange-400">
                    High: <strong className="font-mono">{s.high_count}</strong>
                  </span>
                  <span className="text-yellow-400">
                    Med: <strong className="font-mono">{s.medium_count}</strong>
                  </span>
                  <span className="text-blue-400">
                    Low: <strong className="font-mono">{s.low_count}</strong>
                  </span>
                </div>

                <div className="mt-5 flex items-center justify-between gap-3 border-t border-[#1F2733] pt-4">
                  <Link
                    href={`/scans/${s.id}`}
                    className="inline-flex items-center gap-1 text-xs font-medium text-[#9AA4B2] hover:text-[#EEF2F6]"
                  >
                    View Findings
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                  <button
                    type="button"
                    disabled={downloadingId === s.id}
                    onClick={() => handleDownload(s)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-[#06120D] hover:bg-emerald-400 disabled:opacity-50 transition-colors"
                  >
                    {downloadingId === s.id ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Download className="h-3.5 w-3.5" />
                    )}
                    Download PDF
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </AppShell>
  );
}
