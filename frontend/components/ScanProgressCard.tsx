"use client";

import clsx from "clsx";
import { AlertCircle, CheckCircle2, Loader2, MinusCircle } from "lucide-react";
import type { ScanDetail } from "@/types";

const STAGE_LABELS: Record<string, string> = {
  QUEUED: "Queued",
  FETCH_GITHUB: "Fetch GitHub Repository",
  DISCOVER: "Index Source Files",
  SEMGREP: "Semgrep SAST Scan",
  BANDIT: "Bandit Python Scan",
  GITLEAKS: "Gitleaks Secret Detection",
  PIP_AUDIT: "pip-audit Dependency Check",
  NORMALIZE: "Redaction & Deduplication",
  AI_ANALYSIS: "Gemini AI Security Analysis",
  COMPLETE: "Finalize Report",
};

export function ScanProgressCard({ scan }: { scan: ScanDetail }) {
  const stages = scan.scan_type === "github"
    ? ["FETCH_GITHUB", "DISCOVER", "SEMGREP", "BANDIT", "GITLEAKS", "PIP_AUDIT", "NORMALIZE", "AI_ANALYSIS", "COMPLETE"]
    : ["DISCOVER", "SEMGREP", "BANDIT", "GITLEAKS", "PIP_AUDIT", "NORMALIZE", "AI_ANALYSIS", "COMPLETE"];

  const latestByStage = new Map<string, { status: string; message: string }>();
  for (const log of scan.logs || []) {
    latestByStage.set(log.stage, { status: log.status, message: log.message });
  }

  return (
    <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1F2733] pb-4">
        <div>
          <h3 className="text-base font-semibold text-[#EEF2F6]">
            {scan.status === "FAILED" ? "Scan Failed" : scan.status === "COMPLETED" ? "Scan Completed" : "Scanning in Progress"}
          </h3>
          <p className="mt-0.5 text-sm text-[#9AA4B2]">
            Project: <span className="text-[#EEF2F6] font-medium">{scan.project_name}</span>
          </p>
        </div>
        <span className="rounded-md border border-[#1F2733] bg-[#0B0E12] px-2.5 py-1 font-mono text-xs text-[#9AA4B2]">
          ID: {scan.id.slice(0, 10)}
        </span>
      </div>

      {scan.error_message && (
        <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
          <span>{scan.error_message}</span>
        </div>
      )}

      <div className="mt-5 grid gap-2">
        {stages.map((stage) => {
          const entry = latestByStage.get(stage);
          const status = entry?.status || "PENDING";
          return (
            <div
              key={stage}
              className={clsx(
                "flex items-start justify-between gap-4 rounded-lg border px-3.5 py-2.5 text-sm transition-colors",
                status === "STARTED"
                  ? "border-blue-500/30 bg-blue-500/8"
                  : status === "COMPLETED"
                    ? "border-emerald-500/20 bg-emerald-500/5"
                    : status === "FAILED"
                      ? "border-red-500/30 bg-red-500/8"
                      : "border-[#1F2733] bg-[#0B0E12]/60"
              )}
            >
              <div className="flex items-start gap-2.5 min-w-0">
                {status === "STARTED" && <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-blue-400" />}
                {status === "COMPLETED" && <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />}
                {status === "FAILED" && <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />}
                {(status === "SKIPPED" || status === "WARNING") && (
                  <MinusCircle className="mt-0.5 h-4 w-4 shrink-0 text-yellow-400" />
                )}
                {status === "PENDING" && <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-[#303A48]" />}
                <div className="min-w-0">
                  <div className={clsx("font-medium", status === "PENDING" ? "text-[#6B7686]" : "text-[#EEF2F6]")}>
                    {STAGE_LABELS[stage] || stage}
                  </div>
                  {entry?.message && (
                    <p className="mt-0.5 text-xs text-[#9AA4B2] break-words">{entry.message}</p>
                  )}
                </div>
              </div>
              <span className="shrink-0 text-[10px] font-medium uppercase tracking-wider text-[#6B7686]">
                {status}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
