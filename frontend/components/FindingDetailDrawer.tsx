"use client";

import clsx from "clsx";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  FileCode2,
  Info,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Wrench,
  X,
} from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import type { Finding, FindingStatus } from "@/types";
import { CodeBlock } from "./CodeBlock";
import { SeverityBadge } from "./SeverityBadge";
import { StatusBadge } from "./StatusBadge";

const STATUS_OPTIONS: FindingStatus[] = ["OPEN", "REVIEWED", "RESOLVED", "FALSE_POSITIVE"];

export function FindingDetailDrawer({
  finding,
  aiEnabled,
  onClose,
  onUpdated,
}: {
  finding: Finding | null;
  aiEnabled: boolean;
  onClose: () => void;
  onUpdated: (updated: Finding) => void;
}) {
  const [analyzing, setAnalyzing] = useState(false);
  const [suggesting, setSuggesting] = useState(false);
  const [updatingStatus, setUpdatingStatus] = useState(false);
  const [copiedFix, setCopiedFix] = useState(false);
  const [diffMode, setDiffMode] = useState<"compare" | "after">("compare");

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    if (finding) {
      window.addEventListener("keydown", onKey);
    }
    return () => window.removeEventListener("keydown", onKey);
  }, [finding, onClose]);

  if (!finding) return null;

  const activeFix = finding.suggested_fix || (finding.ai_analysis
    ? {
        remediation: finding.ai_analysis.remediation,
        fixed_code: finding.ai_analysis.fixed_code,
        why_fix_works: finding.ai_analysis.why_fix_works,
        verification_steps: finding.ai_analysis.verification_steps,
        references: finding.ai_analysis.references,
        disclaimer: finding.ai_analysis.disclaimer,
      }
    : null);

  const handleStatusChange = async (newStatus: FindingStatus) => {
    setUpdatingStatus(true);
    try {
      const updated = await api.updateFindingStatus(finding.id, newStatus);
      onUpdated(updated);
      toast.success(`Marked as ${newStatus.replace(/_/g, " ").toLowerCase()}`);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Failed to update status");
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleAnalyze = async (force = false) => {
    setAnalyzing(true);
    try {
      const updated = await api.analyzeFinding(finding.id, force);
      onUpdated(updated);
      toast.success("AI security analysis completed");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "AI analysis failed");
    } finally {
      setAnalyzing(false);
    }
  };

  const handleSuggestFix = async () => {
    setSuggesting(true);
    try {
      const updated = await api.suggestFix(finding.id, true);
      onUpdated(updated);
      toast.success("Secure replacement generated");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Failed to generate fix");
    } finally {
      setSuggesting(false);
    }
  };

  const handleCopyFix = async () => {
    if (!activeFix?.fixed_code) return;
    try {
      await navigator.clipboard.writeText(activeFix.fixed_code);
      setCopiedFix(true);
      toast.success("Suggested fix copied to clipboard");
      setTimeout(() => setCopiedFix(false), 1800);
    } catch {
      toast.error("Could not copy to clipboard");
    }
  };

  const locLabel =
    finding.line_start != null
      ? `${finding.file_path}:${finding.line_start}${
          finding.line_end && finding.line_end !== finding.line_start ? `-${finding.line_end}` : ""
        }`
      : finding.file_path;

  const extra = finding.extra || {};
  const advisories = Array.isArray(extra.advisories) ? extra.advisories : [];
  const related = Array.isArray(extra.related_detections) ? extra.related_detections : [];
  const refs = Array.isArray(extra.references) ? extra.references : [];

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="fixed inset-0 bg-black/70 backdrop-blur-xs" onClick={onClose} />
      <aside className="relative z-10 flex h-full w-full max-w-3xl flex-col border-l border-[#1F2733] bg-[#0E1217] shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[#1F2733] bg-[#10141A] px-6 py-4">
          <div className="min-w-0 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={finding.severity} />
              <StatusBadge status={finding.status} />
              {finding.cwe && (
                <span className="rounded border border-[#273140] bg-[#161B22] px-2 py-0.5 font-mono text-[11px] text-[#9AA4B2]">
                  {finding.cwe}
                </span>
              )}
              {finding.owasp && (
                <span className="rounded border border-[#273140] bg-[#161B22] px-2 py-0.5 text-[11px] text-[#9AA4B2]">
                  {finding.owasp}
                </span>
              )}
            </div>
            <h2 className="text-lg font-semibold leading-snug text-[#EEF2F6]">
              {finding.title}
            </h2>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[#9AA4B2]">
              <span className="inline-flex items-center gap-1.5 font-mono text-[#CBD5E1]">
                <FileCode2 className="h-3.5 w-3.5 text-emerald-400" />
                {locLabel}
              </span>
              <span>
                Scanner: <strong className="text-[#EEF2F6]">{finding.scanner}</strong>
              </span>
              {finding.confidence && (
                <span>
                  Confidence: <strong className="text-[#EEF2F6]">{finding.confidence}</strong>
                </span>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-[#9AA4B2] hover:bg-[#1F2733] hover:text-[#EEF2F6]"
            aria-label="Close panel"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Action bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1F2733] bg-[#10141A]/70 px-6 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={updatingStatus}
              onClick={() =>
                handleStatusChange(finding.status === "REVIEWED" ? "OPEN" : "REVIEWED")
              }
              className={clsx(
                "inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors",
                finding.status === "REVIEWED"
                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                  : "border-[#2A3444] bg-[#161B22] text-[#EEF2F6] hover:border-emerald-500/40 hover:text-emerald-300"
              )}
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              {finding.status === "REVIEWED" ? "Reviewed" : "Mark as Reviewed"}
            </button>

            <select
              value={finding.status}
              disabled={updatingStatus}
              onChange={(e) => handleStatusChange(e.target.value as FindingStatus)}
              aria-label="Finding status"
              className="rounded-lg border border-[#2A3444] bg-[#161B22] px-2.5 py-1.5 text-xs text-[#EEF2F6] focus:border-emerald-500 focus:outline-none"
            >
              {STATUS_OPTIONS.map((st) => (
                <option key={st} value={st}>
                  {st.replace(/_/g, " ")}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center gap-2">
            {activeFix?.fixed_code && (
              <button
                type="button"
                onClick={handleCopyFix}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 transition-colors"
              >
                {copiedFix ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedFix ? "Copied" : "Copy Fix"}
              </button>
            )}
          </div>
        </div>

        {/* Scrollable body */}
        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
          {/* Deterministic scanner evidence */}
          <section className="space-y-3">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-emerald-400" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
                Scanner Evidence
              </h3>
              <span className="ml-auto font-mono text-[11px] text-[#6B7686]">
                {finding.rule_id}
              </span>
            </div>
            <p className="text-sm leading-relaxed text-[#CBD5E1]">{finding.description}</p>

            {extra.secret_classification && (
              <div className="rounded-lg border border-[#1F2733] bg-[#10141A] p-3.5 text-xs space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-[#CBD5E1]">Contextual Classification:</span>
                  <span
                    className={clsx(
                      "rounded border px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide",
                      extra.secret_classification === "Confirmed"
                        ? "border-red-500/30 bg-red-500/12 text-red-400"
                        : extra.secret_classification === "Potential"
                          ? "border-yellow-500/30 bg-yellow-500/12 text-yellow-400"
                          : extra.secret_classification === "Needs Review"
                            ? "border-blue-500/30 bg-blue-500/12 text-blue-400"
                            : "border-slate-500/30 bg-slate-500/12 text-slate-300"
                    )}
                  >
                    {extra.secret_classification}
                  </span>
                </div>
                {extra.classification_reasoning && (
                  <p className="text-[#9AA4B2] leading-relaxed">{extra.classification_reasoning}</p>
                )}
                {extra.original_gitleaks_evidence && (
                  <p className="font-mono text-[11px] text-[#6B7686]">
                    Original Gitleaks evidence — Rule: {extra.original_gitleaks_evidence.rule_id} · Original Severity:{" "}
                    {extra.original_gitleaks_evidence.original_severity} · Entropy:{" "}
                    {extra.original_gitleaks_evidence.entropy} · Masked:{" "}
                    {extra.original_gitleaks_evidence.masked_secret}
                  </p>
                )}
              </div>
            )}

            {extra.severity_note && (
              <div className="flex items-start gap-2 rounded-lg border border-[#273140] bg-[#10141A] p-3 text-xs text-[#9AA4B2]">
                <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-blue-400" />
                <span>{extra.severity_note}</span>
              </div>
            )}

            {(finding.code_context || finding.code_snippet) && (
              <CodeBlock
                code={finding.code_context || finding.code_snippet || ""}
                startLine={finding.context_start_line || finding.line_start || 1}
                highlightStart={finding.line_start}
                highlightEnd={finding.line_end}
                label={`Affected Source — ${locLabel}`}
                variant="vulnerable"
              />
            )}

            {/* Dependency advisories table */}
            {advisories.length > 0 && (
              <div className="rounded-lg border border-[#1F2733] bg-[#10141A] p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-xs font-semibold text-[#EEF2F6]">
                    Matched Advisories ({advisories.length})
                  </h4>
                  {extra.recommended_version && (
                    <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                      Recommended: {extra.package}&gt;={extra.recommended_version}
                    </span>
                  )}
                </div>
                <div className="max-h-56 overflow-y-auto divide-y divide-[#1F2733] text-xs">
                  {advisories.map((adv) => (
                    <div key={adv.id} className="py-2 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-semibold text-orange-300">{adv.id}</span>
                        {adv.aliases
                          .filter((a) => a.startsWith("CVE-"))
                          .map((cve) => (
                            <span
                              key={cve}
                              className="rounded bg-[#161B22] px-1.5 py-0.5 font-mono text-[10px] text-[#9AA4B2]"
                            >
                              {cve}
                            </span>
                          ))}
                        {adv.fix_versions.length > 0 && (
                          <span className="ml-auto text-[11px] text-emerald-400">
                            Fix: {adv.fix_versions.join(", ")}
                          </span>
                        )}
                      </div>
                      {adv.description && (
                        <p className="text-[#9AA4B2] line-clamp-2">{adv.description}</p>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Provenance from deduplication */}
            {related.length > 0 && (
              <div className="rounded-lg border border-[#1F2733] bg-[#10141A] p-3.5 text-xs">
                <div className="mb-1.5 font-medium text-[#CBD5E1]">
                  Also detected at this location ({related.length}):
                </div>
                <ul className="space-y-1 text-[#9AA4B2]">
                  {related.map((r, i) => (
                    <li key={i} className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-[#161B22] px-1.5 py-0.5 font-mono text-[10px] text-[#EEF2F6]">
                        {r.scanner}
                      </span>
                      <span className="font-mono text-[11px] text-[#9AA4B2]">{r.rule_id}</span>
                      <span className="text-[10px] text-[#6B7686]">({r.severity})</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>

          {/* AI Analysis Section */}
          <section className="rounded-xl border border-blue-500/20 bg-[#10141A] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <span className="flex h-7 w-7 items-center justify-center rounded-lg border border-blue-500/30 bg-blue-500/12 text-blue-400">
                  <Sparkles className="h-4 w-4" />
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-[#EEF2F6]">
                    Gemini AI Security Analysis
                  </h3>
                  <p className="text-[11px] text-[#6B7686]">
                    Advisory explanation derived from scanner evidence
                    {finding.ai_model ? ` · ${finding.ai_model}` : ""}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={analyzing}
                  onClick={() => handleAnalyze(finding.ai_status === "COMPLETED")}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50 transition-colors"
                >
                  {analyzing ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : finding.ai_status === "COMPLETED" ? (
                    <RefreshCw className="h-3.5 w-3.5" />
                  ) : (
                    <Sparkles className="h-3.5 w-3.5" />
                  )}
                  {analyzing
                    ? "Analyzing…"
                    : finding.ai_status === "COMPLETED"
                      ? "Re-analyze"
                      : finding.ai_status === "FAILED"
                        ? "Retry Analysis"
                        : "Analyze with Gemini"}
                </button>
                <button
                  type="button"
                  disabled={suggesting}
                  onClick={handleSuggestFix}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#2A3444] bg-[#161B22] px-3 py-1.5 text-xs font-medium text-[#EEF2F6] hover:border-emerald-500/40 disabled:opacity-50 transition-colors"
                >
                  {suggesting ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Wrench className="h-3.5 w-3.5 text-emerald-400" />
                  )}
                  {suggesting ? "Generating…" : "Suggest Fix"}
                </button>
              </div>
            </div>

            {!aiEnabled && finding.ai_status !== "COMPLETED" && (
              <div className="flex items-start gap-2 rounded-lg border border-yellow-500/25 bg-yellow-500/8 p-3 text-xs text-yellow-200">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-yellow-400" />
                <span>
                  Gemini API key is not configured on the backend. Add{" "}
                  <code className="font-mono">GEMINI_API_KEY</code> to <code className="font-mono">.env</code>{" "}
                  and restart the API to enable AI explanations.
                </span>
              </div>
            )}

            {finding.ai_error && !analyzing && !suggesting && (
              <div className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-red-500/25 bg-red-500/8 p-3 text-xs text-red-300">
                <div className="flex items-start gap-2 min-w-0 flex-1">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                  <span>{finding.ai_error}</span>
                </div>
                <button
                  type="button"
                  disabled={analyzing}
                  onClick={() => handleAnalyze(true)}
                  className="shrink-0 inline-flex items-center gap-1 rounded-md border border-red-500/35 bg-red-500/15 px-2.5 py-1 text-[11px] font-medium text-red-200 hover:bg-red-500/25 transition-colors"
                >
                  <RefreshCw className="h-3 w-3" />
                  Retry
                </button>
              </div>
            )}

            {analyzing && (
              <div className="space-y-3 py-2">
                <div className="h-4 w-2/3 animate-pulse rounded bg-[#1B222C]" />
                <div className="h-16 w-full animate-pulse rounded bg-[#1B222C]" />
                <div className="h-24 w-full animate-pulse rounded bg-[#1B222C]" />
              </div>
            )}

            {!analyzing && finding.ai_analysis && (
              <div className="space-y-4 text-sm">
                <div className="grid gap-3">
                  <InfoCard title="1. What This Vulnerability Is" text={finding.ai_analysis.summary} />
                  <InfoCard title="2. Why the Existing Code Is Vulnerable" text={finding.ai_analysis.root_cause} />
                  <InfoCard
                    title="3. How It Could Be Exploited (Defensive Overview)"
                    text={finding.ai_analysis.exploit_scenario}
                  />
                  <InfoCard title="4. Potential Impact" text={finding.ai_analysis.potential_impact} />
                  <div className="rounded-lg border border-[#1F2733] bg-[#0B0E12] p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                      <h4 className="text-xs font-semibold uppercase tracking-wide text-[#9AA4B2]">
                        Severity Reasoning
                      </h4>
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span className="inline-flex items-center gap-1.5 text-[11px] text-[#9AA4B2]">
                          Scanner:
                          <SeverityBadge severity={finding.severity} size="xs" />
                        </span>
                        {finding.ai_analysis.suggested_severity && (
                          <span className="inline-flex items-center gap-1.5 text-[11px] text-[#9AA4B2]">
                            AI-Assessed:
                            <SeverityBadge severity={finding.ai_analysis.suggested_severity} size="xs" />
                          </span>
                        )}
                      </div>
                    </div>
                    <p className="text-xs leading-relaxed text-[#CBD5E1]">
                      {finding.ai_analysis.severity_reasoning}
                    </p>
                  </div>
                </div>
              </div>
            )}

            {!analyzing && activeFix && (
              <div className="space-y-3 border-t border-[#1F2733] pt-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-xs font-semibold uppercase tracking-wide text-emerald-400">
                    5. Recommended Remediation &amp; Code Comparison
                  </h4>
                  <div className="flex rounded-md border border-[#273140] bg-[#0B0E12] p-0.5 text-[11px]">
                    <button
                      type="button"
                      onClick={() => setDiffMode("compare")}
                      className={clsx(
                        "rounded px-2 py-0.5 transition-colors",
                        diffMode === "compare" ? "bg-[#1F2733] text-[#EEF2F6]" : "text-[#6B7686]"
                      )}
                    >
                      Before / After
                    </button>
                    <button
                      type="button"
                      onClick={() => setDiffMode("after")}
                      className={clsx(
                        "rounded px-2 py-0.5 transition-colors",
                        diffMode === "after" ? "bg-[#1F2733] text-[#EEF2F6]" : "text-[#6B7686]"
                      )}
                    >
                      Fixed Only
                    </button>
                  </div>
                </div>
                <p className="text-xs leading-relaxed text-[#CBD5E1]">{activeFix.remediation}</p>

                {diffMode === "compare" ? (
                  <div className="grid gap-3 md:grid-cols-2">
                    <CodeBlock
                      code={finding.code_snippet || "(no snippet)"}
                      startLine={finding.line_start || 1}
                      label="Before (Vulnerable)"
                      variant="vulnerable"
                      showCopy={false}
                    />
                    <CodeBlock
                      code={activeFix.fixed_code || ""}
                      label="After (Suggested Fix)"
                      variant="fixed"
                    />
                  </div>
                ) : (
                  <CodeBlock
                    code={activeFix.fixed_code || ""}
                    label="Suggested Secure Replacement"
                    variant="fixed"
                  />
                )}

                <InfoCard title="Why This Replacement Is Safer" text={activeFix.why_fix_works} />

                {activeFix.verification_steps?.length > 0 && (
                  <div className="rounded-lg border border-[#1F2733] bg-[#0B0E12] p-3.5">
                    <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-[#9AA4B2]">
                      Verification Guidance
                    </h4>
                    <ol className="list-decimal list-inside space-y-1 text-xs text-[#CBD5E1]">
                      {activeFix.verification_steps.map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ol>
                  </div>
                )}

                <p className="text-[11px] italic text-[#6B7686]">
                  {activeFix.disclaimer ||
                    "AI-generated suggestion — CodeGuardian never modifies repository files or pushes to GitHub automatically. Review and test before applying."}
                </p>
              </div>
            )}
          </section>

          {/* References */}
          {(refs.length > 0 || (finding.ai_analysis?.references?.length || 0) > 0) && (
            <section className="space-y-2 pb-4">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
                Security References
              </h3>
              <ul className="space-y-1.5 text-xs">
                {refs.map((url) => (
                  <li key={url}>
                    <a
                      href={url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 text-blue-400 hover:text-blue-300 hover:underline break-all"
                    >
                      <ExternalLink className="h-3 w-3 shrink-0" />
                      {url}
                    </a>
                  </li>
                ))}
                {(finding.ai_analysis?.references || []).map((r) => (
                  <li key={r.url}>
                    <a
                      href={r.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 text-blue-400 hover:text-blue-300 hover:underline break-all"
                    >
                      <ExternalLink className="h-3 w-3 shrink-0" />
                      {r.title || r.url}
                    </a>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      </aside>
    </div>
  );
}

function InfoCard({ title, text }: { title: string; text: string }) {
  return (
    <div className="rounded-lg border border-[#1F2733] bg-[#0B0E12] p-3.5">
      <h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-[#9AA4B2]">{title}</h4>
      <p className="text-xs leading-relaxed text-[#CBD5E1] whitespace-pre-wrap">{text}</p>
    </div>
  );
}
