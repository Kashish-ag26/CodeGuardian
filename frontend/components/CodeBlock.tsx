"use client";

import clsx from "clsx";
import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

export function CodeBlock({
  code,
  startLine = 1,
  highlightStart,
  highlightEnd,
  label,
  variant = "default",
  showCopy = true,
  className,
}: {
  code: string;
  startLine?: number;
  highlightStart?: number | null;
  highlightEnd?: number | null;
  label?: string;
  variant?: "default" | "vulnerable" | "fixed";
  showCopy?: boolean;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);
  const lines = (code || "").split("\n");

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      toast.success("Copied to clipboard");
      setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error("Could not copy to clipboard");
    }
  };

  const borderClass =
    variant === "vulnerable"
      ? "border-red-500/30"
      : variant === "fixed"
        ? "border-emerald-500/30"
        : "border-[#1F2733]";

  return (
    <div className={clsx("overflow-hidden rounded-lg border bg-[#0B0E12]", borderClass, className)}>
      {(label || showCopy) && (
        <div className="flex items-center justify-between border-b border-[#1F2733] bg-[#10141A] px-3 py-1.5">
          <span
            className={clsx(
              "text-[11px] font-medium uppercase tracking-wide",
              variant === "vulnerable"
                ? "text-red-400"
                : variant === "fixed"
                  ? "text-emerald-400"
                  : "text-[#9AA4B2]"
            )}
          >
            {label || "Code"}
          </span>
          {showCopy && (
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] text-[#9AA4B2] hover:bg-[#1F2733] hover:text-[#EEF2F6] transition-colors"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? "Copied" : "Copy"}
            </button>
          )}
        </div>
      )}
      <div className="overflow-x-auto py-2 font-mono text-[12px] leading-5">
        {lines.map((line, i) => {
          const lineNo = startLine + i;
          const isHighlighted =
            highlightStart !== undefined &&
            highlightStart !== null &&
            lineNo >= highlightStart &&
            lineNo <= (highlightEnd ?? highlightStart);
          return (
            <div
              key={i}
              className={clsx(
                "flex px-3",
                isHighlighted && "bg-red-500/12 border-l-2 border-red-500"
              )}
            >
              <span className="mr-4 w-8 shrink-0 select-none text-right text-[#4B5563] tabular-nums">
                {lineNo}
              </span>
              <pre className="whitespace-pre text-[#E2E8F0]">{line || " "}</pre>
            </div>
          );
        })}
      </div>
    </div>
  );
}
