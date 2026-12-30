import clsx from "clsx";
import type { Severity } from "@/types";
import { SEVERITY_META } from "@/lib/format";

export function SeverityBadge({ severity, size = "sm" }: { severity: Severity | string; size?: "xs" | "sm" }) {
  const key = (severity?.toUpperCase() || "INFO") as Severity;
  const meta = SEVERITY_META[key] || SEVERITY_META.INFO;
  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1.5 rounded-md border font-medium uppercase tracking-wide whitespace-nowrap",
        meta.bg,
        meta.text,
        meta.border,
        size === "xs" ? "px-1.5 py-0.5 text-[10px]" : "px-2 py-0.5 text-[11px]"
      )}
    >
      <span className={clsx("h-1.5 w-1.5 rounded-full", meta.dot)} />
      {meta.label}
    </span>
  );
}
