import clsx from "clsx";

const MAP: Record<string, string> = {
  COMPLETED: "bg-emerald-500/12 text-emerald-400 border-emerald-500/30",
  RUNNING: "bg-blue-500/12 text-blue-400 border-blue-500/30",
  QUEUED: "bg-slate-500/12 text-slate-300 border-slate-500/30",
  FAILED: "bg-red-500/12 text-red-400 border-red-500/30",
  SKIPPED: "bg-slate-500/10 text-slate-400 border-slate-500/25",
  WARNING: "bg-yellow-500/12 text-yellow-400 border-yellow-500/30",
  OPEN: "bg-red-500/10 text-red-300 border-red-500/25",
  REVIEWED: "bg-emerald-500/10 text-emerald-300 border-emerald-500/25",
  RESOLVED: "bg-blue-500/10 text-blue-300 border-blue-500/25",
  FALSE_POSITIVE: "bg-slate-500/10 text-slate-400 border-slate-500/25",
};

export function StatusBadge({ status }: { status: string }) {
  const key = (status || "UNKNOWN").toUpperCase();
  const cls = MAP[key] || "bg-slate-500/10 text-slate-400 border-slate-500/25";
  const label = key.replace(/_/g, " ");
  return (
    <span className={clsx("inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap", cls)}>
      {key === "RUNNING" && <span className="h-1.5 w-1.5 rounded-full bg-blue-400 animate-pulse" />}
      {label}
    </span>
  );
}
