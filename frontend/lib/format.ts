import type { Severity } from "@/types";

export const SEVERITY_META: Record<
  Severity,
  { label: string; color: string; bg: string; text: string; border: string; dot: string }
> = {
  CRITICAL: {
    label: "Critical",
    color: "#EF4444",
    bg: "bg-red-500/12",
    text: "text-red-400",
    border: "border-red-500/30",
    dot: "bg-red-500",
  },
  HIGH: {
    label: "High",
    color: "#F97316",
    bg: "bg-orange-500/12",
    text: "text-orange-400",
    border: "border-orange-500/30",
    dot: "bg-orange-500",
  },
  MEDIUM: {
    label: "Medium",
    color: "#EAB308",
    bg: "bg-yellow-500/12",
    text: "text-yellow-400",
    border: "border-yellow-500/30",
    dot: "bg-yellow-500",
  },
  LOW: {
    label: "Low",
    color: "#3B82F6",
    bg: "bg-blue-500/12",
    text: "text-blue-400",
    border: "border-blue-500/30",
    dot: "bg-blue-500",
  },
  INFO: {
    label: "Info",
    color: "#94A3B8",
    bg: "bg-slate-500/12",
    text: "text-slate-400",
    border: "border-slate-500/30",
    dot: "bg-slate-400",
  },
};

export function scoreColor(score: number | null | undefined): string {
  if (score === null || score === undefined) return "#64748B";
  if (score >= 90) return "#10B981";
  if (score >= 70) return "#3B82F6";
  if (score >= 40) return "#EAB308";
  return "#EF4444";
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    return new Intl.DateTimeFormat("en-US", {
      month: "short",
      day: "numeric",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function formatShortDate(iso: string): string {
  try {
    return new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric" }).format(
      new Date(iso + "T00:00:00Z")
    );
  } catch {
    return iso;
  }
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "—";
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return `${m}m ${s}s`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const ALLOWED_EXTENSIONS = [
  ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
  ".java", ".go", ".rb", ".php", ".cs", ".kt", ".scala", ".rs", ".c", ".h", ".cpp", ".hpp",
  ".html", ".htm", ".vue", ".svelte", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg",
  ".conf", ".xml", ".txt", ".md", ".sh", ".bash", ".sql", ".env", ".tf", ".zip",
];

export const ALLOWED_FILENAMES = ["dockerfile", "makefile", ".env", "requirements.txt", "package.json", "gemfile", "go.mod"];

export function isSupportedFileName(name: string): boolean {
  const lower = name.toLowerCase();
  if (ALLOWED_FILENAMES.includes(lower)) return true;
  if (lower.startsWith("requirements") && lower.endsWith(".txt")) return true;
  const idx = lower.lastIndexOf(".");
  if (idx === -1) return false;
  return ALLOWED_EXTENSIONS.includes(lower.slice(idx));
}
