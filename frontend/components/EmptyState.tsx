import Link from "next/link";
import type { LucideIcon } from "lucide-react";

export function EmptyState({
  icon: Icon,
  title,
  description,
  actionLabel,
  actionHref,
  onAction,
}: {
  icon: LucideIcon;
  title: string;
  description: string;
  actionLabel?: string;
  actionHref?: string;
  onAction?: () => void;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-[#273140] bg-[#10141A]/60 px-6 py-14 text-center">
      <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-[#1F2733] bg-[#161B22] text-emerald-400">
        <Icon className="h-6 w-6" />
      </div>
      <h3 className="text-base font-semibold text-[#EEF2F6]">{title}</h3>
      <p className="mt-1.5 max-w-md text-sm text-[#9AA4B2]">{description}</p>
      {actionLabel && actionHref && (
        <Link
          href={actionHref}
          className="mt-6 inline-flex items-center justify-center rounded-lg bg-emerald-500 px-4 py-2 text-sm font-medium text-[#06120D] hover:bg-emerald-400 transition-colors"
        >
          {actionLabel}
        </Link>
      )}
      {actionLabel && !actionHref && onAction && (
        <button
          type="button"
          onClick={onAction}
          className="mt-6 inline-flex items-center justify-center rounded-lg bg-emerald-500 px-4 py-2 text-sm font-medium text-[#06120D] hover:bg-emerald-400 transition-colors"
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
}
