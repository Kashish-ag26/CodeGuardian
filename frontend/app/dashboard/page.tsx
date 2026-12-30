"use client";

import {
  Activity,
  ArrowRight,
  FolderGit2,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { toast } from "sonner";
import { AppShell } from "@/components/AppShell";
import { EmptyState } from "@/components/EmptyState";
import { ScoreGauge } from "@/components/ScoreGauge";
import { CardSkeleton, TableSkeleton } from "@/components/Skeletons";
import { StatusBadge } from "@/components/StatusBadge";
import { api, ApiError } from "@/lib/api";
import { formatDate, formatShortDate, SEVERITY_META } from "@/lib/format";
import type { DashboardActivity, DashboardStats, Severity } from "@/types";

export default function DashboardPage() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [activity, setActivity] = useState<DashboardActivity | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([api.dashboardStats(), api.dashboardActivity(14)])
      .then(([s, a]) => {
        if (!active) return;
        setStats(s);
        setActivity(a);
        setError(null);
      })
      .catch((err) => {
        if (!active) return;
        const msg = err instanceof ApiError ? err.message : "Could not load dashboard metrics.";
        setError(msg);
        toast.error(msg);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const severityChartData = (stats?.severity_distribution || []).map((item) => ({
    name: SEVERITY_META[item.severity as Severity]?.label || item.severity,
    count: item.count,
    color: SEVERITY_META[item.severity as Severity]?.color || "#64748B",
  }));

  const activityData = (activity?.points || []).map((p) => ({
    ...p,
    label: formatShortDate(p.date),
  }));

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-[#EEF2F6]">Security Dashboard</h1>
            <p className="mt-1 text-sm text-[#9AA4B2]">
              Live metrics aggregated from persisted scan results in SQLite.
            </p>
          </div>
          <Link
            href="/scan"
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-[#06120D] hover:bg-emerald-400 transition-colors"
          >
            <ScanSearch className="h-4 w-4" />
            New Security Scan
          </Link>
        </div>

        {loading && (
          <div className="space-y-6">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {Array.from({ length: 4 }).map((_, i) => (
                <CardSkeleton key={i} />
              ))}
            </div>
            <div className="rounded-xl border border-[#1F2733] bg-[#10141A]">
              <TableSkeleton rows={4} />
            </div>
          </div>
        )}

        {!loading && error && (
          <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-6 text-sm text-red-300">
            <p className="font-semibold">Unable to connect to the CodeGuardian backend.</p>
            <p className="mt-1 text-red-200/80">{error}</p>
          </div>
        )}

        {!loading && !error && stats && stats.total_scans === 0 && (
          <EmptyState
            icon={ShieldCheck}
            title="No security scans yet"
            description="Upload a source project, paste a snippet, or scan a public GitHub repository to generate real vulnerability metrics."
            actionLabel="Start Your First Scan"
            actionHref="/scan"
          />
        )}

        {!loading && !error && stats && stats.total_scans > 0 && (
          <>
            {/* Top summary row */}
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-6">
              <MetricCard
                label="Projects Scanned"
                value={stats.total_repositories}
                sub={`${stats.completed_scans} completed scan${stats.completed_scans === 1 ? "" : "s"}`}
                icon={FolderGit2}
                accent="text-emerald-400"
              />
              <MetricCard
                label="Total Findings"
                value={stats.total_vulnerabilities}
                sub="Deduplicated across scanners"
                icon={ShieldAlert}
                accent="text-blue-400"
              />
              <SeverityCard label="Critical" count={stats.critical_count} color="text-red-400" dot="bg-red-500" />
              <SeverityCard label="High" count={stats.high_count} color="text-orange-400" dot="bg-orange-500" />
              <SeverityCard label="Medium" count={stats.medium_count} color="text-yellow-400" dot="bg-yellow-500" />
              <SeverityCard label="Low" count={stats.low_count} color="text-blue-400" dot="bg-blue-500" />
            </div>

            {/* Score + Charts */}
            <div className="grid gap-5 lg:grid-cols-12">
              <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-6 lg:col-span-3 flex flex-col items-center justify-center text-center">
                <span className="mb-3 text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
                  Overall Security Score
                </span>
                <ScoreGauge score={stats.average_security_score} status={stats.score_status} size={136} />
                <p className="mt-4 text-[11px] leading-relaxed text-[#6B7686]">
                  {stats.score_disclaimer}
                </p>
              </div>

              <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-6 lg:col-span-4">
                <h2 className="text-sm font-semibold text-[#EEF2F6]">Severity Distribution</h2>
                <p className="text-xs text-[#6B7686]">Completed scans</p>
                <div className="mt-4 h-56 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={severityChartData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1F2733" vertical={false} />
                      <XAxis dataKey="name" tick={{ fill: "#9AA4B2", fontSize: 11 }} axisLine={false} tickLine={false} />
                      <YAxis allowDecimals={false} tick={{ fill: "#6B7686", fontSize: 11 }} axisLine={false} tickLine={false} />
                      <Tooltip
                        contentStyle={{ background: "#161B22", border: "1px solid #273140", borderRadius: 8, fontSize: 12 }}
                        labelStyle={{ color: "#EEF2F6" }}
                      />
                      <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                        {severityChartData.map((entry, idx) => (
                          <Cell key={idx} fill={entry.color} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-6 lg:col-span-5">
                <div className="flex items-center justify-between">
                  <div>
                    <h2 className="text-sm font-semibold text-[#EEF2F6]">Scan Activity (14 Days)</h2>
                    <p className="text-xs text-[#6B7686]">Findings discovered per day</p>
                  </div>
                  <Activity className="h-4 w-4 text-emerald-400" />
                </div>
                <div className="mt-4 h-56 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={activityData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1F2733" vertical={false} />
                      <XAxis dataKey="label" tick={{ fill: "#9AA4B2", fontSize: 10 }} axisLine={false} tickLine={false} />
                      <YAxis allowDecimals={false} tick={{ fill: "#6B7686", fontSize: 11 }} axisLine={false} tickLine={false} />
                      <Tooltip
                        contentStyle={{ background: "#161B22", border: "1px solid #273140", borderRadius: 8, fontSize: 12 }}
                        labelStyle={{ color: "#EEF2F6" }}
                      />
                      <Area
                        type="monotone"
                        dataKey="findings"
                        name="Findings"
                        stroke="#10B981"
                        fill="#10B981"
                        fillOpacity={0.14}
                        strokeWidth={2}
                      />
                      <Area
                        type="monotone"
                        dataKey="scans"
                        name="Scans"
                        stroke="#3B82F6"
                        fill="#3B82F6"
                        fillOpacity={0.08}
                        strokeWidth={1.5}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>

            {/* Categories + Recent Scans */}
            <div className="grid gap-5 lg:grid-cols-12">
              <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-6 lg:col-span-4">
                <h2 className="text-sm font-semibold text-[#EEF2F6]">Most Common Categories</h2>
                {stats.top_categories.length === 0 ? (
                  <p className="mt-4 text-xs text-[#6B7686]">No vulnerabilities categorized yet.</p>
                ) : (
                  <div className="mt-4 space-y-3">
                    {stats.top_categories.map((cat) => {
                      const pct = stats.total_vulnerabilities
                        ? Math.round((cat.count / stats.total_vulnerabilities) * 100)
                        : 0;
                      return (
                        <div key={cat.category} className="space-y-1">
                          <div className="flex items-center justify-between text-xs">
                            <span className="text-[#CBD5E1]">{cat.category}</span>
                            <span className="font-mono text-[#9AA4B2]">
                              {cat.count} ({pct}%)
                            </span>
                          </div>
                          <div className="h-1.5 overflow-hidden rounded-full bg-[#1B222C]">
                            <div
                              className="h-full rounded-full bg-emerald-500"
                              style={{ width: `${Math.max(4, pct)}%` }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-[#1F2733] bg-[#10141A] overflow-hidden lg:col-span-8">
                <div className="flex items-center justify-between border-b border-[#1F2733] px-6 py-4">
                  <h2 className="text-sm font-semibold text-[#EEF2F6]">Recent Scans</h2>
                  <Link
                    href="/history"
                    className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400 hover:text-emerald-300"
                  >
                    View All
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-[#1F2733] bg-[#0B0E12] text-[#6B7686]">
                      <tr>
                        <th className="px-5 py-3 font-medium">Project</th>
                        <th className="px-4 py-3 font-medium">Type</th>
                        <th className="px-4 py-3 font-medium">Findings</th>
                        <th className="px-4 py-3 font-medium">Score</th>
                        <th className="px-4 py-3 font-medium">Status</th>
                        <th className="px-5 py-3 font-medium text-right">Date</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1F2733]">
                      {stats.recent_scans.map((s) => (
                        <tr key={s.id} className="hover:bg-[#161B22]/70 transition-colors">
                          <td className="px-5 py-3 font-medium text-[#EEF2F6]">
                            <Link href={`/scans/${s.id}`} className="hover:text-emerald-400 transition-colors">
                              {s.project_name}
                            </Link>
                          </td>
                          <td className="px-4 py-3 uppercase text-[10px] tracking-wider text-[#9AA4B2]">
                            {s.scan_type}
                          </td>
                          <td className="px-4 py-3 font-mono text-[#CBD5E1]">{s.total_findings}</td>
                          <td className="px-4 py-3 font-mono text-[#CBD5E1]">
                            {s.security_score !== null ? `${s.security_score}/100` : "—"}
                          </td>
                          <td className="px-4 py-3">
                            <StatusBadge status={s.status} />
                          </td>
                          <td className="px-5 py-3 text-right text-[#6B7686] whitespace-nowrap">
                            {formatDate(s.started_at)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </>
        )}
      </div>
    </AppShell>
  );
}

function MetricCard({
  label,
  value,
  sub,
  icon: Icon,
  accent,
}: {
  label: string;
  value: number;
  sub: string;
  icon: typeof FolderGit2;
  accent: string;
}) {
  return (
    <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-4">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-[#9AA4B2]">{label}</span>
        <Icon className={`h-4 w-4 ${accent}`} />
      </div>
      <div className="mt-2 text-2xl font-semibold tabular-nums text-[#EEF2F6]">{value}</div>
      <div className="mt-1 text-[11px] text-[#6B7686]">{sub}</div>
    </div>
  );
}

function SeverityCard({
  label,
  count,
  color,
  dot,
}: {
  label: string;
  count: number;
  color: string;
  dot: string;
}) {
  return (
    <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-4">
      <div className="flex items-center gap-2 text-xs font-medium text-[#9AA4B2]">
        <span className={`h-2 w-2 rounded-full ${dot}`} />
        {label}
      </div>
      <div className={`mt-2 text-2xl font-semibold tabular-nums ${color}`}>{count}</div>
      <div className="mt-1 text-[11px] text-[#6B7686]">Active across scans</div>
    </div>
  );
}
