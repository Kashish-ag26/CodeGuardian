"use client";

import clsx from "clsx";
import {
  FileText,
  History,
  Home,
  LayoutDashboard,
  Loader2,
  LogOut,
  Menu,
  ScanSearch,
  Sparkles,
  X,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { HealthResponse } from "@/types";
import { useAuth } from "./AuthProvider";
import { Logo } from "./Logo";

const NAV_ITEMS = [
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/scan", label: "New Scan", icon: ScanSearch },
  { href: "/history", label: "Scan History", icon: History },
  { href: "/reports", label: "Security Reports", icon: FileText },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, loading: authLoading, logout } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    if (!authLoading && !user) {
      router.replace(`/login?next=${encodeURIComponent(pathname || "/dashboard")}`);
    }
  }, [authLoading, user, pathname, router]);

  useEffect(() => {
    let active = true;
    api
      .health()
      .then((h) => {
        if (active) {
          setHealth(h);
          setOffline(false);
        }
      })
      .catch(() => {
        if (active) setOffline(true);
      });
    return () => {
      active = false;
    };
  }, []);

  const navContent = (
    <div className="flex h-full flex-col">
      <div className="flex h-16 items-center justify-between border-b border-[#1F2733] px-5">
        <Link href="/" onClick={() => setMobileOpen(false)}>
          <Logo />
        </Link>
        <button
          type="button"
          className="rounded-md p-1 text-[#9AA4B2] hover:bg-[#1F2733] lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-label="Close menu"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 space-y-1 px-3 py-4">
        {NAV_ITEMS.map((item) => {
          const active =
            pathname === item.href ||
            (item.href === "/history" && pathname.startsWith("/scans/"));
          const Icon = item.icon;
          return (
            <Link
              key={item.href}
              href={item.href}
              onClick={() => setMobileOpen(false)}
              className={clsx(
                "flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors",
                active
                  ? "bg-emerald-500/12 text-emerald-400 border border-emerald-500/20"
                  : "text-[#9AA4B2] hover:bg-[#161B22] hover:text-[#EEF2F6] border border-transparent"
              )}
            >
              <Icon className="h-4 w-4 shrink-0" />
              {item.label}
            </Link>
          );
        })}
      </nav>

      <div className="border-t border-[#1F2733] p-4 space-y-3">
        <div className="rounded-lg border border-[#1F2733] bg-[#0B0E12] p-3 text-xs space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-[#9AA4B2]">Scanner API</span>
            <span className="inline-flex items-center gap-1.5 font-medium text-[#EEF2F6]">
              <span
                className={clsx(
                  "h-2 w-2 rounded-full",
                  offline ? "bg-red-500" : health ? "bg-emerald-500" : "bg-yellow-500"
                )}
              />
              {offline ? "Offline" : health ? "Connected" : "Checking…"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-1 text-[#9AA4B2]">
              <Sparkles className="h-3 w-3 text-blue-400" />
              Gemini AI
            </span>
            <span className={clsx("font-medium", health?.ai_enabled ? "text-emerald-400" : "text-[#6B7686]")}>
              {health ? (health.ai_enabled ? "Ready" : "Key Missing") : "—"}
            </span>
          </div>
        </div>

        {user && (
          <div className="flex items-center justify-between gap-2 rounded-lg border border-[#1F2733] bg-[#0B0E12] px-3 py-2 text-xs">
            <span className="truncate text-[#CBD5E1]" title={user.email}>
              {user.email}
            </span>
            <button
              type="button"
              onClick={logout}
              className="shrink-0 inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-[#9AA4B2] hover:bg-[#161B22] hover:text-[#EEF2F6] transition-colors"
              title="Sign out"
            >
              <LogOut className="h-3 w-3" />
              Sign out
            </button>
          </div>
        )}

        <Link
          href="/"
          className="flex items-center gap-2 rounded-lg px-3 py-2 text-xs font-medium text-[#9AA4B2] hover:bg-[#161B22] hover:text-[#EEF2F6] transition-colors"
        >
          <Home className="h-3.5 w-3.5" />
          Back to Landing Page
        </Link>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#090B0E] text-[#EEF2F6]">
      {/* Desktop sidebar */}
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-64 border-r border-[#1F2733] bg-[#10141A] lg:block">
        {navContent}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="fixed inset-y-0 left-0 w-64 border-r border-[#1F2733] bg-[#10141A]">
            {navContent}
          </aside>
        </div>
      )}

      {/* Main area */}
      <div className="lg:pl-64 flex min-h-screen flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between border-b border-[#1F2733] bg-[#090B0E]/90 px-4 backdrop-blur-md lg:hidden">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            className="rounded-lg p-1.5 text-[#9AA4B2] hover:bg-[#161B22]"
            aria-label="Open menu"
          >
            <Menu className="h-5 w-5" />
          </button>
          <Link href="/">
            <Logo />
          </Link>
          <Link
            href="/scan"
            className="rounded-md bg-emerald-500 px-2.5 py-1 text-xs font-semibold text-[#06120D]"
          >
            Scan
          </Link>
        </header>

        <main key={user?.id || "anon"} className="mx-auto w-full max-w-[1400px] flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
          {authLoading || !user ? (
            <div className="flex min-h-[60vh] items-center justify-center gap-2 text-sm text-[#9AA4B2]">
              <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
              Checking session…
            </div>
          ) : (
            children
          )}
        </main>
      </div>
    </div>
  );
}
