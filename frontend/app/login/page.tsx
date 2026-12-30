"use client";

import clsx from "clsx";
import { Loader2, Lock } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { toast } from "sonner";
import { useAuth } from "@/components/AuthProvider";
import { Logo } from "@/components/Logo";
import { ApiError } from "@/lib/api";

function safeNextPath(raw: string | null): string {
  if (!raw || !raw.startsWith("/") || raw.startsWith("//")) return "/dashboard";
  return raw;
}

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const nextPath = safeNextPath(searchParams.get("next"));
  const { user, loading, login, register } = useAuth();

  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!loading && user) {
      router.replace(nextPath);
    }
  }, [loading, user, nextPath, router]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(email.trim(), password);
        toast.success("Signed in successfully");
      } else {
        await register(email.trim(), password);
        toast.success("Account created");
      }
      router.replace(nextPath);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Authentication failed. Please try again.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[#090B0E] px-4 py-12 text-[#EEF2F6]">
      <div className="w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center">
          <Link href="/">
            <Logo />
          </Link>
          <h1 className="mt-5 text-2xl font-semibold tracking-tight text-[#EEF2F6]">
            {mode === "login" ? "Sign in to CodeGuardian" : "Create your account"}
          </h1>
          <p className="mt-1.5 text-sm text-[#9AA4B2]">
            Every user gets a private, isolated security dashboard and scan history.
          </p>
        </div>

        <div className="rounded-xl border border-[#1F2733] bg-[#10141A] p-6 shadow-2xl">
          <div className="mb-5 grid grid-cols-2 rounded-lg border border-[#1F2733] bg-[#0B0E12] p-1 text-xs font-medium">
            <button
              type="button"
              onClick={() => {
                setMode("login");
                setError(null);
              }}
              className={clsx(
                "rounded-md py-2 transition-colors",
                mode === "login" ? "bg-[#161B22] text-[#EEF2F6]" : "text-[#6B7686] hover:text-[#CBD5E1]"
              )}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("register");
                setError(null);
              }}
              className={clsx(
                "rounded-md py-2 transition-colors",
                mode === "register" ? "bg-[#161B22] text-[#EEF2F6]" : "text-[#6B7686] hover:text-[#CBD5E1]"
              )}
            >
              Create Account
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="email" className="mb-1.5 block text-xs font-medium text-[#CBD5E1]">
                Email Address
              </label>
              <input
                id="email"
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                className="w-full rounded-lg border border-[#273140] bg-[#0B0E12] px-3.5 py-2.5 text-sm text-[#EEF2F6] placeholder-[#6B7686] focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="password" className="mb-1.5 block text-xs font-medium text-[#CBD5E1]">
                Password
              </label>
              <input
                id="password"
                type="password"
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                required
                minLength={mode === "register" ? 8 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === "register" ? "At least 8 characters" : "Enter your password"}
                className="w-full rounded-lg border border-[#273140] bg-[#0B0E12] px-3.5 py-2.5 text-sm text-[#EEF2F6] placeholder-[#6B7686] focus:border-emerald-500 focus:outline-none"
              />
            </div>

            {error && (
              <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-[#06120D] hover:bg-emerald-400 disabled:opacity-50 transition-colors"
            >
              {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Lock className="h-4 w-4" />}
              {submitting
                ? mode === "login"
                  ? "Signing in…"
                  : "Creating account…"
                : mode === "login"
                  ? "Sign In"
                  : "Create Account"}
            </button>
          </form>
        </div>

        <p className="text-center text-xs text-[#6B7686]">
          <Link href="/" className="hover:text-[#EEF2F6] transition-colors">
            ← Back to Landing Page
          </Link>
        </p>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="flex min-h-screen items-center justify-center bg-[#090B0E] text-sm text-[#9AA4B2]">
          Loading…
        </div>
      }
    >
      <LoginForm />
    </Suspense>
  );
}
