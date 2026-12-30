import {
  ArrowRight,
  Code2,
  Cpu,
  FileText,
  GitBranch,
  KeyRound,
  Layers,
  PackageSearch,
  ShieldCheck,
  Sparkles,
  Upload,
} from "lucide-react";
import Link from "next/link";
import { Logo } from "@/components/Logo";
import { API_BASE } from "@/lib/api";

const FEATURES = [
  {
    icon: ShieldCheck,
    title: "Multi-Engine Static Analysis",
    desc: "Run Semgrep and Bandit side by side to catch SQL injection, XSS, command injection, path traversal, weak crypto, and unsafe deserialization.",
  },
  {
    icon: KeyRound,
    title: "Redacted Secret Detection",
    desc: "Gitleaks identifies exposed API keys, tokens, and credentials. Raw secret values are masked before storage, AI prompts, logs, or PDF reports.",
  },
  {
    icon: PackageSearch,
    title: "Dependency Vulnerability Auditing",
    desc: "pip-audit checks pinned Python requirements against PyPI/OSV advisory data and highlights CVEs with recommended patched versions.",
  },
  {
    icon: Sparkles,
    title: "Gemini AI Security Explanations",
    desc: "Structured JSON explanations break down root cause, safe exploit overview, severity reasoning, before/after fixes, and verification steps.",
  },
  {
    icon: GitBranch,
    title: "Public GitHub Integration",
    desc: "Inspect repository metadata and branches via the GitHub REST API with strict SSRF checks—no git hooks, scripts, or repo code ever executed.",
  },
  {
    icon: FileText,
    title: "Downloadable PDF Reports",
    desc: "Export executive-ready ReportLab PDFs containing security scores, severity breakdowns, redacted snippets, AI explanations, and remediations.",
  },
];

const STEPS = [
  {
    num: "01",
    title: "Provide Your Code",
    desc: "Upload source files or a ZIP archive, paste Python/JavaScript/TypeScript code, or connect a public GitHub repository URL.",
    icon: Upload,
  },
  {
    num: "02",
    title: "Run Real Scanners",
    desc: "CodeGuardian executes Semgrep, Bandit, Gitleaks, and pip-audit as isolated subprocesses with strict timeouts and no shell execution.",
    icon: Cpu,
  },
  {
    num: "03",
    title: "Normalize & Analyze",
    desc: "Findings are mapped to CWE & OWASP 2021, deduplicated with full provenance, redacted, scored transparently, and enriched via Gemini AI.",
    icon: Layers,
  },
  {
    num: "04",
    title: "Review & Export",
    desc: "Filter findings, inspect before/after secure code suggestions, mark items reviewed in SQLite, and download complete PDF reports.",
    icon: FileText,
  },
];

const ENGINES = [
  { name: "Semgrep", role: "Multi-language SAST", detail: "Registry packs plus bundled CodeGuardian Python/JS security rules." },
  { name: "Bandit", role: "Python Security Linter", detail: "AST-level detection of dangerous subprocess, pickle, eval, TLS, and crypto usage." },
  { name: "Gitleaks", role: "Secret Scanner", detail: "High-accuracy credential detection with immediate redaction of matched values." },
  { name: "pip-audit", role: "Dependency Auditor", detail: "PyPI/OSV advisory matching for pinned requirements.txt files without installing packages." },
  { name: "Gemini API", role: "AI Analysis Agent", detail: "Structured JSON explanations and remediation suggestions grounded in scanner evidence." },
];

const STACK = [
  { group: "Frontend", items: "Next.js 15, React 19, TypeScript, Tailwind CSS, Recharts, Monaco Editor, Lucide" },
  { group: "Backend", items: "Python 3.12, FastAPI, Pydantic v2, SQLAlchemy ORM, SQLite, Uvicorn, ReportLab" },
  { group: "Security", items: "Semgrep, Bandit, Gitleaks, pip-audit, subprocess hardening, ZIP Slip & SSRF guards" },
  { group: "AI Layer", items: "Google Gemini API (google-genai SDK), structured JSON schema validation, prompt-injection framing" },
];

export default function LandingPage() {
  return (
    <div className="min-h-screen bg-[#090B0E] text-[#EEF2F6]">
      {/* Navbar */}
      <header className="sticky top-0 z-30 border-b border-[#1F2733] bg-[#090B0E]/90 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
          <Link href="/">
            <Logo />
          </Link>
          <nav className="hidden items-center gap-7 text-sm text-[#9AA4B2] md:flex">
            <a href="#features" className="hover:text-[#EEF2F6] transition-colors">
              Features
            </a>
            <a href="#how-it-works" className="hover:text-[#EEF2F6] transition-colors">
              How It Works
            </a>
            <a href="#engines" className="hover:text-[#EEF2F6] transition-colors">
              Engines
            </a>
            <Link href="/dashboard" className="hover:text-[#EEF2F6] transition-colors">
              Dashboard
            </Link>
          </nav>
          <div className="flex items-center gap-3">
            <Link
              href="/dashboard"
              className="hidden rounded-lg border border-[#273140] px-3.5 py-2 text-xs font-medium text-[#CBD5E1] hover:border-[#3A475B] hover:text-[#EEF2F6] transition-colors sm:inline-flex"
            >
              Open Dashboard
            </Link>
            <Link
              href="/scan"
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-[#06120D] hover:bg-emerald-400 transition-colors"
            >
              Start Scan
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </div>
      </header>

      {/* Hero */}
      <section className="border-b border-[#1F2733]">
        <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8 lg:py-24">
          <div className="mx-auto max-w-3xl text-center">
            <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-3.5 py-1 text-xs font-medium text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              Secure Your Code. Detect Before You Deploy.
            </div>
            <h1 className="text-4xl font-semibold tracking-tight text-[#EEF2F6] sm:text-5xl lg:text-[54px] lg:leading-[1.1]">
              Find Vulnerabilities Before Attackers Do.
            </h1>
            <p className="mx-auto mt-5 max-w-2xl text-base leading-relaxed text-[#9AA4B2] sm:text-lg">
              CodeGuardian pairs real static analysis, secret scanning, and dependency auditing
              with structured Gemini AI explanations—helping developers spot flaws, understand risk,
              and apply safer code before deployment.
            </p>
            <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
              <Link
                href="/scan"
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-5 py-3 text-sm font-semibold text-[#06120D] hover:bg-emerald-400 transition-colors"
              >
                Start Free Security Scan
                <ArrowRight className="h-4 w-4" />
              </Link>
              <a
                href="#features"
                className="inline-flex items-center gap-2 rounded-lg border border-[#273140] bg-[#10141A] px-5 py-3 text-sm font-medium text-[#EEF2F6] hover:border-[#3A475B] hover:bg-[#161B22] transition-colors"
              >
                Explore Features
              </a>
            </div>
          </div>

          {/* Product Preview Mockup (illustrative UI preview, clearly labeled) */}
          <div className="mx-auto mt-14 max-w-5xl overflow-hidden rounded-xl border border-[#1F2733] bg-[#10141A] shadow-2xl">
            <div className="flex items-center justify-between border-b border-[#1F2733] bg-[#0B0E12] px-4 py-2.5 text-xs text-[#6B7686]">
              <div className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full bg-[#2A3444]" />
                <span className="h-2.5 w-2.5 rounded-full bg-[#2A3444]" />
                <span className="h-2.5 w-2.5 rounded-full bg-[#2A3444]" />
                <span className="ml-2 font-mono text-[11px] text-[#9AA4B2]">
                  codeguardian / scan-results
                </span>
              </div>
              <span className="rounded border border-[#273140] bg-[#161B22] px-2 py-0.5 text-[10px] uppercase tracking-wider text-[#9AA4B2]">
                Interface Preview
              </span>
            </div>
            <div className="grid gap-4 p-5 md:grid-cols-3">
              <div className="space-y-2 rounded-lg border border-[#1F2733] bg-[#0B0E12] p-4 md:col-span-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
                    Normalized Finding
                  </span>
                  <span className="rounded border border-red-500/30 bg-red-500/12 px-2 py-0.5 text-[10px] font-medium uppercase text-red-400">
                    High · CWE-89
                  </span>
                </div>
                <div className="text-sm font-semibold text-[#EEF2F6]">SQL Injection — app/database.py:24</div>
                <div className="mt-2 overflow-hidden rounded border border-red-500/25 bg-[#090B0E] p-3 font-mono text-[11px] leading-5">
                  <div className="text-[#6B7686]">23  cursor = conn.cursor()</div>
                  <div className="border-l-2 border-red-500 bg-red-500/10 pl-2 text-red-200">
                    24  query = &quot;SELECT * FROM users WHERE id = &quot; + user_id
                  </div>
                  <div className="text-[#6B7686]">25  cursor.execute(query)</div>
                </div>
                <div className="overflow-hidden rounded border border-emerald-500/25 bg-[#090B0E] p-3 font-mono text-[11px] leading-5">
                  <div className="border-l-2 border-emerald-500 bg-emerald-500/10 pl-2 text-emerald-200">
                    cursor.execute(&quot;SELECT * FROM users WHERE id = ?&quot;, (user_id,))
                  </div>
                </div>
              </div>
              <div className="flex flex-col justify-between gap-3 rounded-lg border border-[#1F2733] bg-[#0B0E12] p-4">
                <div>
                  <span className="text-xs font-semibold uppercase tracking-wider text-[#9AA4B2]">
                    Active Engines
                  </span>
                  <ul className="mt-3 space-y-2 text-xs">
                    {["Semgrep SAST", "Bandit Python", "Gitleaks Secrets", "pip-audit OSV", "Gemini AI Agent"].map(
                      (eng) => (
                        <li
                          key={eng}
                          className="flex items-center justify-between rounded border border-[#1F2733] bg-[#10141A] px-2.5 py-1.5"
                        >
                          <span className="text-[#CBD5E1]">{eng}</span>
                          <span className="h-2 w-2 rounded-full bg-emerald-500" />
                        </li>
                      )
                    )}
                  </ul>
                </div>
                <Link
                  href="/scan"
                  className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 transition-colors"
                >
                  <Code2 className="h-3.5 w-3.5" />
                  Run a Live Scan
                </Link>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Features */}
      <section id="features" className="border-b border-[#1F2733] py-20">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="max-w-2xl">
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">
              Built for real engineering workflows
            </h2>
            <p className="mt-2 text-sm text-[#9AA4B2] sm:text-base">
              Deterministic security tooling first, AI reasoning second—every explanation traces
              directly back to scanner evidence.
            </p>
          </div>
          <div className="mt-10 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map((f) => {
              const Icon = f.icon;
              return (
                <div
                  key={f.title}
                  className="rounded-xl border border-[#1F2733] bg-[#10141A] p-6 hover:border-[#2C3748] transition-colors"
                >
                  <div className="mb-4 flex h-9 w-9 items-center justify-center rounded-lg border border-emerald-500/25 bg-emerald-500/10 text-emerald-400">
                    <Icon className="h-4.5 w-4.5" />
                  </div>
                  <h3 className="text-base font-semibold text-[#EEF2F6]">{f.title}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-[#9AA4B2]">{f.desc}</p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* How It Works */}
      <section id="how-it-works" className="border-b border-[#1F2733] py-20">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">How CodeGuardian works</h2>
          <div className="mt-10 grid gap-5 md:grid-cols-2 lg:grid-cols-4">
            {STEPS.map((step) => {
              const Icon = step.icon;
              return (
                <div key={step.num} className="rounded-xl border border-[#1F2733] bg-[#10141A] p-6">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-semibold text-emerald-400">{step.num}</span>
                    <Icon className="h-4 w-4 text-[#6B7686]" />
                  </div>
                  <h3 className="mt-4 text-base font-semibold">{step.title}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-[#9AA4B2]">{step.desc}</p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Security Engines */}
      <section id="engines" className="border-b border-[#1F2733] py-20">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="max-w-2xl">
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">
              Real security scanning engines
            </h2>
            <p className="mt-2 text-sm text-[#9AA4B2]">
              No simulated results. Every finding is produced by an actual CLI scanner or advisory database.
            </p>
          </div>
          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
            {ENGINES.map((e) => (
              <div key={e.name} className="rounded-xl border border-[#1F2733] bg-[#10141A] p-5">
                <div className="text-base font-semibold text-[#EEF2F6]">{e.name}</div>
                <div className="mt-0.5 text-xs font-medium text-emerald-400">{e.role}</div>
                <p className="mt-3 text-xs leading-relaxed text-[#9AA4B2]">{e.detail}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Tech Stack */}
      <section className="border-b border-[#1F2733] py-16">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <h2 className="text-xl font-semibold tracking-tight">Technology Stack</h2>
          <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {STACK.map((s) => (
              <div key={s.group} className="rounded-lg border border-[#1F2733] bg-[#10141A] p-4">
                <div className="text-xs font-semibold uppercase tracking-wider text-blue-400">
                  {s.group}
                </div>
                <p className="mt-2 text-xs leading-relaxed text-[#CBD5E1]">{s.items}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="py-10">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-4 px-4 text-xs text-[#6B7686] sm:flex-row sm:px-6 lg:px-8">
          <Logo />
          <div className="flex flex-wrap items-center gap-6">
            <Link href="/dashboard" className="hover:text-[#EEF2F6]">
              Dashboard
            </Link>
            <Link href="/scan" className="hover:text-[#EEF2F6]">
              New Scan
            </Link>
            <Link href="/history" className="hover:text-[#EEF2F6]">
              History
            </Link>
            <Link href="/reports" className="hover:text-[#EEF2F6]">
              Reports
            </Link>
            <a
              href={`${API_BASE}/docs`}
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-[#EEF2F6]"
            >
              API Docs
            </a>
            <a
              href="https://github.com"
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-[#EEF2F6]"
            >
              GitHub
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
