"use client";

import clsx from "clsx";
import {
  ArrowRight,
  Code2,
  FileArchive,
  GitBranch,
  GitFork,
  Loader2,
  Sparkles,
  Star,
  Trash2,
  Upload,
} from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { AppShell } from "@/components/AppShell";
import { CodeEditor } from "@/components/CodeEditor";
import { ScanProgressCard } from "@/components/ScanProgressCard";
import { api, ApiError } from "@/lib/api";
import { formatBytes, isSupportedFileName } from "@/lib/format";
import type { GitHubRepoInfo, ScanDetail, ScanLanguage } from "@/types";

type Tab = "upload" | "github" | "code";

const SAMPLE_SNIPPETS: Record<ScanLanguage, string> = {
  python: `import hashlib
import sqlite3
import subprocess
from flask import Flask, request

app = Flask(__name__)

# Example intentionally vulnerable snippet (fake values)
API_SECRET = "sk_test_fakeExample0000000000000000abcd"

@app.route("/user")
def get_user():
    user_id = request.args.get("id", "")
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = '" + user_id + "'")
    return str(cur.fetchall())

@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.check_output("ping -c 1 " + host, shell=True)

def weak_hash(pw):
    return hashlib.md5(pw.encode()).hexdigest()
`,
  javascript: `const express = require("express");
const { exec } = require("child_process");

const app = express();
const GITHUB_TOKEN = "ghp_FakeTestToken0000000000000000000abcd";

app.get("/search", (req, res) => {
  res.send("<p>Results for " + req.query.q + "</p>");
});

app.get("/run", (req, res) => {
  exec("ls " + req.query.dir, (err, out) => res.send(out));
});
`,
  typescript: `import express, { Request, Response } from "express";
import { exec } from "child_process";

const app = express();

app.get("/render", (req: Request, res: Response) => {
  const html = "<div>" + String(req.query.msg ?? "") + "</div>";
  res.send(html);
});

app.get("/cmd", (req: Request, res: Response) => {
  exec("echo " + String(req.query.arg ?? ""), (_err, out) => res.send(out));
});
`,
};

export default function NewScanPage() {
  const router = useRouter();
  const [tab, setTab] = useState<Tab>("upload");
  const [autoAnalyze, setAutoAnalyze] = useState(true);
  const [activeScan, setActiveScan] = useState<ScanDetail | null>(null);

  // Upload state
  const inputRef = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [projectName, setProjectName] = useState("");
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);

  // GitHub state
  const inspectInFlightRef = useRef(false);
  const githubScanInFlightRef = useRef(false);
  const inspectReqIdRef = useRef(0);
  const [repoUrl, setRepoUrl] = useState("");
  const [repoInfo, setRepoInfo] = useState<GitHubRepoInfo | null>(null);
  const [branch, setBranch] = useState("");
  const [inspecting, setInspecting] = useState(false);
  const [startingGithub, setStartingGithub] = useState(false);

  // Paste code state
  const [language, setLanguage] = useState<ScanLanguage>("python");
  const [code, setCode] = useState(SAMPLE_SNIPPETS.python);
  const [snippetName, setSnippetName] = useState("Python Snippet");
  const [startingCode, setStartingCode] = useState(false);

  // Poll active scan
  useEffect(() => {
    if (!activeScan || activeScan.status === "COMPLETED" || activeScan.status === "FAILED") {
      return;
    }
    const id = setInterval(async () => {
      try {
        const updated = await api.getScan(activeScan.id);
        setActiveScan(updated);
        if (updated.status === "COMPLETED") {
          toast.success(`Scan completed: ${updated.total_findings} finding(s)`);
        } else if (updated.status === "FAILED") {
          toast.error(updated.error_message || "Scan failed");
        }
      } catch {
        // retry on next tick
      }
    }, 1500);
    return () => clearInterval(id);
  }, [activeScan]);

  const addFiles = (incoming: FileList | File[]) => {
    const list = Array.from(incoming);
    const valid: File[] = [];
    const rejected: string[] = [];
    for (const f of list) {
      if (isSupportedFileName(f.name)) valid.push(f);
      else rejected.push(f.name);
    }
    if (rejected.length > 0) {
      toast.warning(`Unsupported file(s) skipped: ${rejected.slice(0, 3).join(", ")}`);
    }
    if (valid.length > 0) {
      setFiles((prev) => [...prev, ...valid]);
      if (!projectName) {
        setProjectName(valid[0].name.replace(/\.zip$/i, ""));
      }
    }
  };

  const handleUploadSubmit = async () => {
    if (files.length === 0) {
      toast.error("Select at least one source file or ZIP archive.");
      return;
    }
    setUploading(true);
    setUploadProgress(0);
    try {
      const scan = await api.uploadScan(files, projectName, autoAnalyze, setUploadProgress);
      setActiveScan(scan);
      toast.success("Upload complete. Security scan started.");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Upload failed");
    } finally {
      setUploading(false);
    }
  };

  const handleInspectRepo = async () => {
    if (inspectInFlightRef.current) return;
    const trimmed = repoUrl.trim();
    if (!trimmed) {
      toast.error("Enter a GitHub repository URL.");
      return;
    }
    const reqId = ++inspectReqIdRef.current;
    inspectInFlightRef.current = true;
    setInspecting(true);
    setRepoInfo(null);
    try {
      const info = await api.inspectGithub(trimmed);
      if (inspectReqIdRef.current !== reqId) return;
      setRepoInfo(info);
      setBranch(info.default_branch);
      toast.success(`Loaded ${info.full_name}`);
    } catch (err) {
      if (inspectReqIdRef.current !== reqId) return;
      toast.error(err instanceof ApiError ? err.message : "Failed to inspect repository");
    } finally {
      if (inspectReqIdRef.current === reqId) {
        inspectInFlightRef.current = false;
        setInspecting(false);
      }
    }
  };

  const handleGithubSubmit = async () => {
    if (githubScanInFlightRef.current) return;
    const trimmed = repoUrl.trim();
    if (!trimmed) {
      toast.error("Enter a GitHub repository URL.");
      return;
    }
    githubScanInFlightRef.current = true;
    setStartingGithub(true);
    try {
      const scan = await api.scanGithub({
        repository_url: trimmed,
        branch: branch || undefined,
        auto_analyze: autoAnalyze,
      });
      setActiveScan(scan);
      toast.success("GitHub scan queued.");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Could not start GitHub scan");
    } finally {
      githubScanInFlightRef.current = false;
      setStartingGithub(false);
    }
  };

  const handleCodeSubmit = async () => {
    if (!code.trim()) {
      toast.error("Paste source code to scan.");
      return;
    }
    setStartingCode(true);
    try {
      const scan = await api.scanCode({
        code,
        language,
        project_name: snippetName.trim() || `${language} Snippet`,
        auto_analyze: autoAnalyze,
      });
      setActiveScan(scan);
      toast.success("Code scan started.");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Could not start code scan");
    } finally {
      setStartingCode(false);
    }
  };

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-[#EEF2F6]">New Security Scan</h1>
            <p className="mt-1 text-sm text-[#9AA4B2]">
              Analyze source files, a public GitHub repository, or a pasted code snippet with real security engines.
            </p>
          </div>
          <label className="inline-flex cursor-pointer items-center gap-2.5 rounded-lg border border-[#1F2733] bg-[#10141A] px-3.5 py-2 text-xs text-[#CBD5E1]">
            <input
              type="checkbox"
              checked={autoAnalyze}
              onChange={(e) => setAutoAnalyze(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-[#3A475B] bg-[#0B0E12] accent-emerald-500"
            />
            <Sparkles className="h-3.5 w-3.5 text-blue-400" />
            Auto-analyze top findings with Gemini AI
          </label>
        </div>

        {/* If a scan is running or just finished, display live progress */}
        {activeScan && (
          <div className="space-y-4">
            <ScanProgressCard scan={activeScan} />
            <div className="flex flex-wrap items-center gap-3">
              {activeScan.status === "COMPLETED" && (
                <button
                  type="button"
                  onClick={() => router.push(`/scans/${activeScan.id}`)}
                  className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-[#06120D] hover:bg-emerald-400 transition-colors"
                >
                  View Full Scan Results ({activeScan.total_findings})
                  <ArrowRight className="h-4 w-4" />
                </button>
              )}
              <Link
                href={`/scans/${activeScan.id}`}
                className="inline-flex items-center gap-2 rounded-lg border border-[#273140] bg-[#10141A] px-4 py-2 text-sm font-medium text-[#CBD5E1] hover:border-[#3A475B]"
              >
                Open Scan Page
              </Link>
              {(activeScan.status === "COMPLETED" || activeScan.status === "FAILED") && (
                <button
                  type="button"
                  onClick={() => setActiveScan(null)}
                  className="text-sm text-[#9AA4B2] hover:text-[#EEF2F6]"
                >
                  Start another scan
                </button>
              )}
            </div>
          </div>
        )}

        {!activeScan && (
          <div className="rounded-xl border border-[#1F2733] bg-[#10141A] overflow-hidden">
            {/* Tabs */}
            <div className="flex border-b border-[#1F2733] bg-[#0B0E12]">
              {([
                { id: "upload", label: "Upload Source Code", icon: Upload },
                { id: "github", label: "GitHub Repository", icon: GitBranch },
                { id: "code", label: "Paste Code", icon: Code2 },
              ] as const).map((t) => {
                const Icon = t.icon;
                const active = tab === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setTab(t.id)}
                    className={clsx(
                      "flex flex-1 items-center justify-center gap-2 border-b-2 px-4 py-3.5 text-sm font-medium transition-colors sm:flex-none sm:px-6",
                      active
                        ? "border-emerald-500 text-emerald-400 bg-[#10141A]"
                        : "border-transparent text-[#9AA4B2] hover:text-[#EEF2F6]"
                    )}
                  >
                    <Icon className="h-4 w-4" />
                    <span className="truncate">{t.label}</span>
                  </button>
                );
              })}
            </div>

            {/* Tab 1: Upload */}
            {tab === "upload" && (
              <div className="p-6 space-y-5">
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-[#CBD5E1]">
                    Project Name
                  </label>
                  <input
                    type="text"
                    value={projectName}
                    onChange={(e) => setProjectName(e.target.value)}
                    placeholder="e.g., my-flask-api"
                    className="w-full max-w-md rounded-lg border border-[#273140] bg-[#0B0E12] px-3.5 py-2 text-sm text-[#EEF2F6] placeholder-[#6B7686] focus:border-emerald-500 focus:outline-none"
                  />
                </div>

                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDragging(false);
                    addFiles(e.dataTransfer.files);
                  }}
                  onClick={() => inputRef.current?.click()}
                  className={clsx(
                    "cursor-pointer rounded-xl border-2 border-dashed px-6 py-12 text-center transition-colors",
                    dragging
                      ? "border-emerald-500 bg-emerald-500/8"
                      : "border-[#273140] bg-[#0B0E12] hover:border-[#3A475B]"
                  )}
                >
                  <input
                    ref={inputRef}
                    type="file"
                    multiple
                    className="hidden"
                    onChange={(e) => {
                      if (e.target.files) addFiles(e.target.files);
                      e.target.value = "";
                    }}
                  />
                  <FileArchive className="mx-auto h-9 w-9 text-emerald-400" />
                  <p className="mt-3 text-sm font-medium text-[#EEF2F6]">
                    Drop source files or a <span className="text-emerald-400">.zip</span> archive here
                  </p>
                  <p className="mt-1 text-xs text-[#6B7686]">
                    Supports .py, .js, .ts, .java, .go, .yml, requirements.txt, and ZIP projects (max 25 MB). Files are never executed.
                  </p>
                </div>

                {files.length > 0 && (
                  <div className="rounded-lg border border-[#1F2733] bg-[#0B0E12] divide-y divide-[#1F2733]">
                    {files.map((f, idx) => (
                      <div key={`${f.name}-${idx}`} className="flex items-center justify-between px-4 py-2.5 text-xs">
                        <span className="font-mono text-[#CBD5E1] truncate">{f.name}</span>
                        <div className="flex items-center gap-3 shrink-0">
                          <span className="text-[#6B7686]">{formatBytes(f.size)}</span>
                          <button
                            type="button"
                            onClick={() => setFiles((prev) => prev.filter((_, i) => i !== idx))}
                            className="text-[#6B7686] hover:text-red-400"
                            aria-label={`Remove ${f.name}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {uploading && (
                  <div className="space-y-1.5">
                    <div className="flex justify-between text-xs text-[#9AA4B2]">
                      <span>Uploading files…</span>
                      <span className="font-mono">{uploadProgress}%</span>
                    </div>
                    <div className="h-2 overflow-hidden rounded-full bg-[#1B222C]">
                      <div
                        className="h-full bg-emerald-500 transition-all"
                        style={{ width: `${uploadProgress}%` }}
                      />
                    </div>
                  </div>
                )}

                <div className="flex justify-end">
                  <button
                    type="button"
                    disabled={uploading || files.length === 0}
                    onClick={handleUploadSubmit}
                    className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[#06120D] hover:bg-emerald-400 disabled:opacity-50 transition-colors"
                  >
                    {uploading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Upload className="h-4 w-4" />}
                    {uploading ? "Uploading…" : "Start Security Scan"}
                  </button>
                </div>
              </div>
            )}

            {/* Tab 2: GitHub */}
            {tab === "github" && (
              <div className="p-6 space-y-5">
                <div className="space-y-2">
                  <label className="block text-xs font-medium text-[#CBD5E1]">
                    Public GitHub Repository URL
                  </label>
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <input
                      type="url"
                      value={repoUrl}
                      onChange={(e) => {
                        inspectReqIdRef.current += 1;
                        inspectInFlightRef.current = false;
                        setInspecting(false);
                        setRepoUrl(e.target.value);
                        setRepoInfo(null);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          void handleInspectRepo();
                        }
                      }}
                      placeholder="https://github.com/owner/repository"
                      className="flex-1 rounded-lg border border-[#273140] bg-[#0B0E12] px-3.5 py-2 text-sm text-[#EEF2F6] placeholder-[#6B7686] focus:border-emerald-500 focus:outline-none"
                    />
                    <button
                      type="button"
                      disabled={inspecting || !repoUrl.trim()}
                      onClick={handleInspectRepo}
                      className="inline-flex items-center justify-center gap-2 rounded-lg border border-[#273140] bg-[#161B22] px-4 py-2 text-sm font-medium text-[#EEF2F6] hover:border-emerald-500/40 disabled:opacity-50 transition-colors"
                    >
                      {inspecting && <Loader2 className="h-4 w-4 animate-spin" />}
                      Fetch Repository Info
                    </button>
                  </div>
                  <p className="text-xs text-[#6B7686]">
                    Public repositories work without a token. Private access requires <code className="font-mono">GITHUB_TOKEN</code> in backend environment.
                  </p>
                </div>

                {repoInfo && (
                  <div className="rounded-xl border border-[#1F2733] bg-[#0B0E12] p-5 space-y-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <h3 className="text-base font-semibold text-[#EEF2F6]">{repoInfo.full_name}</h3>
                        {repoInfo.description && (
                          <p className="mt-1 text-xs text-[#9AA4B2]">{repoInfo.description}</p>
                        )}
                      </div>
                      <div className="flex items-center gap-3 text-xs text-[#9AA4B2]">
                        <span className="inline-flex items-center gap-1">
                          <Star className="h-3.5 w-3.5 text-yellow-400" />
                          {repoInfo.stars}
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <GitFork className="h-3.5 w-3.5" />
                          {repoInfo.forks}
                        </span>
                        <span>{repoInfo.size_mb} MB</span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-4">
                      <div>
                        <label className="mb-1 block text-[11px] font-medium text-[#9AA4B2]">
                          Branch
                        </label>
                        <select
                          value={branch}
                          onChange={(e) => setBranch(e.target.value)}
                          className="rounded-lg border border-[#273140] bg-[#10141A] px-3 py-1.5 text-xs text-[#EEF2F6] focus:border-emerald-500 focus:outline-none"
                        >
                          {repoInfo.branches.map((b) => (
                            <option key={b} value={b}>
                              {b}
                            </option>
                          ))}
                        </select>
                      </div>
                      {repoInfo.language && (
                        <div className="text-xs text-[#9AA4B2]">
                          Primary language: <span className="text-[#EEF2F6] font-medium">{repoInfo.language}</span>
                        </div>
                      )}
                    </div>

                    {repoInfo.too_large && (
                      <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300">
                        This repository ({repoInfo.size_mb} MB) exceeds the {repoInfo.max_size_mb} MB scan limit.
                      </div>
                    )}
                  </div>
                )}

                <div className="flex justify-end">
                  <button
                    type="button"
                    disabled={startingGithub || !repoUrl.trim() || Boolean(repoInfo?.too_large)}
                    onClick={handleGithubSubmit}
                    className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[#06120D] hover:bg-emerald-400 disabled:opacity-50 transition-colors"
                  >
                    {startingGithub ? <Loader2 className="h-4 w-4 animate-spin" /> : <GitBranch className="h-4 w-4" />}
                    {startingGithub ? "Starting…" : "Scan Repository"}
                  </button>
                </div>
              </div>
            )}

            {/* Tab 3: Paste Code */}
            {tab === "code" && (
              <div className="p-6 space-y-4">
                <div className="flex flex-wrap items-end gap-4">
                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-[#CBD5E1]">Language</label>
                    <select
                      value={language}
                      onChange={(e) => {
                        const lang = e.target.value as ScanLanguage;
                        setLanguage(lang);
                        setSnippetName(`${lang[0].toUpperCase() + lang.slice(1)} Snippet`);
                      }}
                      className="rounded-lg border border-[#273140] bg-[#0B0E12] px-3 py-2 text-sm text-[#EEF2F6] focus:border-emerald-500 focus:outline-none"
                    >
                      <option value="python">Python</option>
                      <option value="javascript">JavaScript</option>
                      <option value="typescript">TypeScript</option>
                    </select>
                  </div>

                  <div className="flex-1 min-w-[200px]">
                    <label className="mb-1.5 block text-xs font-medium text-[#CBD5E1]">Snippet Name</label>
                    <input
                      type="text"
                      value={snippetName}
                      onChange={(e) => setSnippetName(e.target.value)}
                      className="w-full max-w-sm rounded-lg border border-[#273140] bg-[#0B0E12] px-3 py-2 text-sm text-[#EEF2F6] focus:border-emerald-500 focus:outline-none"
                    />
                  </div>

                  <button
                    type="button"
                    onClick={() => setCode(SAMPLE_SNIPPETS[language])}
                    className="rounded-lg border border-[#273140] bg-[#161B22] px-3 py-2 text-xs font-medium text-[#CBD5E1] hover:border-emerald-500/40"
                  >
                    Load Vulnerable Example
                  </button>
                </div>

                <CodeEditor value={code} onChange={setCode} language={language} height={380} />

                <div className="flex justify-end">
                  <button
                    type="button"
                    disabled={startingCode || !code.trim()}
                    onClick={handleCodeSubmit}
                    className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[#06120D] hover:bg-emerald-400 disabled:opacity-50 transition-colors"
                  >
                    {startingCode ? <Loader2 className="h-4 w-4 animate-spin" /> : <Code2 className="h-4 w-4" />}
                    {startingCode ? "Scanning…" : "Scan Code"}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </AppShell>
  );
}
