"use client";

import dynamic from "next/dynamic";
import type { ScanLanguage } from "@/types";

const MonacoEditor = dynamic(() => import("@monaco-editor/react"), {
  ssr: false,
  loading: () => (
    <div className="flex h-[360px] items-center justify-center rounded-lg border border-[#1F2733] bg-[#0B0E12] text-sm text-[#6B7686]">
      Loading code editor…
    </div>
  ),
});

export function CodeEditor({
  value,
  onChange,
  language,
  height = 360,
}: {
  value: string;
  onChange: (val: string) => void;
  language: ScanLanguage;
  height?: number;
}) {
  return (
    <div className="overflow-hidden rounded-lg border border-[#1F2733] bg-[#1E1E1E]">
      <MonacoEditor
        height={height}
        language={language}
        theme="vs-dark"
        value={value}
        onChange={(v) => onChange(v ?? "")}
        options={{
          minimap: { enabled: false },
          fontSize: 13,
          fontFamily: "var(--font-jetbrains-mono), monospace",
          scrollBeyondLastLine: false,
          padding: { top: 12, bottom: 12 },
          automaticLayout: true,
          lineNumbers: "on",
          renderLineHighlight: "line",
          tabSize: 4,
        }}
      />
    </div>
  );
}
