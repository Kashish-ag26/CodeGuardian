export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type FindingStatus = "OPEN" | "REVIEWED" | "RESOLVED" | "FALSE_POSITIVE";
export type ScanType = "upload" | "github" | "code";
export type ScanStatus = "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED";
export type ScanLanguage = "python" | "javascript" | "typescript";

export interface AIReference {
  title: string;
  url: string;
}

export interface AIAnalysisPayload {
  summary: string;
  root_cause: string;
  exploit_scenario: string;
  potential_impact: string;
  severity_reasoning: string;
  suggested_severity?: Severity | null;
  remediation: string;
  fixed_code: string;
  why_fix_works: string;
  verification_steps: string[];
  references: AIReference[];
  disclaimer?: string;
}

export interface SuggestedFixPayload {
  remediation: string;
  fixed_code: string;
  why_fix_works: string;
  verification_steps: string[];
  references: AIReference[];
  disclaimer?: string;
}

export interface RelatedDetection {
  scanner: string;
  rule_id: string;
  severity: string;
  title: string;
  cwe?: string | null;
  description?: string;
  confidence?: string | null;
}

export interface DependencyAdvisory {
  id: string;
  aliases: string[];
  fix_versions: string[];
  description: string;
}

export interface OriginalGitleaksEvidence {
  rule_id: string;
  original_severity: string;
  entropy: number;
  masked_secret: string;
  description: string;
}

export interface FindingExtra {
  references?: string[];
  related_detections?: RelatedDetection[];
  detected_by?: string[];
  masked_secret?: string;
  entropy?: number;
  secret_type?: string;
  secret_classification?: "Confirmed" | "Potential" | "False Positive" | "Needs Review";
  classification_reasoning?: string;
  original_scanner_severity?: string;
  original_gitleaks_evidence?: OriginalGitleaksEvidence;
  package?: string;
  installed_version?: string;
  recommended_version?: string | null;
  cves?: string[];
  advisories?: DependencyAdvisory[];
  severity_note?: string;
  impact?: string;
  likelihood?: string;
  [key: string]: unknown;
}

export interface Finding {
  id: string;
  scan_id: string;
  title: string;
  severity: Severity;
  category: string;
  cwe: string | null;
  owasp: string | null;
  file_path: string;
  line_start: number | null;
  line_end: number | null;
  scanner: string;
  rule_id: string;
  description: string;
  code_snippet: string | null;
  code_context: string | null;
  context_start_line: number | null;
  confidence: string | null;
  status: FindingStatus;
  extra: FindingExtra | null;
  ai_status: string;
  ai_analysis: AIAnalysisPayload | null;
  ai_model: string | null;
  ai_error: string | null;
  ai_analyzed_at: string | null;
  suggested_fix: SuggestedFixPayload | null;
  created_at: string;
}

export interface ScanLog {
  id: number;
  stage: string;
  status: string;
  message: string;
  created_at: string;
}

export interface ScannerSummaryEntry {
  status: "COMPLETED" | "FAILED" | "SKIPPED";
  findings: number;
  message: string;
  duration: number;
}

export interface FileHotspot {
  file_path: string;
  count: number;
  critical: number;
  high: number;
}

export interface CategoryCount {
  category: string;
  count: number;
}

export interface ScanSummary {
  id: string;
  project_name: string;
  repository_url: string | null;
  branch: string | null;
  scan_type: ScanType;
  status: ScanStatus;
  security_score: number | null;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  file_count: number;
  languages: string[] | null;
  scanner_summary: Record<string, ScannerSummaryEntry> | null;
  current_stage: string | null;
  error_message: string | null;
  duration_seconds: number | null;
  started_at: string;
  completed_at: string | null;
}

export interface ScanDetail extends ScanSummary {
  logs: ScanLog[];
  score_status: string;
  score_disclaimer: string;
  most_vulnerable_files: FileHotspot[];
  top_categories: CategoryCount[];
  ai_enabled: boolean;
}

export interface FindingListResponse {
  items: Finding[];
  total: number;
  facets: {
    files: string[];
    scanners: string[];
    categories: string[];
    statuses: string[];
    severities: string[];
  };
}

export interface ScanListResponse {
  items: ScanSummary[];
  total: number;
}

export interface GitHubRepoInfo {
  owner: string;
  name: string;
  full_name: string;
  description: string | null;
  html_url: string;
  default_branch: string;
  branches: string[];
  stars: number;
  forks: number;
  language: string | null;
  size_mb: number;
  private: boolean;
  updated_at: string | null;
  too_large: boolean;
  max_size_mb: number;
}

export interface DashboardStats {
  total_scans: number;
  completed_scans: number;
  total_repositories: number;
  total_vulnerabilities: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  average_security_score: number | null;
  score_status: string;
  score_disclaimer: string;
  severity_distribution: { severity: string; count: number }[];
  top_categories: CategoryCount[];
  recent_scans: ScanSummary[];
  ai_enabled: boolean;
}

export interface ActivityPoint {
  date: string;
  scans: number;
  findings: number;
  critical: number;
  high: number;
}

export interface DashboardActivity {
  days: number;
  points: ActivityPoint[];
}

export interface AuthUser {
  id: string;
  email: string;
}

export interface HealthResponse {
  status: string;
  ai_enabled: boolean;
  ai_model: string | null;
  scanners: Record<string, { available: boolean; version: string | null; path_found: boolean }>;
}
