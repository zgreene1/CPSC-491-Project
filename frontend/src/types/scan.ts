export type Severity = "critical" | "high" | "medium" | "low" | "info" | "unclassified";

export type ScanType = "quick" | "full" | "custom";

export type PortProtocol = "tcp" | "udp";

export type ScanDepth = "light" | "standard" | "deep";

export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export interface ScanConfig {
  target: string;
  portRange: string;
  scanType: ScanType;
  scanDepth: ScanDepth;
  protocol: PortProtocol | "both";
}

/**
 * A real match from the backend's vulnerability catalog against an observed
 * service/version. "Potential" because it's a version-range match, not a
 * confirmed exploit — the backend never claims otherwise (see
 * Backend/service_vulnerability_matcher.py). CVSS data, when available, is
 * the catalog's CVSS 3.1 Base assessment and does not confirm exploitability
 * on the scanned host.
 */
export interface PotentialMatch {
  vulnerabilityId: string;
  status: string;
  summary: string;
  sourceUrl: string;
  confidence: number | null;
  cvssVersion?: string;
  cvssScore?: number;
  severity?: Severity | "none";
  cvssVector?: string;
  cvssSourceUrl?: string;
}

export interface Vulnerability {
  id: string;
  cve: string;
  severity: Severity;
  host: string;
  port: number;
  /** Older demo findings default to tcp/open in the UI. */
  protocol?: PortProtocol;
  state?: string;
  service: string;
  cvss: number | null;
  cvssVersion?: string | null;
  cvssVector?: string | null;
  description: string;
  remediation: string;
  /** Real catalog matches for this host/port, if any. Empty for demo data. */
  matches: PotentialMatch[];
}

export interface ScanSummary {
  id: string;
  target: string;
  startedAt: string;
  status: ScanStatus;
  totalFindings: number;
  severityCounts: Record<Severity, number>;
  /** True for the seeded Sprint 1 example scans; false for real backend scans. */
  isDemo: boolean;
}

/**
 * A non-fatal, recoverable problem the backend hit while producing this scan
 * (e.g. the vulnerability catalog failed to load) — the scan itself still
 * completed and its port/host results are intact. See
 * Backend/scanner_coordinator.py, which already emits these; this is real
 * backend data, not a frontend invention.
 */
export interface ScanWarning {
  code: string;
  message: string;
  stage: string;
}

/** Non-open observations are port checks, not vulnerability findings. */
export interface PortCheck {
  host: string;
  port: number;
  protocol: PortProtocol;
  state: string;
  state_reason: string | null;
  serviceHint: string | null;
}

export interface ScanRecord extends ScanSummary {
  config: ScanConfig;
  vulnerabilities: Vulnerability[];
  portChecks: PortCheck[];
  /** Recoverable scan-level issues to surface, e.g. matching unavailable. Empty for demo data. */
  warnings: ScanWarning[];
}

export type RemediationStatus = "open" | "in-progress" | "resolved" | "accepted-risk";

/**
 * The backend has no concept of remediation tracking at all (confirmed:
 * no status/notes fields in any backend data model). This is a frontend-only
 * layer on top of read-only scan data, persisted in localStorage — see
 * services/remediationService.ts.
 */
export interface RemediationRecord {
  status: RemediationStatus;
  notes: string;
  updatedAt: string;
}

export interface ScanProgressState {
  scanId: string;
  status: ScanStatus;
  percentComplete: number;
  hostsDiscovered: number;
  hostsCompleted: number;
  portsCompleted: number;
  totalPorts: number;
  currentHost: string | null;
  currentPort: number | null;
  elapsedSeconds: number;
  cancellationRequested: boolean;
}
