import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Button } from "../components/ui/Button";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { EmptyState } from "../components/ui/EmptyState";
import { ErrorMessage } from "../components/ui/ErrorMessage";
import { LoadingOverlay } from "../components/ui/LoadingIndicator";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { SeverityDistribution } from "../components/ui/SeverityDistribution";
import { SourcePill } from "../components/ui/SourcePill";
import { StatusPill } from "../components/ui/StatusPill";
import { PageContainer } from "../components/layout/PageContainer";
import * as historyService from "../services/historyService";
import * as remediationService from "../services/remediationService";
import type { ScanRecord } from "../types/scan";
import { computeAggregateCounts, computeOverallRisk } from "../utils/scanStats";

/** Open/in-progress remediation items for a scan's own findings — a stored
 * record defaults to "open" when nothing's been saved yet (see
 * remediationService.getRemediation), so an untouched finding still counts. */
function countOpenRemediations(scan: ScanRecord): number {
  return scan.vulnerabilities.filter((vuln) => {
    const key = remediationService.buildRemediationKey(scan.id, vuln.host, vuln.port, vuln.cve);
    const record = remediationService.getRemediation(key);
    return record.status === "open" || record.status === "in-progress";
  }).length;
}

export function Dashboard() {
  const navigate = useNavigate();
  const [scans, setScans] = useState<ScanRecord[] | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  function load() {
    setIsLoading(true);
    setError(null);
    historyService
      .getScanHistory()
      .then(setScans)
      .catch((err) =>
        setError(err instanceof Error ? err.message : "Failed to load dashboard data."),
      )
      .finally(() => setIsLoading(false));
  }

  useEffect(load, []);

  if (isLoading) {
    return (
      <PageContainer title="Dashboard">
        <LoadingOverlay label="Loading dashboard…" />
      </PageContainer>
    );
  }

  if (error) {
    return (
      <PageContainer title="Dashboard">
        <ErrorMessage message={error} onRetry={load} />
      </PageContainer>
    );
  }

  if (!scans || scans.length === 0) {
    return (
      <PageContainer title="Dashboard" description="Overview of your scanning activity and current risk posture.">
        <Card>
          <CardBody>
            <EmptyState
              title="No scans yet"
              description="Run your first scan to see results and risk summary here."
              action={
                <Button size="sm" onClick={() => navigate("/scans/new")}>
                  Start a scan
                </Button>
              }
            />
          </CardBody>
        </Card>
      </PageContainer>
    );
  }

  const totalFindings = scans.reduce((sum, scan) => sum + scan.totalFindings, 0);
  const aggregateCounts = computeAggregateCounts(scans);
  const overallRisk = computeOverallRisk(aggregateCounts);
  const latestScan = scans[0];
  const recentScans = scans.slice(0, 5);
  // Severity-independent: a real scan's findings are "unclassified" until the
  // catalog is populated, but a real catalog match is still worth surfacing.
  const alerts = latestScan.vulnerabilities.filter(
    (v) => v.severity === "critical" || v.severity === "high" || v.matches.length > 0,
  );
  const openRemediationCount = countOpenRemediations(latestScan);

  return (
    <PageContainer title="Dashboard" description="Overview of your scanning activity and current risk posture.">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <StatCard label="Total Findings" value={totalFindings} accent="signal" />
        <StatCard label="Critical" value={aggregateCounts.critical} accent="critical" />
        <StatCard label="High" value={aggregateCounts.high} accent="high" />
        <StatCard label="Medium" value={aggregateCounts.medium} accent="medium" />
        <StatCard label="Low" value={aggregateCounts.low} accent="low" />
      </div>

      <SeverityDistribution counts={aggregateCounts} />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <h2 className="font-[Space_Grotesk] text-base font-semibold text-ink-50">Recent Scans</h2>
            <Button variant="ghost" size="sm" onClick={() => navigate("/history")}>
              View all
            </Button>
          </CardHeader>
          <CardBody className="divide-y divide-ink-750 p-0">
            {recentScans.map((scan) => (
              <button
                key={scan.id}
                onClick={() => navigate(`/scans/${scan.id}/results`)}
                className="flex w-full items-center justify-between gap-4 px-5 py-3.5 text-left transition-colors hover:bg-ink-750/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-signal-400 focus-visible:ring-inset"
              >
                <div>
                  <p className="font-mono text-sm text-ink-100">{scan.target}</p>
                  <p className="text-xs text-ink-500">{new Date(scan.startedAt).toLocaleString()}</p>
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-xs text-ink-400">{scan.totalFindings} findings</span>
                  <StatusPill status={scan.status} />
                  <SourcePill isDemo={scan.isDemo} />
                </div>
              </button>
            ))}
          </CardBody>
        </Card>

        <Card>
          <CardHeader>
            <h2 className="font-[Space_Grotesk] text-base font-semibold text-ink-50">Overall Risk</h2>
          </CardHeader>
          <CardBody className="flex flex-col items-center gap-3 py-8 text-center">
            <div
              className={`flex h-20 w-20 items-center justify-center rounded-full text-xl font-bold ring-4 ${
                overallRisk === "High"
                  ? "bg-severity-critical/10 text-severity-critical ring-severity-critical/20"
                  : overallRisk === "Elevated"
                    ? "bg-severity-high/10 text-severity-high ring-severity-high/20"
                    : "bg-severity-low/10 text-severity-low ring-severity-low/20"
              }`}
            >
              {overallRisk}
            </div>
            <p className="text-sm text-ink-400">
              Based on {scans.length} scans and {totalFindings} total findings.
            </p>
            <Button variant="secondary" size="sm" onClick={() => navigate("/reports")}>
              View risk summary
            </Button>
          </CardBody>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <h2 className="font-[Space_Grotesk] text-base font-semibold text-ink-50">Alerts</h2>
          <span className="flex items-center gap-2 text-xs text-ink-500">
            From latest scan · {latestScan.target}
            <SourcePill isDemo={latestScan.isDemo} />
            {openRemediationCount > 0 && (
              <span className="rounded-full bg-ink-750 px-2 py-0.5 font-medium text-ink-300">
                {openRemediationCount} open remediation{openRemediationCount === 1 ? "" : "s"}
              </span>
            )}
          </span>
        </CardHeader>
        <CardBody className="space-y-2">
          {alerts.length === 0 ? (
            <p className="py-4 text-center text-sm text-ink-400">No alerts from the latest scan.</p>
          ) : (
            alerts.map((vuln) => (
              <div
                key={vuln.id}
                className="flex items-center justify-between gap-4 rounded-lg border border-ink-650 bg-ink-800/60 px-4 py-3"
              >
                <div className="flex items-center gap-3">
                  <SeverityBadge severity={vuln.severity} />
                  <span className="font-mono text-sm text-ink-100">{vuln.cve}</span>
                  <span className="text-sm text-ink-400">{vuln.service}</span>
                  {vuln.matches.length > 0 && (
                    <span className="rounded-full bg-signal-500/10 px-2 py-0.5 text-xs font-medium text-signal-400 ring-1 ring-inset ring-signal-500/30">
                      {vuln.matches.length} potential match{vuln.matches.length === 1 ? "" : "es"}
                    </span>
                  )}
                </div>
                <span className="font-mono text-xs text-ink-500">
                  {vuln.host}:{vuln.port}/{vuln.protocol ?? "tcp"}
                </span>
              </div>
            ))
          )}
        </CardBody>
      </Card>
    </PageContainer>
  );
}

function StatCard({
  label,
  value,
  accent,
}: {
  label: string;
  value: number;
  accent: "signal" | "critical" | "high" | "medium" | "low";
}) {
  const accentClasses: Record<typeof accent, string> = {
    signal: "text-signal-400",
    critical: "text-severity-critical",
    high: "text-severity-high",
    medium: "text-severity-medium",
    low: "text-severity-low",
  };

  return (
    <Card elevation="elevated" className="px-5 py-4">
      <p className="text-sm text-ink-400">{label}</p>
      <p className={`mt-1 font-[Space_Grotesk] text-3xl font-semibold tracking-[-0.03em] ${accentClasses[accent]}`}>
        {value}
      </p>
    </Card>
  );
}
