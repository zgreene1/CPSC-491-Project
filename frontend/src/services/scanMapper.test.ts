import { describe, expect, it } from "vitest";
import { mapApiProgress, mapApiResultToScanRecord, mapLifecycleState, type ApiScanResult } from "./scanMapper";

describe("mapLifecycleState", () => {
  it.each([
    ["CREATED", "queued"],
    ["DISCOVERING", "running"],
    ["SCANNING", "running"],
    ["IDENTIFYING", "running"],
    ["MATCHING", "running"],
    ["COMPLETED", "completed"],
    ["FAILED", "failed"],
    ["CANCELLED", "cancelled"],
  ])("maps backend state %s to %s", (backendState, expected) => {
    expect(mapLifecycleState(backendState)).toBe(expected);
  });
});

describe("mapApiProgress", () => {
  it("maps snake_case backend fields to the frontend progress shape", () => {
    const mapped = mapApiProgress({
      scan_id: "scan-1",
      state: "SCANNING",
      hosts_discovered: 1,
      hosts_completed: 0,
      ports_completed: 2,
      total_ports: 10,
      percent_complete: 20,
      current_host: "10.0.1.12",
      current_port: 443,
      elapsed_seconds: 1.5,
      cancellation_requested: false,
    });

    expect(mapped).toEqual({
      scanId: "scan-1",
      status: "running",
      percentComplete: 20,
      hostsDiscovered: 1,
      hostsCompleted: 0,
      portsCompleted: 2,
      totalPorts: 10,
      currentHost: "10.0.1.12",
      currentPort: 443,
      elapsedSeconds: 1.5,
      cancellationRequested: false,
    });
  });
});

describe("mapApiResultToScanRecord", () => {
  it("marks every real port finding as unclassified since the backend has no CVE matching yet", () => {
    const record = mapApiResultToScanRecord({
      scan_id: "scan-2",
      configuration: { targets: ["127.0.0.1"] },
      state: "COMPLETED",
      started_at: "2026-10-01T00:00:00",
      completed_at: "2026-10-01T00:00:05",
      ports: [
        {
          host_ip: "127.0.0.1",
          host_mac: null,
          port: 22,
          protocol: "tcp",
          state: "open",
          service_hint: null,
          service: "ssh",
          product: "OpenSSH",
          version: "9.6p1",
          banner: "SSH-2.0-OpenSSH_9.6p1",
          confidence: 0.99,
          observed_at: "2026-10-01T00:00:03",
        },
      ],
      progress: {
        scan_id: "scan-2",
        state: "COMPLETED",
        hosts_discovered: 1,
        hosts_completed: 1,
        ports_completed: 1,
        total_ports: 1,
        percent_complete: 100,
        current_host: null,
        current_port: null,
        elapsed_seconds: 5,
        cancellation_requested: false,
      },
    });

    expect(record.id).toBe("scan-2");
    expect(record.status).toBe("completed");
    expect(record.vulnerabilities).toHaveLength(1);
    expect(record.vulnerabilities[0]).toMatchObject({
      severity: "unclassified",
      cve: "Not yet assessed",
      cvss: null,
      host: "127.0.0.1",
      port: 22,
      service: "OpenSSH 9.6p1",
    });
    expect(record.severityCounts.unclassified).toBe(1);
  });

  it("excludes closed/filtered ports from findings", () => {
    const record = mapApiResultToScanRecord({
      scan_id: "scan-3",
      configuration: { targets: ["127.0.0.1"] },
      state: "COMPLETED",
      started_at: null,
      completed_at: null,
      ports: [
        {
          host_ip: "127.0.0.1",
          host_mac: null,
          port: 80,
          protocol: "tcp",
          state: "closed",
          service_hint: null,
          service: null,
          product: null,
          version: null,
          banner: null,
          confidence: null,
          observed_at: null,
        },
      ],
      progress: {
        scan_id: "scan-3",
        state: "COMPLETED",
        hosts_discovered: 1,
        hosts_completed: 1,
        ports_completed: 1,
        total_ports: 1,
        percent_complete: 100,
        current_host: null,
        current_port: null,
        elapsed_seconds: 1,
        cancellation_requested: false,
      },
    });

    expect(record.vulnerabilities).toHaveLength(0);
    expect(record.totalFindings).toBe(0);
  });

  it("attaches real catalog matches to the row for the matching host/port", () => {
    const record = mapApiResultToScanRecord({
      scan_id: "scan-4",
      configuration: { targets: ["10.0.1.5"] },
      state: "COMPLETED",
      started_at: "2026-11-05T00:00:00",
      completed_at: "2026-11-05T00:00:05",
      ports: [
        {
          host_ip: "10.0.1.5",
          host_mac: null,
          port: 21,
          protocol: "tcp",
          state: "open",
          service_hint: null,
          service: "ftp",
          product: "vsftpd",
          version: "2.3.4",
          banner: "220 vsftpd 2.3.4",
          confidence: 0.95,
          observed_at: "2026-11-05T00:00:03",
        },
        {
          host_ip: "10.0.1.5",
          host_mac: null,
          port: 22,
          protocol: "tcp",
          state: "open",
          service_hint: null,
          service: "ssh",
          product: "OpenSSH",
          version: "9.6p1",
          banner: "SSH-2.0-OpenSSH_9.6p1",
          confidence: 0.99,
          observed_at: "2026-11-05T00:00:03",
        },
      ],
      progress: {
        scan_id: "scan-4",
        state: "COMPLETED",
        hosts_discovered: 1,
        hosts_completed: 1,
        ports_completed: 2,
        total_ports: 2,
        percent_complete: 100,
        current_host: null,
        current_port: null,
        elapsed_seconds: 5,
        cancellation_requested: false,
      },
      vulnerabilities: [
        {
          vulnerability_id: "CVE-2011-2523",
          host_ip: "10.0.1.5",
          port: 21,
          protocol: "tcp",
          software_id: "vsftpd",
          observed_version: "2.3.4",
          status: "potential",
          summary: "vsftpd 2.3.4 backdoor command execution.",
          source_url: "https://nvd.nist.gov/vuln/detail/CVE-2011-2523",
          fingerprint_confidence: 0.95,
        },
      ],
    });

    const ftpRow = record.vulnerabilities.find((v) => v.port === 21)!;
    const sshRow = record.vulnerabilities.find((v) => v.port === 22)!;

    expect(ftpRow.matches).toEqual([
      {
        vulnerabilityId: "CVE-2011-2523",
        status: "potential",
        summary: "vsftpd 2.3.4 backdoor command execution.",
        sourceUrl: "https://nvd.nist.gov/vuln/detail/CVE-2011-2523",
        confidence: 0.95,
      },
    ]);
    expect(ftpRow.cve).toBe("CVE-2011-2523");
    expect(ftpRow.severity).toBe("unclassified"); // still no severity/CVSS from the backend

    // The port with no catalog match keeps the existing "not yet assessed" shape.
    expect(sshRow.matches).toEqual([]);
    expect(sshRow.cve).toBe("Not yet assessed");
  });

  it("surfaces a recoverable scan-level error as a warning", () => {
    const record = mapApiResultToScanRecord({
      scan_id: "scan-5",
      configuration: { targets: ["127.0.0.1"] },
      state: "COMPLETED",
      started_at: "2026-10-01T00:00:00",
      completed_at: "2026-10-01T00:00:05",
      ports: [],
      progress: {
        scan_id: "scan-5",
        state: "COMPLETED",
        hosts_discovered: 1,
        hosts_completed: 1,
        ports_completed: 0,
        total_ports: 0,
        percent_complete: 100,
        current_host: null,
        current_port: null,
        elapsed_seconds: 1,
        cancellation_requested: false,
      },
      errors: [
        {
          code: "VULNERABILITY_CATALOG_ERROR",
          message: "Vulnerability matching was unavailable; port results were preserved.",
          stage: "matching",
          recoverable: true,
        },
      ],
    });

    expect(record.warnings).toEqual([
      {
        code: "VULNERABILITY_CATALOG_ERROR",
        message: "Vulnerability matching was unavailable; port results were preserved.",
        stage: "matching",
      },
    ]);
  });

  it("does not surface a non-recoverable error as a warning", () => {
    const record = mapApiResultToScanRecord({
      scan_id: "scan-6",
      configuration: { targets: ["127.0.0.1"] },
      state: "FAILED",
      started_at: "2026-10-01T00:00:00",
      completed_at: "2026-10-01T00:00:05",
      ports: [],
      progress: {
        scan_id: "scan-6",
        state: "FAILED",
        hosts_discovered: 0,
        hosts_completed: 0,
        ports_completed: 0,
        total_ports: 0,
        percent_complete: 0,
        current_host: null,
        current_port: null,
        elapsed_seconds: 1,
        cancellation_requested: false,
      },
      errors: [
        { code: "UNEXPECTED_FAILURE", message: "The scan crashed.", stage: "scanning", recoverable: false },
      ],
    });

    expect(record.warnings).toEqual([]);
  });

  it("defaults to no warnings when the backend omits the errors field", () => {
    const record = mapApiResultToScanRecord({
      scan_id: "scan-7",
      configuration: { targets: ["127.0.0.1"] },
      state: "COMPLETED",
      started_at: "2026-10-01T00:00:00",
      completed_at: "2026-10-01T00:00:05",
      ports: [],
      progress: {
        scan_id: "scan-7",
        state: "COMPLETED",
        hosts_discovered: 1,
        hosts_completed: 1,
        ports_completed: 0,
        total_ports: 0,
        percent_complete: 100,
        current_host: null,
        current_port: null,
        elapsed_seconds: 1,
        cancellation_requested: false,
      },
    });

    expect(record.warnings).toEqual([]);
  });
});


type Observation = ApiScanResult["ports"][number];

function observation(overrides: Partial<Observation> = {}): Observation {
  return {
    host_ip: "127.0.0.1",
    host_mac: null,
    port: 53,
    protocol: "udp",
    state: "open",
    state_reason: "udp_response",
    service_hint: "domain",
    service: null,
    product: null,
    version: null,
    banner: null,
    confidence: null,
    observed_at: null,
    ...overrides,
  };
}

function result(ports: Observation[], protocol: "tcp" | "udp" | "both" = "udp"): ApiScanResult {
  return {
    scan_id: "scan-udp-test",
    configuration: { targets: ["127.0.0.1"], protocol },
    state: "COMPLETED",
    started_at: "2026-12-03T00:00:00Z",
    completed_at: "2026-12-03T00:00:05Z",
    ports,
    progress: {
      scan_id: "scan-udp-test",
      state: "COMPLETED",
      hosts_discovered: 1,
      hosts_completed: 1,
      ports_completed: ports.length,
      total_ports: ports.length,
      percent_complete: 100,
      current_host: null,
      current_port: null,
      elapsed_seconds: 5,
      cancellation_requested: false,
    },
  };
}

describe("mapApiResultToScanRecord UDP observations", () => {
  it("maps an open UDP port to a finding", () => {
    const scan = mapApiResultToScanRecord(result([observation()]));
    expect(scan.config.protocol).toBe("udp");
    expect(scan.vulnerabilities).toHaveLength(1);
    expect(scan.vulnerabilities[0]).toMatchObject({
      id: "127.0.0.1-53-udp",
      protocol: "udp",
      state: "open",
      port: 53,
    });
    expect(scan.portChecks).toEqual([]);
    expect(scan.totalFindings).toBe(1);
    expect(scan.severityCounts.unclassified).toBe(1);
  });

  it("keeps open|filtered out of findings and preserves the observation reason", () => {
    const scan = mapApiResultToScanRecord(result([
      observation({ state: "open|filtered", state_reason: "no_response" }),
    ]));
    expect(scan.vulnerabilities).toEqual([]);
    expect(scan.portChecks).toEqual([{
      host: "127.0.0.1",
      port: 53,
      protocol: "udp",
      state: "open|filtered",
      state_reason: "no_response",
      serviceHint: "domain",
    }]);
    expect(scan.totalFindings).toBe(0);
    expect(Object.values(scan.severityCounts).every((count) => count === 0)).toBe(true);
  });

  it("keeps TCP and UDP findings on the same port distinct", () => {
    const scan = mapApiResultToScanRecord(result([
      observation({ protocol: "tcp" }),
      observation({ protocol: "udp" }),
    ], "both"));
    expect(scan.vulnerabilities.map((finding) => finding.id)).toEqual([
      "127.0.0.1-53-tcp",
      "127.0.0.1-53-udp",
    ]);
    expect(scan.totalFindings).toBe(2);
    expect(scan.portChecks).toEqual([]);
  });

  it("keeps closed and unknown TCP observations in port checks for Both", () => {
    const scan = mapApiResultToScanRecord(result([
      observation(),
      observation({ port: 80, protocol: "tcp", state: "closed", state_reason: "connection_refused" }),
      observation({ port: 443, protocol: "tcp", state: "unknown", state_reason: null, service_hint: null }),
      observation({ port: 161, state: "open|filtered", state_reason: "no_response" }),
    ], "both"));
    expect(scan.vulnerabilities).toHaveLength(1);
    expect(scan.totalFindings).toBe(1);
    expect(scan.severityCounts.unclassified).toBe(1);
    expect(scan.portChecks.map(({ protocol, state }) => ({ protocol, state }))).toEqual([
      { protocol: "tcp", state: "closed" },
      { protocol: "tcp", state: "unknown" },
      { protocol: "udp", state: "open|filtered" },
    ]);
    expect(scan.portChecks[1]).toMatchObject({ state_reason: null, serviceHint: null });
  });

  it("defaults legacy scan configuration to TCP when protocol is absent", () => {
    const payload = result([]);
    delete payload.configuration.protocol;
    expect(mapApiResultToScanRecord(payload).config.protocol).toBe("tcp");
  });
});
