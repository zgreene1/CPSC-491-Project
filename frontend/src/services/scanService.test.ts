import { describe, expect, it, vi } from "vitest";
import { startScan, validateScanConfig } from "./scanService";
import type { ScanConfig } from "../types/scan";

const baseConfig: ScanConfig = {
  target: "10.0.1.12",
  portRange: "1-1024",
  scanType: "quick",
  scanDepth: "standard",
  protocol: "tcp",
};

describe("validateScanConfig", () => {
  it("allows Full for TCP", () => {
    expect(validateScanConfig({ ...baseConfig, scanType: "full" })).toEqual([]);
  });

  for (const protocol of ["udp", "both"] as const) {
    it(`rejects Full for ${protocol} before submitting`, async () => {
      const config: ScanConfig = { ...baseConfig, protocol, scanType: "full" };
      expect(validateScanConfig(config)).toContainEqual({
        field: "scanType",
        message: "Full scans are not supported when UDP is included. Choose Quick or Custom.",
      });
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      try {
        await expect(startScan(config)).rejects.toMatchObject({ kind: "validation" });
        expect(fetchSpy).not.toHaveBeenCalled();
      } finally {
        fetchSpy.mockRestore();
      }
    });

    it(`allows Quick and Custom for ${protocol}`, () => {
      expect(validateScanConfig({ ...baseConfig, protocol, scanType: "quick" })).toEqual([]);
      expect(validateScanConfig({ ...baseConfig, protocol, scanType: "custom" })).toEqual([]);
    });
  }

  it("passes for a valid IPv4 target and port range", () => {
    expect(validateScanConfig(baseConfig)).toEqual([]);
  });

  it("passes for a valid hostname target", () => {
    expect(validateScanConfig({ ...baseConfig, target: "scanme.example.com" })).toEqual([]);
  });

  it("passes for a valid CIDR target", () => {
    expect(validateScanConfig({ ...baseConfig, target: "10.0.1.0/24" })).toEqual([]);
  });

  it("flags an empty target", () => {
    const errors = validateScanConfig({ ...baseConfig, target: "" });
    expect(errors).toContainEqual({ field: "target", message: "Target IP or hostname is required." });
  });

  it("flags a malformed target", () => {
    const errors = validateScanConfig({ ...baseConfig, target: "not a host!!" });
    expect(errors.some((e) => e.field === "target")).toBe(true);
  });

  it("flags a CIDR target with out-of-range octets", () => {
    const errors = validateScanConfig({ ...baseConfig, target: "999.999.999.999/24" });
    expect(errors.some((e) => e.field === "target")).toBe(true);
  });

  it("flags an out-of-range port", () => {
    const errors = validateScanConfig({ ...baseConfig, portRange: "70000" });
    expect(errors.some((e) => e.field === "portRange")).toBe(true);
  });

  it("flags port 0 as out of range", () => {
    const errors = validateScanConfig({ ...baseConfig, portRange: "0" });
    expect(errors.some((e) => e.field === "portRange")).toBe(true);
  });

  it("flags port 65536 as out of range", () => {
    const errors = validateScanConfig({ ...baseConfig, portRange: "65536" });
    expect(errors.some((e) => e.field === "portRange")).toBe(true);
  });

  it("accepts port 1 as the lower boundary", () => {
    const errors = validateScanConfig({ ...baseConfig, portRange: "1" });
    expect(errors.some((e) => e.field === "portRange")).toBe(false);
  });

  it("accepts port 65535 as the upper boundary", () => {
    const errors = validateScanConfig({ ...baseConfig, portRange: "65535" });
    expect(errors.some((e) => e.field === "portRange")).toBe(false);
  });

  it("flags a reversed port range", () => {
    const errors = validateScanConfig({ ...baseConfig, portRange: "1024-1" });
    expect(errors.some((e) => e.field === "portRange")).toBe(true);
  });

  it("does not require a port range for a quick scan", () => {
    const errors = validateScanConfig({ ...baseConfig, scanType: "quick", portRange: "" });
    expect(errors.some((e) => e.field === "portRange")).toBe(false);
  });

  it("flags an empty port range for a custom scan", () => {
    const errors = validateScanConfig({ ...baseConfig, scanType: "custom", portRange: "" });
    expect(errors).toContainEqual({
      field: "portRange",
      message: "Port range is required for a custom scan.",
    });
  });
});
