
import { describe, expect, it } from "vitest";
import { validateScanConfig } from "./scanService";

type ScanConfig = Parameters<typeof validateScanConfig>[0];

const baseConfig: ScanConfig = {
  target: "127.0.0.1",
  portRange: "1-1024",
  scanType: "quick",
  scanDepth: "standard",
  protocol: "tcp",
};

function targetErrors(target: string) {
  return validateScanConfig({
    ...baseConfig,
    target,
  }).filter((error) => error.field === "target");
}

describe("New Scan target validation", () => {
  it.each([
    "127.0.0.1",
    "192.168.1.1",
    "localhost",
    "LOCALHOST",
    "example.com",
    "192.168.1.0/24",
  ])("accepts valid target %s", (target) => {
    expect(targetErrors(target)).toEqual([]);
  });

  it.each([
    "999.999.999.999",
    "256.1.1.1",
    "invalid..com",
    "-invalid.com",
    "",
  ])("rejects invalid target %s", (target) => {
    expect(targetErrors(target).length).toBeGreaterThan(0);
  });
});
