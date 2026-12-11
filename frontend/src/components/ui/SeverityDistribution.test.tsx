import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { SeverityDistribution } from "./SeverityDistribution";
import type { Severity } from "../../types/scan";

// Controlled severity counts for component testing.
const testCounts: Record<Severity, number> = {
  critical: 2,
  high: 3,
  medium: 3,
  low: 1,
  info: 1,
  unclassified: 0,
};

describe("SeverityDistribution", () => {
  // TC-SD-01: Verify the total number of findings.
  it("displays the correct total finding count", () => {
    render(<SeverityDistribution counts={testCounts} />);

    expect(screen.getByText("10")).toBeTruthy();
    expect(screen.getByText("Total Findings")).toBeTruthy();
  });
});