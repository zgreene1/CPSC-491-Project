import { describe, it, expect } from "vitest";
import { render, screen, within } from "@testing-library/react";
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

    // TC-SD-02: Verify all six severity categories.
    it("displays all six severity categories", () => {
        render(<SeverityDistribution counts={testCounts} />);

        expect(screen.getByText("Critical")).toBeTruthy();
        expect(screen.getByText("High")).toBeTruthy();
        expect(screen.getByText("Medium")).toBeTruthy();
        expect(screen.getByText("Low")).toBeTruthy();
        expect(screen.getByText("Info")).toBeTruthy();
        expect(screen.getByText("Unclassified")).toBeTruthy();
    });

    // TC-SD-03: Verify individual severity counts.
    it("displays the correct count for each severity category", () => {
        render(<SeverityDistribution counts={testCounts} />);

        const expectedCounts = [
            { label: "Critical", count: 2 },
            { label: "High", count: 3 },
            { label: "Medium", count: 3 },
            { label: "Low", count: 1 },
            { label: "Info", count: 1 },
            { label: "Unclassified", count: 0 },
        ];

        expectedCounts.forEach(({ label, count }) => {
            const row = screen.getByText(label).parentElement!.parentElement!;

            expect(within(row).getByText(String(count))).toBeTruthy();
        });
    });
});