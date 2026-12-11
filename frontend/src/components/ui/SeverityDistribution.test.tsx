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

    // TC-SD-04: Verify severity percentage calculations.
    it("displays the correct percentage for each severity category", () => {
        render(<SeverityDistribution counts={testCounts} />);

        const expectedPercentages = [
            { label: "Critical", percentage: "20.0%" },
            { label: "High", percentage: "30.0%" },
            { label: "Medium", percentage: "30.0%" },
            { label: "Low", percentage: "10.0%" },
            { label: "Info", percentage: "10.0%" },
            { label: "Unclassified", percentage: "0.0%" },
        ];

        expectedPercentages.forEach(({ label, percentage }) => {
            const row = screen.getByText(label).parentElement!.parentElement!;

            expect(within(row).getByText(percentage)).toBeTruthy();
        });
    });

    // TC-SD-05: Verify behavior when no findings exist.
    it("handles zero total findings correctly", () => {
        const emptyCounts: Record<Severity, number> = {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
            unclassified: 0,
        };

        render(<SeverityDistribution counts={emptyCounts} />);

        const chart = screen.getByRole("img", {
            name: "Severity distribution chart",
        });

        // Verify the total displayed inside the chart.
        expect(within(chart).getByText("0")).toBeTruthy();

        // Verify that every severity percentage is zero.
        expect(screen.getAllByText("0.0%")).toHaveLength(6);

        // Verify the empty-state message.
        expect(screen.getByText("No findings available.")).toBeTruthy();

        // Verify that only the background circle is rendered.
        expect(chart.querySelectorAll("circle")).toHaveLength(1);

        // Verify that no invalid calculations appear.
        expect(screen.queryByText(/NaN|Infinity/)).toBeNull();
    });

    // TC-SD-06: Verify a single severity distribution.
    it("handles findings belonging to a single severity category", () => {
        const singleCounts: Record<Severity, number> = {
            critical: 5,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
            unclassified: 0,
        };

        render(<SeverityDistribution counts={singleCounts} />);

        const chart = screen.getByRole("img", {
            name: "Severity distribution chart",
        });

        // Verify the total finding count.
        expect(within(chart).getByText("5")).toBeTruthy();

        // Verify the critical severity percentage.
        const criticalRow =
            screen.getByText("Critical").parentElement!.parentElement!;

        expect(within(criticalRow).getByText("5")).toBeTruthy();
        expect(within(criticalRow).getByText("100.0%")).toBeTruthy();

        // Verify the remaining five percentages are zero.
        expect(screen.getAllByText("0.0%")).toHaveLength(5);

        // Verify one background circle and one severity segment.
        expect(chart.querySelectorAll("circle")).toHaveLength(2);

        // Verify the severity segment occupies the full circumference.
        const segment = chart.querySelectorAll("circle")[1];
        const dashArray = segment
            .getAttribute("stroke-dasharray")!
            .split(/\s+/)
            .map(Number);

        expect(dashArray[0]).toBeCloseTo(2 * Math.PI * 70);
        expect(dashArray[1]).toBeCloseTo(0);

        // Verify the empty-state message does not appear.
        expect(screen.queryByText("No findings available.")).toBeNull();
    });

    // TC-SD-07: Verify zero-count category visibility.
    it("displays zero-count categories without rendering their chart segments", () => {
        const partialCounts: Record<Severity, number> = {
            critical: 2,
            high: 0,
            medium: 3,
            low: 0,
            info: 0,
            unclassified: 0,
        };

        render(<SeverityDistribution counts={partialCounts} />);

        const zeroCategories = [
            "High",
            "Low",
            "Info",
            "Unclassified",
        ];

        // Verify zero-count categories remain visible in the legend.
        zeroCategories.forEach((label) => {
            const row = screen.getByText(label).parentElement!.parentElement!;

            expect(within(row).getByText("0")).toBeTruthy();
            expect(within(row).getByText("0.0%")).toBeTruthy();
        });

        const chart = screen.getByRole("img", {
            name: "Severity distribution chart",
        });

        // Verify one background circle and two severity segments.
        expect(chart.querySelectorAll("circle")).toHaveLength(3);

        // Verify the nonzero severity segments are present.
        expect(chart.querySelector("circle.text-severity-critical")).toBeTruthy();
        expect(chart.querySelector("circle.text-severity-medium")).toBeTruthy();

        // Verify zero-count severity segments are not rendered.
        expect(chart.querySelector("circle.text-severity-high")).toBeNull();
        expect(chart.querySelector("circle.text-severity-low")).toBeNull();
        expect(chart.querySelector("circle.text-severity-info")).toBeNull();
        expect(chart.querySelector("circle[stroke-dasharray].text-ink-300")).toBeNull();
    });

    // TC-SD-08: Verify dynamic severity data updates.
    it("updates the severity distribution when counts change", () => {
        const { rerender } = render(
            <SeverityDistribution counts={testCounts} />,
        );

        const chart = screen.getByRole("img", {
            name: "Severity distribution chart",
        });

        // Verify the initial total and segment count.
        expect(within(chart).getByText("10")).toBeTruthy();
        expect(chart.querySelectorAll("circle")).toHaveLength(6);

        // Simulate updated severity data.
        const updatedCounts: Record<Severity, number> = {
            critical: 4,
            high: 6,
            medium: 2,
            low: 0,
            info: 0,
            unclassified: 8,
        };

        rerender(<SeverityDistribution counts={updatedCounts} />);

        // Verify the updated total.
        expect(within(chart).getByText("20")).toBeTruthy();
        expect(within(chart).queryByText("10")).toBeNull();

        // Define the expected updated legend values.
        const expectedValues = [
            { label: "Critical", count: 4, percentage: "20.0%" },
            { label: "High", count: 6, percentage: "30.0%" },
            { label: "Medium", count: 2, percentage: "10.0%" },
            { label: "Low", count: 0, percentage: "0.0%" },
            { label: "Info", count: 0, percentage: "0.0%" },
            { label: "Unclassified", count: 8, percentage: "40.0%" },
        ];

        // Verify every updated severity count and percentage.
        expectedValues.forEach(({ label, count, percentage }) => {
            const row = screen.getByText(label).parentElement!.parentElement!;

            expect(within(row).getByText(String(count))).toBeTruthy();
            expect(within(row).getByText(percentage)).toBeTruthy();
        });

        // Verify the updated number of chart segments.
        expect(chart.querySelectorAll("circle")).toHaveLength(5);

        // Verify segments are added and removed appropriately.
        expect(chart.querySelector("circle.text-severity-low")).toBeNull();
        expect(chart.querySelector("circle.text-severity-info")).toBeNull();
        expect(chart.querySelector("circle[stroke-dasharray].text-ink-300"))
            .toBeTruthy();
    });

    // TC-SD-09: Verify chart accessibility labeling.
    it("provides accessible chart labeling and textual severity information", () => {
        render(<SeverityDistribution counts={testCounts} />);

        // Verify the component has a descriptive heading.
        expect(
            screen.getByRole("heading", {
            name: "Severity Distribution",
            level: 2,
            }),
        ).toBeTruthy();

        // Verify the chart has an accessible role and name.
        const chart = screen.getByRole("img", {
            name: "Severity distribution chart",
        });

        expect(chart.getAttribute("role")).toBe("img");
        expect(chart.getAttribute("aria-label")).toBe(
            "Severity distribution chart",
        );

        // Verify severity information is available as text.
        const severityLabels = [
            "Critical",
            "High",
            "Medium",
            "Low",
            "Info",
            "Unclassified",
        ];

        severityLabels.forEach((label) => {
            const row = screen.getByText(label).parentElement!.parentElement!;

            expect(within(row).getByText(label)).toBeTruthy();
            expect(within(row).getByText(/^\d+$/)).toBeTruthy();
            expect(within(row).getByText(/^\d+\.\d%$/)).toBeTruthy();
        });
    });
});