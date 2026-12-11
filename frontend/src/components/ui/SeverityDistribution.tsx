import type { Severity } from "../../types/scan";
import { Card, CardBody, CardHeader } from "./Card";

interface SeverityDistributionProps {
  counts: Record<Severity, number>;
}

const severityCategories: {
  severity: Severity;
  label: string;
  color: string;
}[] = [
  {
    severity: "critical",
    label: "Critical",
    color: "text-severity-critical",
  },
  {
    severity: "high",
    label: "High",
    color: "text-severity-high",
  },
  {
    severity: "medium",
    label: "Medium",
    color: "text-severity-medium",
  },
  {
    severity: "low",
    label: "Low",
    color: "text-severity-low",
  },
  {
    severity: "info",
    label: "Info",
    color: "text-severity-info",
  },
  {
    severity: "unclassified",
    label: "Unclassified",
    color: "text-ink-300",
  },
];

export function SeverityDistribution({
    counts,
}: SeverityDistributionProps) {
    const total = severityCategories.reduce(
        (sum, category) => sum + counts[category.severity],
        0,
    );

    // Define the dimensions of the donut chart.
    const radius = 70;
    const circumference = 2 * Math.PI * radius;

    // Calculate the size and position of each severity segment.
    const segments = severityCategories.map((category, index) => {
    const count = counts[category.severity];

    const percentage = total > 0 ? count / total : 0;

    const length = percentage * circumference;

    // Count the findings in all preceding severity categories.
    const precedingCount = severityCategories
    .slice(0, index)
    .reduce(
        (sum, previous) => sum + counts[previous.severity],
        0,
    );

    // Calculate the starting position of the segment.
    const offset =
    total > 0 ? (precedingCount / total) * circumference : 0;

    const segment = {
        ...category,
        count,
        percentage,
        length,
        offset,
    };

    return segment;
    });

    return (
        <Card>
            <CardHeader>
            <h2 className="text-sm font-semibold">
                Severity Distribution
            </h2>
            </CardHeader>

            <CardBody>
            <div className="mx-auto flex max-w-3xl flex-col items-center justify-center gap-8 sm:flex-row">

                {/* Severity distribution donut chart */}
                <svg
                viewBox="0 0 180 180"
                className="w-52 shrink-0 sm:w-60"
                role="img"
                aria-label="Severity distribution chart"
                >
                {/* Background circle */}
                <circle
                    cx="90"
                    cy="90"
                    r={radius}
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="20"
                    className="text-ink-300 opacity-20"
                />

                {/* Individual severity segments */}
                {segments
                    .filter((segment) => segment.count > 0)
                    .map((segment) => (
                    <circle
                        key={segment.severity}
                        cx="90"
                        cy="90"
                        r={radius}
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="20"
                        strokeDasharray={
                        `${segment.length} ${circumference - segment.length}`
                        }
                        strokeDashoffset={-segment.offset}
                        transform="rotate(-90 90 90)"
                        className={segment.color}
                    />
                    ))}

                {/* Total findings in the center */}
                <text
                    x="90"
                    y="87"
                    textAnchor="middle"
                    fill="currentColor"
                    className="text-2xl font-bold"
                >
                    {total}
                </text>

                <text
                    x="90"
                    y="104"
                    textAnchor="middle"
                    fill="currentColor"
                    className="text-[10px]"
                >
                    Total Findings
                </text>
                </svg>

                {/* Severity legend */}
                <div className="w-full max-w-sm flex-1 space-y-3">
                {segments.map((segment) => (
                    <div
                    key={segment.severity}
                    className="flex items-center justify-between gap-3 text-sm"
                    >
                    <div className="flex items-center gap-2">
                        <span
                        className={`h-3 w-3 rounded-sm bg-current ${segment.color}`}
                        />
                        <span>{segment.label}</span>
                    </div>

                    <div className="flex items-center gap-3">
                        <span className="font-semibold">
                        {segment.count}
                        </span>

                        <span className="w-14 text-right">
                        {(segment.percentage * 100).toFixed(1)}%
                        </span>
                    </div>
                    </div>
                ))}
                </div>
            </div>

            {/* Empty chart message */}
            {total === 0 && (
                <p className="mt-4 text-center text-sm">
                No findings available.
                </p>
            )}
            </CardBody>
        </Card>
    );
}
