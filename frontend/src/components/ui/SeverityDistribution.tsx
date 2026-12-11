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

    // Track the starting position of each chart segment.
    let offset = 0;

    // Calculate the size and position of each severity segment.
    const segments = severityCategories.map((category) => {
    const count = counts[category.severity];

    const percentage = total > 0 ? count / total : 0;

    const length = percentage * circumference;

    const segment = {
        ...category,
        count,
        percentage,
        length,
        offset,
    };

    offset += length;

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
            <p>Total Findings: {total}</p>

            {severityCategories.map((category) => (
                <div key={category.severity} className={category.color}>
                {category.label}: {counts[category.severity]}
                </div>
            ))}
            </CardBody>
        </Card>
    );
}
