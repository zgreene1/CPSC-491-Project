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
