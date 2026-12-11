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

