"use client";
import { Alert } from "@/lib/api";
import clsx from "clsx";

const severityColors: Record<string, string> = {
  critical: "bg-red-900 text-red-300",
  high: "bg-orange-900 text-orange-300",
  medium: "bg-yellow-900 text-yellow-300",
  low: "bg-green-900 text-green-300",
};

interface Props {
  alerts: Alert[];
  onResolve?: (id: string) => void;
}

export default function AlertsTable({ alerts, onResolve }: Props) {
  if (!alerts.length) {
    return <p className="text-gray-500 text-center py-8">No alerts found.</p>;
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="text-gray-400 border-b border-edr-border">
            <th className="text-left py-3 px-4">Title</th>
            <th className="text-left py-3 px-4">Severity</th>
            <th className="text-left py-3 px-4">Risk Score</th>
            <th className="text-left py-3 px-4">OWASP</th>
            <th className="text-left py-3 px-4">Time</th>
            <th className="text-left py-3 px-4">Action</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((alert) => (
            <tr key={alert.id} className="border-b border-edr-border hover:bg-edr-bg transition-colors">
              <td className="py-3 px-4 font-medium">{alert.title}</td>
              <td className="py-3 px-4">
                <span className={clsx("px-2 py-1 rounded text-xs font-medium", severityColors[alert.severity])}>
                  {alert.severity.toUpperCase()}
                </span>
              </td>
              <td className="py-3 px-4">
                <span className={clsx(
                  "font-mono",
                  alert.risk_score >= 75 ? "text-red-400" :
                  alert.risk_score >= 40 ? "text-yellow-400" : "text-green-400"
                )}>
                  {alert.risk_score?.toFixed(1)}
                </span>
              </td>
              <td className="py-3 px-4 text-gray-400 text-xs">{alert.owasp_category || "—"}</td>
              <td className="py-3 px-4 text-gray-500 text-xs">
                {alert.timestamp ? new Date(alert.timestamp).toLocaleString() : "—"}
              </td>
              <td className="py-3 px-4">
                {!alert.resolved && onResolve && (
                  <button
                    onClick={() => onResolve(alert.id)}
                    className="text-xs text-edr-accent hover:underline"
                  >
                    Resolve
                  </button>
                )}
                {alert.resolved && <span className="text-xs text-green-500">Resolved</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
