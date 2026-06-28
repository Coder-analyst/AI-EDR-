import axios from "axios";

const api = axios.create({
  baseURL: process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000",
});

export interface DashboardStats {
  total_interactions: number;
  total_alerts: number;
  open_alerts: number;
  critical_alerts: number;
  avg_risk_score: number;
  blocked_requests: number;
}

export interface Alert {
  id: string;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  risk_score: number;
  owasp_category: string | null;
  atlas_technique: string | null;
  timestamp: string;
  resolved: boolean;
  description: string;
  evidence: Record<string, unknown>;
}

export interface OWASPDistribution {
  category: string;
  count: number;
}

export const getDashboardStats = (): Promise<DashboardStats> =>
  api.get("/dashboard/stats").then((r) => r.data);

export const getRecentAlerts = (limit = 10): Promise<Alert[]> =>
  api.get(`/dashboard/recent-alerts?limit=${limit}`).then((r) => r.data);

export const getOWASPDistribution = (): Promise<OWASPDistribution[]> =>
  api.get("/dashboard/owasp-distribution").then((r) => r.data);

export const getAllAlerts = (resolved?: boolean): Promise<Alert[]> =>
  api.get(`/alerts/${resolved !== undefined ? `?resolved=${resolved}` : ""}`).then((r) => r.data);

export const resolveAlert = (id: string) =>
  api.patch(`/alerts/${id}/resolve`).then((r) => r.data);
