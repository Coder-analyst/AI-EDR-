"use client";
import { useEffect, useState } from "react";
import { Shield, AlertTriangle, Activity, Ban, TrendingUp, Bell } from "lucide-react";
import StatCard from "@/components/StatCard";
import AlertsTable from "@/components/AlertsTable";
import OWASPChart from "@/components/OWASPChart";
import {
  getDashboardStats, getRecentAlerts, getOWASPDistribution,
  resolveAlert, DashboardStats, Alert, OWASPDistribution,
} from "@/lib/api";

export default function Dashboard() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [owasp, setOwasp] = useState<OWASPDistribution[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchData = async () => {
    try {
      const [s, a, o] = await Promise.all([
        getDashboardStats(),
        getRecentAlerts(20),
        getOWASPDistribution(),
      ]);
      setStats(s);
      setAlerts(a);
      setOwasp(o);
    } catch {
      // API unavailable during development
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 30_000); // refresh every 30s
    return () => clearInterval(interval);
  }, []);

  const handleResolve = async (id: string) => {
    await resolveAlert(id);
    setAlerts((prev) => prev.map((a) => a.id === id ? { ...a, resolved: true } : a));
  };

  return (
    <div className="min-h-screen bg-edr-bg">
      {/* Header */}
      <header className="border-b border-edr-border px-6 py-4 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <Shield className="text-edr-accent" size={28} />
          <div>
            <h1 className="text-lg font-bold text-white">AI-EDR</h1>
            <p className="text-xs text-gray-400">Enterprise AI Security Platform</p>
          </div>
        </div>
        <div className="flex items-center gap-2 text-gray-400 text-sm">
          <Bell size={16} />
          {stats?.open_alerts ?? 0} open alerts
        </div>
      </header>

      <main className="px-6 py-6 space-y-6">
        {/* Stats Grid */}
        <section>
          <h2 className="text-gray-400 text-sm uppercase tracking-wider mb-3">Overview</h2>
          {loading ? (
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
              {Array.from({ length: 6 }).map((_, i) => (
                <div key={i} className="bg-edr-card border border-edr-border rounded-xl h-20 animate-pulse" />
              ))}
            </div>
          ) : (
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
              <StatCard label="Total Interactions" value={stats?.total_interactions ?? 0} icon={Activity} />
              <StatCard label="Total Alerts" value={stats?.total_alerts ?? 0} icon={AlertTriangle} variant="warn" />
              <StatCard label="Open Alerts" value={stats?.open_alerts ?? 0} icon={Bell} variant="warn" />
              <StatCard label="Critical" value={stats?.critical_alerts ?? 0} icon={AlertTriangle} variant="danger" />
              <StatCard label="Blocked" value={stats?.blocked_requests ?? 0} icon={Ban} variant="danger" />
              <StatCard label="Avg Risk Score" value={`${stats?.avg_risk_score ?? 0}`} icon={TrendingUp} variant="safe" />
            </div>
          )}
        </section>

        {/* Charts + Alerts */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* OWASP Distribution */}
          <div className="bg-edr-card border border-edr-border rounded-xl p-5">
            <h2 className="text-sm font-semibold text-gray-300 mb-4">OWASP LLM Top 10 Distribution</h2>
            <OWASPChart data={owasp} />
          </div>

          {/* Recent Alerts */}
          <div className="lg:col-span-2 bg-edr-card border border-edr-border rounded-xl p-5">
            <h2 className="text-sm font-semibold text-gray-300 mb-4">Recent Alerts</h2>
            <AlertsTable alerts={alerts} onResolve={handleResolve} />
          </div>
        </div>
      </main>
    </div>
  );
}
