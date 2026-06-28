"use client";
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell,
} from "recharts";
import { OWASPDistribution } from "@/lib/api";

const COLORS = ["#6366f1", "#8b5cf6", "#a855f7", "#c084fc", "#e879f9",
                 "#f472b6", "#fb7185", "#f97316", "#facc15", "#4ade80"];

export default function OWASPChart({ data }: { data: OWASPDistribution[] }) {
  if (!data.length) return <p className="text-gray-500 text-center py-8">No data yet.</p>;

  const formatted = data.map((d) => ({
    ...d,
    short: d.category?.split(":")[0] || d.category,
  }));

  return (
    <ResponsiveContainer width="100%" height={260}>
      <BarChart data={formatted} margin={{ top: 5, right: 10, bottom: 5, left: 0 }}>
        <XAxis dataKey="short" tick={{ fill: "#9ca3af", fontSize: 11 }} />
        <YAxis tick={{ fill: "#9ca3af", fontSize: 11 }} allowDecimals={false} />
        <Tooltip
          contentStyle={{ backgroundColor: "#1a1d2e", border: "1px solid #2a2d3e", borderRadius: 8 }}
          labelStyle={{ color: "#e5e7eb" }}
          formatter={(val: number) => [val, "Alerts"]}
        />
        <Bar dataKey="count" radius={[4, 4, 0, 0]}>
          {formatted.map((_, i) => (
            <Cell key={i} fill={COLORS[i % COLORS.length]} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}
