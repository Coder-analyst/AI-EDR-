import { LucideIcon } from "lucide-react";
import clsx from "clsx";

interface StatCardProps {
  label: string;
  value: number | string;
  icon: LucideIcon;
  variant?: "default" | "danger" | "warn" | "safe";
}

const variantStyles = {
  default: "text-edr-accent",
  danger: "text-edr-danger",
  warn: "text-edr-warn",
  safe: "text-edr-safe",
};

export default function StatCard({ label, value, icon: Icon, variant = "default" }: StatCardProps) {
  return (
    <div className="bg-edr-card border border-edr-border rounded-xl p-5 flex items-center gap-4">
      <div className={clsx("p-3 rounded-lg bg-edr-bg", variantStyles[variant])}>
        <Icon size={22} />
      </div>
      <div>
        <p className="text-gray-400 text-sm">{label}</p>
        <p className={clsx("text-2xl font-bold", variantStyles[variant])}>{value}</p>
      </div>
    </div>
  );
}
