"use client";

import {
  Area,
  CartesianGrid,
  ComposedChart,
  Legend,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { CohortPoint } from "@/lib/api";

type Band = "iqr" | "ci";

export function TrendChart({ data, band = "iqr" }: { data: CohortPoint[]; band?: Band }) {
  const lowKey = band === "ci" ? "median_ci_low" : "p25_days";
  const highKey = band === "ci" ? "median_ci_high" : "p75_days";
  const bandLabel = band === "ci" ? "95% CI" : "p25–p75";

  return (
    <div className="rounded-xl border border-border bg-panel p-4">
      <div className="mb-2 flex items-center justify-between px-2">
        <div className="text-xs uppercase tracking-wide text-muted">
          Days from CVE publication to KEV listing — by publication quarter (≥ 2022)
        </div>
        <div className="text-xs text-muted">band: {bandLabel}</div>
      </div>
      <ResponsiveContainer width="100%" height={360}>
        <ComposedChart data={data} margin={{ top: 12, right: 16, bottom: 8, left: 0 }}>
          <CartesianGrid stroke="#1f1f24" strokeDasharray="3 3" />
          <XAxis dataKey="period" tick={{ fill: "#9ca3af", fontSize: 11 }} />
          <YAxis
            tick={{ fill: "#9ca3af", fontSize: 11 }}
            label={{ value: "days", angle: -90, position: "insideLeft", fill: "#9ca3af" }}
          />
          <Tooltip
            contentStyle={{ background: "#111114", border: "1px solid #1f1f24" }}
            labelStyle={{ color: "#f4f4f5" }}
          />
          <Legend wrapperStyle={{ fontSize: 12, color: "#9ca3af" }} />
          <Area
            type="monotone"
            dataKey={highKey}
            name={`${bandLabel} high`}
            stroke="#fb923c33"
            fill="#fb923c20"
            isAnimationActive={false}
          />
          <Area
            type="monotone"
            dataKey={lowKey}
            name={`${bandLabel} low`}
            stroke="#fb923c33"
            fill="#0a0a0b"
            isAnimationActive={false}
          />
          <Line
            type="monotone"
            dataKey="median_days"
            name="median"
            stroke="#fb923c"
            strokeWidth={2}
            dot={{ r: 3 }}
            isAnimationActive={false}
          />
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}

export function ShareChart({ data }: { data: CohortPoint[] }) {
  return (
    <div className="rounded-xl border border-border bg-panel p-4">
      <div className="mb-2 px-2 text-xs uppercase tracking-wide text-muted">
        Share of CVEs added to KEV within N days of publication
      </div>
      <ResponsiveContainer width="100%" height={300}>
        <ComposedChart data={data} margin={{ top: 12, right: 16, bottom: 8, left: 0 }}>
          <CartesianGrid stroke="#1f1f24" strokeDasharray="3 3" />
          <XAxis dataKey="period" tick={{ fill: "#9ca3af", fontSize: 11 }} />
          <YAxis unit="%" tick={{ fill: "#9ca3af", fontSize: 11 }} domain={[0, 100]} />
          <Tooltip
            contentStyle={{ background: "#111114", border: "1px solid #1f1f24" }}
            labelStyle={{ color: "#f4f4f5" }}
          />
          <Legend wrapperStyle={{ fontSize: 12, color: "#9ca3af" }} />
          <Line type="monotone" dataKey="pct_within_7d" name="≤ 7 days" stroke="#ef4444" strokeWidth={2} dot={false} isAnimationActive={false} />
          <Line type="monotone" dataKey="pct_within_30d" name="≤ 30 days" stroke="#fb923c" strokeWidth={2} dot={false} isAnimationActive={false} />
          <Line type="monotone" dataKey="pct_within_90d" name="≤ 90 days" stroke="#3b82f6" strokeWidth={2} dot={false} isAnimationActive={false} />
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}

export function EpssOverlayChart({ data }: { data: CohortPoint[] }) {
  return (
    <div className="rounded-xl border border-border bg-panel p-4">
      <div className="mb-2 px-2 text-xs uppercase tracking-wide text-muted">
        EPSS prediction skill — median percentile of KEV entries by publication quarter
      </div>
      <ResponsiveContainer width="100%" height={260}>
        <ComposedChart data={data} margin={{ top: 12, right: 16, bottom: 8, left: 0 }}>
          <CartesianGrid stroke="#1f1f24" strokeDasharray="3 3" />
          <XAxis dataKey="period" tick={{ fill: "#9ca3af", fontSize: 11 }} />
          <YAxis tick={{ fill: "#9ca3af", fontSize: 11 }} domain={[0, 1]} tickFormatter={(v) => v.toFixed(1)} />
          <Tooltip
            contentStyle={{ background: "#111114", border: "1px solid #1f1f24" }}
            labelStyle={{ color: "#f4f4f5" }}
            formatter={(v: number) => v?.toFixed(3)}
          />
          <Legend wrapperStyle={{ fontSize: 12, color: "#9ca3af" }} />
          <Line
            type="monotone"
            dataKey="median_epss_percentile"
            name="median EPSS percentile"
            stroke="#22c55e"
            strokeWidth={2}
            dot={{ r: 3 }}
            isAnimationActive={false}
          />
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}
