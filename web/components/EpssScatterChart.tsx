"use client";

import {
  CartesianGrid,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from "recharts";
import type { ScatterPoint } from "@/lib/api";

type Props = {
  points: ScatterPoint[];
  spearman: number | null;
  n: number;
};

const interpretSpearman = (s: number | null) => {
  if (s === null) return "insufficient data";
  const a = Math.abs(s);
  const dir = s < 0 ? "negative" : "positive";
  if (a < 0.1) return "no meaningful correlation";
  if (a < 0.3) return `weak ${dir} correlation`;
  if (a < 0.5) return `moderate ${dir} correlation`;
  return `strong ${dir} correlation`;
};

export function EpssScatterChart({ points, spearman, n }: Props) {
  const ransomware = points.filter((p) => p.ransomware);
  const others = points.filter((p) => !p.ransomware);

  return (
    <div className="rounded-xl border border-border bg-panel p-4">
      <div className="mb-2 flex items-baseline justify-between px-2">
        <div className="text-xs uppercase tracking-wide text-muted">
          EPSS percentile vs days-to-KEV — does the prediction model rank fast-exploited CVEs
          higher?
        </div>
        <div className="font-mono text-xs text-muted">
          n = {n} · Spearman ρ = {spearman?.toFixed(3) ?? "—"}{" "}
          <span className="text-ink">({interpretSpearman(spearman)})</span>
        </div>
      </div>
      <ResponsiveContainer width="100%" height={420}>
        <ScatterChart margin={{ top: 16, right: 24, bottom: 32, left: 8 }}>
          <CartesianGrid stroke="#1f1f24" strokeDasharray="3 3" />
          <XAxis
            type="number"
            dataKey="epss_percentile"
            name="EPSS percentile"
            domain={[0, 1]}
            tick={{ fill: "#9ca3af", fontSize: 11 }}
            label={{ value: "EPSS percentile", fill: "#9ca3af", offset: -16, position: "insideBottom" }}
          />
          <YAxis
            type="number"
            dataKey="days_to_kev"
            name="days to KEV"
            scale="log"
            domain={[1, "dataMax"]}
            allowDataOverflow
            tick={{ fill: "#9ca3af", fontSize: 11 }}
            label={{ value: "days to KEV (log)", angle: -90, position: "insideLeft", fill: "#9ca3af" }}
          />
          <ZAxis range={[20, 20]} />
          <Tooltip
            cursor={{ strokeDasharray: "3 3" }}
            contentStyle={{ background: "#111114", border: "1px solid #1f1f24", fontSize: 12 }}
            formatter={(v: number, name: string) => {
              if (name === "EPSS percentile") return v.toFixed(3);
              return v;
            }}
            content={({ active, payload }) => {
              if (!active || !payload?.length) return null;
              const p = payload[0].payload as ScatterPoint;
              return (
                <div className="rounded border border-border bg-bg p-2 font-mono text-xs">
                  <div className="text-accent">{p.cve_id}</div>
                  <div className="text-muted">{p.vendor ?? "—"}</div>
                  <div className="mt-1 text-ink">
                    {p.days_to_kev}d · EPSS {(p.epss_percentile * 100).toFixed(0)}%
                  </div>
                  {p.cvss !== null && <div className="text-muted">CVSS {p.cvss.toFixed(1)}</div>}
                  {p.ransomware && <div className="text-worse">ransomware</div>}
                </div>
              );
            }}
          />
          <Scatter name="other" data={others} fill="#3b82f640" />
          <Scatter name="ransomware" data={ransomware} fill="#ef444499" />
        </ScatterChart>
      </ResponsiveContainer>
      <div className="mt-2 px-2 text-[11px] text-muted">
        Each dot is one KEV entry. Ransomware-associated CVEs in red. Y-axis is log scale —
        same-day exploits sit on the bottom, multi-year delays at the top. A negative Spearman
        ρ means high-EPSS CVEs tend to be added to KEV faster (which is what you&apos;d expect
        if EPSS is informative).
      </div>
    </div>
  );
}
