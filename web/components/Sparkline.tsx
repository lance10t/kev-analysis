"use client";

import { Line, LineChart, ResponsiveContainer, Tooltip } from "recharts";
import type { SparklinePoint } from "@/lib/api";

type Props = {
  data: SparklinePoint[];
  width?: number;
  height?: number;
  color?: string;
};

export function Sparkline({ data, width = 100, height = 28, color = "#fb923c" }: Props) {
  return (
    <div style={{ width, height }} className="inline-block">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 2, bottom: 2, left: 0, right: 0 }}>
          <Tooltip
            contentStyle={{ background: "#111114", border: "1px solid #1f1f24", fontSize: 11 }}
            labelStyle={{ color: "#f4f4f5" }}
            formatter={(v: number) => [v, "CVEs"]}
          />
          <Line
            type="monotone"
            dataKey="count"
            stroke={color}
            strokeWidth={1.5}
            dot={false}
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
