import clsx from "clsx";
import type { AlertCard } from "@/lib/api";

const arrow = (d: AlertCard["direction"]) =>
  d === "worse" ? "▲" : d === "better" ? "▼" : "•";

const toneFor = (a: AlertCard) => {
  if (a.severity === "critical") return "border-worse/50 bg-worse/10 text-worse";
  if (a.severity === "warning") return "border-accent/50 bg-accent/10 text-accent";
  if (a.direction === "better") return "border-better/40 bg-better/10 text-better";
  return "border-border bg-panel text-muted";
};

export function AlertBanner({ alert }: { alert: AlertCard }) {
  return (
    <div className={clsx("rounded-xl border p-5", toneFor(alert))}>
      <div className="flex items-baseline justify-between gap-4">
        <div className="text-xs uppercase tracking-wide opacity-80">{alert.title}</div>
        <div className="font-mono text-xs">
          {arrow(alert.direction)} n={alert.n_current} vs {alert.n_prior}
        </div>
      </div>
      <div className="mt-2 font-mono text-xl tabular-nums text-ink">{alert.headline}</div>
      <p className="mt-2 text-sm text-muted">{alert.detail}</p>
      {alert.p_value !== null && (
        <p className="mt-1 font-mono text-xs text-muted">p = {alert.p_value.toFixed(3)}</p>
      )}
    </div>
  );
}
