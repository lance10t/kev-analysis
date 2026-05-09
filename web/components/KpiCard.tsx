import clsx from "clsx";

type Props = {
  label: string;
  value: string;
  hint?: string;
  tone?: "default" | "warning" | "critical" | "good";
};

export function KpiCard({ label, value, hint, tone = "default" }: Props) {
  return (
    <div className="rounded-xl border border-border bg-panel p-5">
      <div className="text-xs uppercase tracking-wide text-muted">{label}</div>
      <div
        className={clsx(
          "mt-2 font-mono text-3xl tabular-nums",
          tone === "warning" && "text-accent",
          tone === "critical" && "text-worse",
          tone === "good" && "text-better",
        )}
      >
        {value}
      </div>
      {hint && <div className="mt-1 text-xs text-muted">{hint}</div>}
    </div>
  );
}
